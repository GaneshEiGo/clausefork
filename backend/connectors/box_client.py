"""Box Sprites Connector client.

Respects verified Box connector limits:
- Upload <= 50 MiB (enforced at 45 MiB), NO chunked uploads.
- Download <= 64 MiB (Range header support).
- Multipart upload strictly places `attributes` JSON field BEFORE `file`.
- NO delete/sharing/admin calls; handles 409 item_name_in_use via replace endpoint.
- Exponential backoff retry on transient `oauth_unreachable` blips.
"""

from __future__ import annotations

import json
import time
from typing import Any

from backend.config import GatewayRegistry
from backend.connectors.http_base import GatewayHttpClient, GatewayHttpError
from backend.models import ConnectorHealth

MAX_UPLOAD_BYTES = 45 * 1024 * 1024
MAX_DOWNLOAD_BYTES = 60 * 1024 * 1024


def build_box_multipart_fields(
    file_name: str, parent_folder_id: str, file_bytes: bytes, content_type: str = "application/octet-stream"
) -> list[tuple[str, tuple[str | None, Any, str]]]:
    """Build ordered multipart tuples guaranteeing `attributes` precedes `file`."""
    attributes_json = json.dumps({"name": file_name, "parent": {"id": str(parent_folder_id)}})
    return [
        ("attributes", (None, attributes_json, "application/json")),
        ("file", (file_name, file_bytes, content_type)),
    ]


class BoxClient:
    def __init__(self, gateways: GatewayRegistry, http: GatewayHttpClient) -> None:
        self.gateways = gateways
        self.http = http

    async def ping(self) -> ConnectorHealth:
        url = self.gateways.get("box")
        if not url:
            return ConnectorHealth(
                name="box",
                gateway_host_masked="unconfigured",
                status="UNCONFIGURED",
                latency_ms=0,
                proof_detail="BOX_GATEWAY_URL missing in gateways.env",
            )
        t0 = time.perf_counter()
        try:
            resp = await self.http.request(
                connector="box",
                base_url=url,
                method="GET",
                path="/2.0/folders/0/items",
                params={"limit": 5},
                max_retries=2,
                retry_on_oauth_blip=True,
            )
            ms = int((time.perf_counter() - t0) * 1000)
            if resp.status_code == 200:
                count = len(resp.json().get("entries", []))
                return ConnectorHealth(
                    name="box",
                    gateway_host_masked=self.gateways.masked_host("box"),
                    status="OK",
                    latency_ms=ms,
                    proof_detail=f"GET /2.0/folders/0/items -> 200 OK ({count} root entries)",
                )
            return ConnectorHealth(
                name="box",
                gateway_host_masked=self.gateways.masked_host("box"),
                status="DEGRADED",
                latency_ms=ms,
                proof_detail=f"HTTP {resp.status_code}",
            )
        except Exception as exc:
            return ConnectorHealth(
                name="box",
                gateway_host_masked=self.gateways.masked_host("box"),
                status="DEGRADED",
                latency_ms=int((time.perf_counter() - t0) * 1000),
                proof_detail=str(exc)[:120],
            )

    async def list_folder_items(self, folder_id: str = "0") -> list[dict[str, Any]]:
        url = self.gateways.require("box")
        resp = await self.http.request(
            connector="box",
            base_url=url,
            method="GET",
            path=f"/2.0/folders/{folder_id}/items",
            params={"fields": "id,name,type,size,sha1", "limit": 100},
            max_retries=3,
            retry_on_oauth_blip=True,
        )
        if resp.status_code != 200:
            raise GatewayHttpError("box", resp.status_code, resp.text[:200])
        return list(resp.json().get("entries", []))

    async def download_file(self, file_id: str) -> bytes:
        url = self.gateways.require("box")
        resp = await self.http.request(
            connector="box",
            base_url=url,
            method="GET",
            path=f"/2.0/files/{file_id}/content",
            headers={"Range": f"bytes=0-{MAX_DOWNLOAD_BYTES - 1}"},
            max_retries=3,
            retry_on_oauth_blip=True,
            timeout=45.0,
        )
        if resp.status_code not in (200, 206):
            raise GatewayHttpError("box", resp.status_code, resp.text[:200])
        return resp.content

    async def ensure_folder(self, name: str, parent_id: str = "0") -> str:
        """Create a folder or reuse existing ID on 409 conflict (no delete needed)."""
        entries = await self.list_folder_items(parent_id)
        for item in entries:
            if item.get("type") == "folder" and item.get("name") == name:
                return str(item["id"])
        url = self.gateways.require("box")
        resp = await self.http.request(
            connector="box",
            base_url=url,
            method="POST",
            path="/2.0/folders",
            json_body={"name": name, "parent": {"id": str(parent_id)}},
            max_retries=3,
            retry_on_oauth_blip=True,
        )
        if resp.status_code in (200, 201):
            return str(resp.json()["id"])
        if resp.status_code == 409:
            conflicts = resp.json().get("context_info", {}).get("conflicts", [])
            if isinstance(conflicts, list) and conflicts:
                return str(conflicts[0]["id"])
            if isinstance(conflicts, dict) and "id" in conflicts:
                return str(conflicts["id"])
        raise GatewayHttpError("box", resp.status_code, resp.text[:200])

    async def upload_file(
        self,
        *,
        file_name: str,
        parent_folder_id: str,
        file_bytes: bytes,
        content_type: str = "application/octet-stream",
    ) -> tuple[str, bool]:
        """Upload file with strict attributes-before-file ordering; returns (file_id, reused)."""
        if len(file_bytes) > MAX_UPLOAD_BYTES:
            raise ValueError(f"Box upload '{file_name}' exceeds 45 MiB safety cap")

        # Pre-flight duplicate guard (avoids littering Box since delete is forbidden)
        existing = await self.list_folder_items(parent_folder_id)
        for item in existing:
            if item.get("type") == "file" and item.get("name") == file_name:
                if item.get("size") == len(file_bytes):
                    return str(item["id"]), True
                return await self._replace_file_content(
                    str(item["id"]), file_name, file_bytes, content_type
                ), False

        url = self.gateways.require("box")
        multipart = build_box_multipart_fields(file_name, parent_folder_id, file_bytes, content_type)
        resp = await self.http.request(
            connector="box",
            base_url=url,
            method="POST",
            path="/upload/files/content",
            files=multipart,
            max_retries=3,
            retry_on_oauth_blip=True,
            timeout=60.0,
        )
        if resp.status_code in (200, 201):
            return str(resp.json()["entries"][0]["id"]), False
        if resp.status_code == 409:
            conflict = resp.json().get("context_info", {}).get("conflicts", {})
            if isinstance(conflict, dict) and "id" in conflict:
                file_id = await self._replace_file_content(
                    str(conflict["id"]), file_name, file_bytes, content_type
                )
                return file_id, False
        raise GatewayHttpError("box", resp.status_code, resp.text[:200])

    async def _replace_file_content(
        self, file_id: str, file_name: str, file_bytes: bytes, content_type: str
    ) -> str:
        url = self.gateways.require("box")
        resp = await self.http.request(
            connector="box",
            base_url=url,
            method="POST",
            path=f"/upload/files/{file_id}/content",
            files=[("file", (file_name, file_bytes, content_type))],
            max_retries=3,
            retry_on_oauth_blip=True,
            timeout=60.0,
        )
        if resp.status_code in (200, 201):
            return str(resp.json()["entries"][0]["id"])
        raise GatewayHttpError("box", resp.status_code, resp.text[:200])