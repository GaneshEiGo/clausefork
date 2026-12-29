"""GitHub Sprites Connector client (Read-Only Baseline + Provenance)."""

from __future__ import annotations

import base64
import time
from typing import Any

from backend.config import GatewayRegistry
from backend.connectors.http_base import GatewayHttpClient, GatewayHttpError
from backend.models import ConnectorHealth

MAX_CUSTOM_PY_FILES = 40
MAX_FILE_BYTES = 256 * 1024


class GitHubClient:
    def __init__(self, gateways: GatewayRegistry, http: GatewayHttpClient) -> None:
        self.gateways = gateways
        self.http = http

    async def ping(self) -> ConnectorHealth:
        url = self.gateways.get("github")
        if not url:
            return ConnectorHealth(
                name="github",
                gateway_host_masked="unconfigured",
                status="UNCONFIGURED",
                latency_ms=0,
                proof_detail="GITHUB_GATEWAY_URL missing in gateways.env",
            )
        t0 = time.perf_counter()
        try:
            resp = await self.http.request(
                connector="github",
                base_url=url,
                method="GET",
                path="/user",
                headers={"Accept": "application/vnd.github+json"},
                max_retries=1,
            )
            ms = int((time.perf_counter() - t0) * 1000)
            if resp.status_code == 200:
                login = resp.json().get("login", "authenticated")
                scopes = resp.headers.get("x-oauth-scopes", "read-only")
                return ConnectorHealth(
                    name="github",
                    gateway_host_masked=self.gateways.masked_host("github"),
                    status="OK",
                    latency_ms=ms,
                    proof_detail=f"GET /user -> 200 OK (@{login}, scopes: {scopes or 'baseline'})",
                )
            return ConnectorHealth(
                name="github",
                gateway_host_masked=self.gateways.masked_host("github"),
                status="DEGRADED",
                latency_ms=ms,
                proof_detail=f"HTTP {resp.status_code}",
            )
        except Exception as exc:
            return ConnectorHealth(
                name="github",
                gateway_host_masked=self.gateways.masked_host("github"),
                status="DEGRADED",
                latency_ms=int((time.perf_counter() - t0) * 1000),
                proof_detail=str(exc)[:120],
            )

    async def get_repo_metadata(self, owner: str, repo: str) -> dict[str, Any]:
        url = self.gateways.require("github")
        resp = await self.http.request(
            connector="github",
            base_url=url,
            method="GET",
            path=f"/repos/{owner}/{repo}",
            headers={"Accept": "application/vnd.github+json"},
            max_retries=1,
        )
        if resp.status_code != 200:
            raise GatewayHttpError("github", resp.status_code, resp.text[:200])
        return resp.json()

    async def fetch_python_files(self, owner: str, repo: str, ref: str = "main") -> dict[str, str]:
        """Fetch bounded set of .py files from a GitHub repo via Contents/Trees API."""
        url = self.gateways.require("github")
        tree_resp = await self.http.request(
            connector="github",
            base_url=url,
            method="GET",
            path=f"/repos/{owner}/{repo}/git/trees/{ref}",
            params={"recursive": "1"},
            headers={"Accept": "application/vnd.github+json"},
            max_retries=1,
        )
        if tree_resp.status_code != 200:
            raise GatewayHttpError("github", tree_resp.status_code, tree_resp.text[:200])

        files: dict[str, str] = {}
        for item in tree_resp.json().get("tree", []):
            if len(files) >= MAX_CUSTOM_PY_FILES:
                break
            path = str(item.get("path", ""))
            if item.get("type") != "blob" or not path.endswith(".py"):
                continue
            if int(item.get("size") or 0) > MAX_FILE_BYTES:
                continue
            blob_resp = await self.http.request(
                connector="github",
                base_url=url,
                method="GET",
                path=f"/repos/{owner}/{repo}/contents/{path}",
                params={"ref": ref},
                headers={"Accept": "application/vnd.github+json"},
                max_retries=1,
            )
            if blob_resp.status_code == 200:
                encoded = blob_resp.json().get("content", "")
                if encoded:
                    files[path] = base64.b64decode(encoded).decode("utf-8", errors="replace")
        return files