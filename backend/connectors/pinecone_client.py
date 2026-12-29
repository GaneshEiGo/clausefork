"""Pinecone Sprites Connector client (Documents API 2026-10).

Enforces verified Pinecone connector constraints:
- Always sends `x-pinecone-api-version: 2026-10` for Documents/hybrid search.
- Reuses one single pre-created index (`clausefork-clauses`); NEVER deletes or reconfigures.
- Passes explicit `include_fields` so clause text and Box file ID provenance are returned.
"""

from __future__ import annotations

import time
from typing import Any

from backend.config import GatewayRegistry
from backend.connectors.http_base import GatewayHttpClient, GatewayHttpError
from backend.models import ConnectorHealth, PolicyClause

PINECONE_API_VERSION = "2026-10"
CLAUSE_INCLUDE_FIELDS = [
    "clause_id",
    "title",
    "body",
    "box_file_id",
    "box_file_name",
    "section",
    "severity_hint",
    "chunk_sha256",
    "run_tag",
]


class PineconeClient:
    def __init__(
        self, gateways: GatewayRegistry, http: GatewayHttpClient, index_name: str
    ) -> None:
        self.gateways = gateways
        self.http = http
        self.index_name = index_name

    def _headers(self) -> dict[str, str]:
        return {
            "x-pinecone-api-version": PINECONE_API_VERSION,
            "Content-Type": "application/json",
        }

    async def ping(self) -> ConnectorHealth:
        url = self.gateways.get("pinecone")
        if not url:
            return ConnectorHealth(
                name="pinecone",
                gateway_host_masked="unconfigured",
                status="UNCONFIGURED",
                latency_ms=0,
                proof_detail="PINECONE_GATEWAY_URL missing in gateways.env",
            )
        t0 = time.perf_counter()
        try:
            resp = await self.http.request(
                connector="pinecone",
                base_url=url,
                method="GET",
                path="/indexes",
                headers=self._headers(),
                max_retries=1,
            )
            ms = int((time.perf_counter() - t0) * 1000)
            if resp.status_code == 200:
                indexes = resp.json().get("indexes", [])
                names = [idx.get("name") for idx in indexes]
                return ConnectorHealth(
                    name="pinecone",
                    gateway_host_masked=self.gateways.masked_host("pinecone"),
                    status="OK",
                    latency_ms=ms,
                    proof_detail=f"GET /indexes (2026-10) -> 200 OK ({len(names)} index(es))",
                )
            return ConnectorHealth(
                name="pinecone",
                gateway_host_masked=self.gateways.masked_host("pinecone"),
                status="DEGRADED",
                latency_ms=ms,
                proof_detail=f"HTTP {resp.status_code}",
            )
        except Exception as exc:
            return ConnectorHealth(
                name="pinecone",
                gateway_host_masked=self.gateways.masked_host("pinecone"),
                status="DEGRADED",
                latency_ms=int((time.perf_counter() - t0) * 1000),
                proof_detail=str(exc)[:120],
            )

    async def upsert_clauses(
        self, clauses: list[PolicyClause], run_tag: str, namespace: str = "__default__"
    ) -> int:
        url = self.gateways.require("pinecone")
        docs = [
            {
                "id": f"{run_tag}:{c.clause_id}",
                "clause_id": c.clause_id,
                "title": c.title,
                "body": c.body,
                "box_file_id": c.box_file_id,
                "box_file_name": c.box_file_name,
                "section": c.section,
                "severity_hint": c.severity_hint,
                "chunk_sha256": c.chunk_sha256,
                "run_tag": run_tag,
            }
            for c in clauses
        ]
        resp = await self.http.request(
            connector="pinecone",
            base_url=url,
            method="POST",
            path=f"/indexes/{self.index_name}/namespaces/{namespace}/documents/upsert",
            headers=self._headers(),
            json_body={"documents": docs},
            max_retries=1,
            timeout=20.0,
        )
        if resp.status_code not in (200, 201):
            raise GatewayHttpError("pinecone", resp.status_code, resp.text[:200])
        return len(docs)

    async def hybrid_search_clauses(
        self,
        *,
        query_text: str,
        run_tag: str,
        top_k: int = 5,
        namespace: str = "__default__",
    ) -> list[dict[str, Any]]:
        url = self.gateways.require("pinecone")
        payload: dict[str, Any] = {
            "score_by": [
                {"fields": ["body", "title"], "query": query_text[:1200], "type": "text"}
            ],
            "top_k": top_k,
            "include_fields": CLAUSE_INCLUDE_FIELDS,
            "filter": {"run_tag": {"$eq": run_tag}},
        }
        resp = await self.http.request(
            connector="pinecone",
            base_url=url,
            method="POST",
            path=f"/indexes/{self.index_name}/namespaces/{namespace}/documents/search",
            headers=self._headers(),
            json_body=payload,
            max_retries=1,
            timeout=15.0,
        )
        if resp.status_code != 200:
            raise GatewayHttpError("pinecone", resp.status_code, resp.text[:200])
        data = resp.json()
        return list(data.get("documents") or data.get("result", {}).get("hits", []))