"""Pinecone Sprites Connector client (Documents API 2026-10).

Fixes BUG-4:
- Uses reserved `_id` key on document objects per Pinecone 2026-10 Documents API.
- Honestly distinguishes `PINECONE_2026_10_BM25` (full-text BM25) vs `PINECONE_2026_10_HYBRID`
  (when integrated embed + full-text multi-clause `score_by` is enabled on the index).
- Always sends `x-pinecone-api-version: 2026-10` and explicit `include_fields`.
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


def build_pinecone_document(clause: PolicyClause, run_tag: str) -> dict[str, Any]:
    """Construct a Pinecone 2026-10 document object using reserved `_id`."""
    return {
        "_id": f"{run_tag}:{clause.clause_id}",
        "clause_id": clause.clause_id,
        "title": clause.title,
        "chunk_text": clause.body,
        "body": clause.body,
        "box_file_id": clause.box_file_id,
        "box_file_name": clause.box_file_name,
        "section": clause.section,
        "severity_hint": clause.severity_hint,
        "chunk_sha256": clause.chunk_sha256,
        "run_tag": run_tag,
    }


class PineconeClient:
    def __init__(
        self,
        gateways: GatewayRegistry,
        http: GatewayHttpClient,
        index_name: str,
        enable_vector_clause: bool = False,
    ) -> None:
        self.gateways = gateways
        self.http = http
        self.index_name = index_name
        self.enable_vector_clause = enable_vector_clause

    def _headers(self) -> dict[str, str]:
        return {
            "x-pinecone-api-version": PINECONE_API_VERSION,
            "Content-Type": "application/json",
        }

    @property
    def retrieval_mode_label(self) -> str:
        return "PINECONE_2026_10_HYBRID" if self.enable_vector_clause else "PINECONE_2026_10_BM25"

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
            resp, attempts = await self.http.request_with_meta(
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
                present = self.index_name in names
                note = f"{len(names)} index(es); '{self.index_name}' {'ready' if present else 'not yet created'}"
                return ConnectorHealth(
                    name="pinecone",
                    gateway_host_masked=self.gateways.masked_host("pinecone"),
                    status="OK",
                    latency_ms=ms,
                    attempts=attempts,
                    proof_detail=f"GET /indexes (2026-10) -> 200 OK ({note})",
                )
            return ConnectorHealth(
                name="pinecone",
                gateway_host_masked=self.gateways.masked_host("pinecone"),
                status="DEGRADED",
                latency_ms=ms,
                attempts=attempts,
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
        docs = [build_pinecone_document(c, run_tag) for c in clauses]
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
        if resp.status_code not in (200, 201, 202):
            raise GatewayHttpError("pinecone", resp.status_code, resp.text[:200])
        return len(docs)

    async def search_clauses(
        self,
        *,
        query_text: str,
        run_tag: str,
        top_k: int = 5,
        namespace: str = "__default__",
    ) -> tuple[list[dict[str, Any]], str]:
        """Search clauses via Pinecone 2026-10; returns (hits, honest_engine_label)."""
        url = self.gateways.require("pinecone")
        score_by: list[dict[str, Any]] = [
            {"fields": ["chunk_text", "title"], "query": query_text[:1200], "type": "text"}
        ]
        if self.enable_vector_clause:
            score_by.append(
                {"fields": ["chunk_text"], "query": query_text[:1200], "type": "embed"}
            )
        payload: dict[str, Any] = {
            "score_by": score_by,
            "top_k": top_k,
            "include_fields": CLAUSE_INCLUDE_FIELDS,
            "filter": {"run_tag": {"$eq": run_tag}},
        }
        if self.enable_vector_clause:
            payload["fusion"] = {"type": "rrf"}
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
        hits = list(data.get("matches") or data.get("documents") or data.get("result", {}).get("hits", []))
        return hits, self.retrieval_mode_label