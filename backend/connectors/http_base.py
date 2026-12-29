"""Shared async HTTP gateway client with Zero-Authorization-Header enforcement.

Every request routed through Sprites Connectors strips any Authorization header,
records exact sent header names into the HeaderLedger, and applies exponential
backoff with jitter on transient gateway/OAuth refresh blips.
"""

from __future__ import annotations

import asyncio
import random
import threading
import time
from typing import Any

import httpx

from backend.models import HeaderLedgerEntry


class GatewayHttpError(RuntimeError):
    def __init__(self, connector: str, status_code: int, message: str) -> None:
        super().__init__(f"[{connector}] HTTP {status_code}: {message}")
        self.connector = connector
        self.status_code = status_code
        self.message = message


class HeaderLedger:
    """Thread-safe ledger proving 0 Authorization headers were sent by the VM."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: list[HeaderLedgerEntry] = []

    def record(
        self,
        *,
        connector: str,
        method: str,
        path: str,
        status_code: int,
        latency_ms: int,
        headers_sent: list[str],
        cached: bool = False,
    ) -> HeaderLedgerEntry:
        with self._lock:
            auth_present = any(h.lower() == "authorization" for h in headers_sent)
            entry = HeaderLedgerEntry(
                seq=len(self._entries) + 1,
                connector=connector,
                method=method.upper(),
                path=path,
                status_code=status_code,
                latency_ms=latency_ms,
                headers_sent=sorted(headers_sent),
                auth_header_sent=auth_present,
                cached=cached,
            )
            self._entries.append(entry)
            return entry

    def entries(self) -> list[HeaderLedgerEntry]:
        with self._lock:
            return list(self._entries)

    def auth_headers_sent_count(self) -> int:
        with self._lock:
            return sum(1 for e in self._entries if e.auth_header_sent)


class GatewayHttpClient:
    """Zero-secret async HTTP client for Fly.io Sprites 2 gateway connectors."""

    def __init__(self, ledger: HeaderLedger, default_timeout: float = 30.0) -> None:
        self.ledger = ledger
        self.default_timeout = default_timeout

    async def request(
        self,
        *,
        connector: str,
        base_url: str,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: Any | None = None,
        content: bytes | None = None,
        files: Any | None = None,
        data: Any | None = None,
        timeout: float | None = None,
        max_retries: int = 2,
        retry_on_oauth_blip: bool = False,
    ) -> httpx.Response:
        # HARD SECURITY INVARIANT: Strip any Authorization header before leaving VM.
        clean_headers = {
            k: v
            for k, v in (headers or {}).items()
            if k.lower() != "authorization"
        }
        url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
        req_timeout = timeout or self.default_timeout
        last_exc: Exception | None = None

        async with httpx.AsyncClient(timeout=req_timeout) as client:
            for attempt in range(max_retries + 1):
                t0 = time.perf_counter()
                try:
                    resp = await client.request(
                        method=method.upper(),
                        url=url,
                        headers=clean_headers,
                        params=params,
                        json=json_body,
                        content=content,
                        files=files,
                        data=data,
                    )
                    latency_ms = int((time.perf_counter() - t0) * 1000)
                    self.ledger.record(
                        connector=connector,
                        method=method,
                        path=path,
                        status_code=resp.status_code,
                        latency_ms=latency_ms,
                        headers_sent=list(clean_headers.keys()),
                    )

                    body_lower = resp.text[:400].lower() if resp.status_code >= 400 else ""
                    is_oauth_blip = retry_on_oauth_blip and (
                        "oauth_unreachable" in body_lower or resp.status_code in (401, 502, 503, 504)
                    )
                    is_transient = resp.status_code in (429, 502, 503, 504) or is_oauth_blip
                    if is_transient and attempt < max_retries:
                        delay = (0.5 * (2**attempt)) + random.uniform(0.05, 0.25)
                        await asyncio.sleep(delay)
                        continue
                    return resp
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    latency_ms = int((time.perf_counter() - t0) * 1000)
                    self.ledger.record(
                        connector=connector,
                        method=method,
                        path=path,
                        status_code=0,
                        latency_ms=latency_ms,
                        headers_sent=list(clean_headers.keys()),
                    )
                    last_exc = exc
                    if attempt < max_retries:
                        delay = (0.5 * (2**attempt)) + random.uniform(0.05, 0.25)
                        await asyncio.sleep(delay)
                        continue
                    raise GatewayHttpError(connector, 0, str(exc)) from exc

        raise GatewayHttpError(connector, 0, str(last_exc or "unknown transport error"))