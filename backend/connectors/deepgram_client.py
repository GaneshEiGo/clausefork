"""Deepgram Sprites Connector client (Buffered HTTP only).

Implements:
- `POST /v1/speak?model=aura-2-thalia-en&encoding=linear16&container=wav` with
  SHA-256 content-addressed WAV disk cache so repeat plays cost $0.00.
- `POST /v1/listen?model=nova-3` for prerecorded reviewer voice-note transcription
  with SHA-256 transcript caching and clause filter extraction.
- Strictly buffered HTTP (no WebSockets, <= 32 MB body, <= 90s timeout).
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from backend.budget import BudgetLedger
from backend.config import GatewayRegistry
from backend.connectors.http_base import GatewayHttpClient, GatewayHttpError
from backend.models import ConnectorHealth, VoiceDirective
from backend.security.hash_chain import sha256_bytes, sha256_text

TTS_MODEL = "aura-2-thalia-en"
STT_MODEL = "nova-3"
MAX_SCRIPT_CHARS = 950
MAX_AUDIO_UPLOAD_BYTES = 10 * 1024 * 1024

CLAUSE_KEYWORDS = {
    "FIN-SEC-01": ("webhook", "hmac", "signature", "replay", "timing", "01"),
    "FIN-SEC-02": ("idempotency", "double charge", "duplicate", "conflict", "02"),
    "FIN-SEC-03": ("pan", "card", "pii", "cvv", "mask", "redact", "log", "03"),
}


def extract_clause_filters(transcript: str) -> list[str]:
    """Extract referenced clause IDs from a compliance reviewer's voice note."""
    low = transcript.lower()
    explicit = re.findall(r"fin[- ]?sec[- ]?0[123]", low)
    found: list[str] = []
    for item in explicit:
        norm = "FIN-SEC-" + item[-2:]
        if norm not in found:
            found.append(norm)
    for clause_id, keywords in CLAUSE_KEYWORDS.items():
        if any(kw in low for kw in keywords) and clause_id not in found:
            found.append(clause_id)
    return found


class DeepgramClient:
    def __init__(
        self,
        gateways: GatewayRegistry,
        http: GatewayHttpClient,
        budget: BudgetLedger,
        audio_cache_dir: Path,
        transcript_cache_dir: Path,
    ) -> None:
        self.gateways = gateways
        self.http = http
        self.budget = budget
        self.audio_cache_dir = audio_cache_dir
        self.transcript_cache_dir = transcript_cache_dir
        self.audio_cache_dir.mkdir(parents=True, exist_ok=True)
        self.transcript_cache_dir.mkdir(parents=True, exist_ok=True)

    async def ping(self) -> ConnectorHealth:
        url = self.gateways.get("deepgram")
        if not url:
            return ConnectorHealth(
                name="deepgram",
                gateway_host_masked="unconfigured",
                status="UNCONFIGURED",
                latency_ms=0,
                proof_detail="DEEPGRAM_GATEWAY_URL missing in gateways.env",
            )
        # Non-billing probe: verify gateway route responds without triggering paid synthesis
        t0 = time.perf_counter()
        try:
            resp = await self.http.request(
                connector="deepgram",
                base_url=url,
                method="GET",
                path="/v1/projects",
                max_retries=1,
                timeout=10.0,
            )
            ms = int((time.perf_counter() - t0) * 1000)
            ok = resp.status_code in (200, 401, 403, 404, 405)
            return ConnectorHealth(
                name="deepgram",
                gateway_host_masked=self.gateways.masked_host("deepgram"),
                status="OK" if ok else "DEGRADED",
                latency_ms=ms,
                proof_detail=f"Gateway reachable (HTTP {resp.status_code}, buffered HTTP mode)",
            )
        except Exception as exc:
            return ConnectorHealth(
                name="deepgram",
                gateway_host_masked=self.gateways.masked_host("deepgram"),
                status="DEGRADED",
                latency_ms=int((time.perf_counter() - t0) * 1000),
                proof_detail=str(exc)[:120],
            )

    async def synthesize_briefing(self, script_text: str) -> tuple[Path, str, bool]:
        """Generate or return cached WAV path. Returns (wav_path, script_sha256, cache_hit)."""
        clean_script = " ".join(script_text.split())[:MAX_SCRIPT_CHARS]
        script_sha = sha256_text(f"{TTS_MODEL}|{clean_script}")
        wav_path = self.audio_cache_dir / f"{script_sha}.wav"
        if wav_path.exists() and wav_path.stat().st_size > 44:
            self.budget.record_call("deepgram_tts", cached=True)
            return wav_path, script_sha, True

        if not self.budget.can_spend_paid_api():
            raise RuntimeError("Budget kill-switch engaged (CACHED_ONLY)")

        url = self.gateways.require("deepgram")
        resp = await self.http.request(
            connector="deepgram",
            base_url=url,
            method="POST",
            path=f"/v1/speak?model={TTS_MODEL}&encoding=linear16&container=wav",
            headers={"Content-Type": "application/json"},
            json_body={"text": clean_script},
            max_retries=1,
            timeout=90.0,
        )
        if resp.status_code != 200:
            raise GatewayHttpError("deepgram", resp.status_code, resp.text[:200])
        wav_path.write_bytes(resp.content)
        self.budget.record_call("deepgram_tts", cached=False)
        return wav_path, script_sha, False

    async def transcribe_voice_note(
        self, audio_bytes: bytes, filename: str, content_type: str = "audio/wav"
    ) -> VoiceDirective:
        """Transcribe prerecorded audio via buffered nova-3 HTTP endpoint with disk cache."""
        if len(audio_bytes) > MAX_AUDIO_UPLOAD_BYTES:
            raise ValueError("Voice note exceeds 10 MB limit")

        audio_sha = sha256_bytes(audio_bytes)
        cache_path = self.transcript_cache_dir / f"{audio_sha}.json"
        if cache_path.exists():
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            self.budget.record_call("deepgram_stt", cached=True)
            return VoiceDirective(
                voice_note_id=f"vn_{audio_sha[:12]}",
                filename=filename,
                transcript=cached["transcript"],
                extracted_clause_filters=cached["filters"],
                deepgram_model=STT_MODEL,
                cache_hit=True,
            )

        if not self.budget.can_spend_paid_api():
            raise RuntimeError("Budget kill-switch engaged (CACHED_ONLY)")

        url = self.gateways.require("deepgram")
        resp = await self.http.request(
            connector="deepgram",
            base_url=url,
            method="POST",
            path=f"/v1/listen?model={STT_MODEL}&smart_format=true",
            headers={"Content-Type": content_type},
            content=audio_bytes,
            max_retries=1,
            timeout=90.0,
        )
        if resp.status_code != 200:
            raise GatewayHttpError("deepgram", resp.status_code, resp.text[:200])

        self.budget.record_call("deepgram_stt", cached=False)
        data = resp.json()
        transcript = (
            data.get("results", {})
            .get("channels", [{}])[0]
            .get("alternatives", [{}])[0]
            .get("transcript", "")
            .strip()
        )
        filters = extract_clause_filters(transcript)
        cache_path.write_text(
            json.dumps({"transcript": transcript, "filters": filters}),
            encoding="utf-8",
        )
        return VoiceDirective(
            voice_note_id=f"vn_{audio_sha[:12]}",
            filename=filename,
            transcript=transcript,
            extracted_clause_filters=filters,
            deepgram_model=STT_MODEL,
            cache_hit=False,
        )