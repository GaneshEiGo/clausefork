"""FastAPI REST & SSE API routes for ClauseFork."""

from __future__ import annotations

import asyncio
import json
import platform
import time
from typing import Any

from fastapi import APIRouter, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse

from backend.connectors.deepgram_client import extract_clause_filters
from backend.engine.orchestrator import ClauseForkOrchestrator
from backend.models import CreateRunRequest, TERMINAL_STATES, VoiceDirective
from backend.security.hash_chain import sha256_text, verify_hash_chain
from backend.security.zero_secrets_probe import run_sandbox_exfiltration_probe

BOOT_TIME = time.monotonic()

SAMPLE_VOICE_NOTES = {
    "focus_idempotency": {
        "filename": "sample_focus_idempotency.wav",
        "transcript": "Prioritize FIN-SEC-02 payment idempotency and double charge conflict checks.",
    },
    "focus_pii": {
        "filename": "sample_focus_pii.wav",
        "transcript": "Focus on FIN-SEC-03 card PAN masking and PII redaction in decline logs.",
    },
}


def build_api_router(orch: ClauseForkOrchestrator) -> APIRouter:
    router = APIRouter()

    @router.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ready",
            "sprite": orch.settings.sprite_name,
            "python": platform.python_version(),
            "uptime_sec": int(time.monotonic() - BOOT_TIME),
            "cached_demo_ready": orch.get_cached_demo_run() is not None,
        }

    @router.get("/api/connectors/health")
    async def connectors_health(refresh: bool = Query(default=False)) -> dict[str, Any]:
        proof = await orch.get_attestation(refresh=refresh)
        return proof.model_dump()

    @router.post("/api/security/exfil-probe")
    async def security_exfil_probe() -> dict[str, Any]:
        res = run_sandbox_exfiltration_probe(orch.settings)
        return res.model_dump()

    @router.get("/api/budget")
    async def get_budget() -> dict[str, Any]:
        return orch.budget.snapshot().model_dump()

    @router.post("/api/budget/cap")
    async def lower_budget_cap(body: dict[str, float]) -> dict[str, Any]:
        cap = float(body.get("cap_usd", 0.80))
        return orch.budget.lower_cap(cap).model_dump()

    @router.post("/api/budget/reconcile")
    async def reconcile_budget(body: dict[str, float]) -> dict[str, Any]:
        actual = float(body.get("actual_usd", 0.0))
        return orch.budget.reconcile(actual).model_dump()

    @router.get("/api/demo/cached")
    async def get_cached_demo() -> dict[str, Any]:
        run = await orch.ensure_cached_demo_run()
        events = orch.db.get_events(run.run_id)
        return {
            "run": run.model_dump(),
            "events": [e.model_dump() for e in events],
            "chain_verification": verify_hash_chain(events),
        }

    @router.post("/api/runs", status_code=202)
    async def create_run(req: CreateRunRequest) -> dict[str, Any]:
        allowed, retry_after, reason = orch.can_start_live_run()
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail={"code": "RATE_LIMITED", "message": reason, "retryable": True},
                headers={"Retry-After": str(retry_after)},
            )
        run = await orch.start_live_run_background(req)
        return {
            "run_id": run.run_id,
            "stream_url": f"/api/runs/{run.run_id}/stream",
            "poll_url": f"/api/runs/{run.run_id}",
        }

    @router.get("/api/runs")
    async def list_runs(limit: int = Query(default=15, ge=1, le=50)) -> dict[str, Any]:
        return {"runs": orch.db.list_runs(limit=limit)}

    @router.get("/api/runs/{run_id}")
    async def get_run(run_id: str) -> dict[str, Any]:
        run = orch.db.get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Run not found")
        events = orch.db.get_events(run_id)
        return {
            "run": run.model_dump(),
            "events": [e.model_dump() for e in events],
            "chain_verification": verify_hash_chain(events),
        }

    @router.post("/api/runs/{run_id}/verify")
    async def verify_run_chain(run_id: str) -> dict[str, Any]:
        run = orch.db.get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Run not found")
        events = orch.db.get_events(run_id)
        return verify_hash_chain(events)

    @router.get("/api/runs/{run_id}/stream")
    async def stream_run(run_id: str, request: Request) -> StreamingResponse:
        run = orch.db.get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Run not found")

        last_id = int(request.headers.get("last-event-id", "0") or "0")

        async def event_gen():
            # Replay persisted events since last_id
            existing = orch.db.get_events(run_id, after_seq=last_id)
            for ev in existing:
                yield f"id: {ev.seq}\nevent: audit_event\ndata: {ev.model_dump_json()}\n\n"
            latest = orch.db.get_run(run_id)
            if latest and latest.status in TERMINAL_STATES:
                yield f"event: done\ndata: {json.dumps({'run_id': run_id, 'status': latest.status.value})}\n\n"
                return

            q = orch.subscribe(run_id)
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    if ev is None:
                        fin = orch.db.get_run(run_id)
                        st = fin.status.value if fin else "COMPLETED"
                        yield f"event: done\ndata: {json.dumps({'run_id': run_id, 'status': st})}\n\n"
                        break
                    yield f"id: {ev.seq}\nevent: audit_event\ndata: {ev.model_dump_json()}\n\n"
            finally:
                orch.unsubscribe(run_id, q)

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    @router.get("/api/runs/{run_id}/diff")
    async def download_diff(run_id: str) -> PlainTextResponse:
        diff_path = orch.settings.dossiers_dir / run_id / "02_VERIFIED_PATCHES.diff"
        if not diff_path.exists():
            raise HTTPException(status_code=404, detail="Diff artifact not found")
        return PlainTextResponse(
            diff_path.read_text(encoding="utf-8"),
            headers={"Content-Disposition": f'attachment; filename="clausefork-{run_id}.diff"'},
        )

    @router.get("/api/runs/{run_id}/audio")
    async def stream_audio(run_id: str) -> FileResponse:
        wav_path = orch.settings.dossiers_dir / run_id / "07_EXECUTIVE_BRIEFING.wav"
        if not wav_path.exists():
            raise HTTPException(status_code=404, detail="Audio briefing not available")
        return FileResponse(
            path=wav_path,
            media_type="audio/wav",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    @router.get("/api/runs/{run_id}/dossier.zip")
    async def download_dossier_zip(run_id: str) -> FileResponse:
        zip_path = orch.settings.dossiers_dir / run_id / f"{run_id}.zip"
        if not zip_path.exists():
            raise HTTPException(status_code=404, detail="Dossier ZIP not found")
        return FileResponse(
            path=zip_path,
            media_type="application/zip",
            filename=f"clausefork-dossier-{run_id}.zip",
        )

    @router.post("/api/voice-notes")
    async def upload_voice_note(
        sample_id: str | None = Query(default=None),
        audio: UploadFile | None = File(default=None),
    ) -> dict[str, Any]:
        if sample_id and sample_id in SAMPLE_VOICE_NOTES:
            sample = SAMPLE_VOICE_NOTES[sample_id]
            transcript = sample["transcript"]
            vd = VoiceDirective(
                voice_note_id=f"vn_{sha256_text(sample_id)[:10]}",
                filename=sample["filename"],
                transcript=transcript,
                extracted_clause_filters=extract_clause_filters(transcript),
                deepgram_model="nova-3",
                cache_hit=True,
            )
            orch.register_voice_directive(vd)
            return vd.model_dump()

        if audio is None:
            raise HTTPException(status_code=400, detail="Provide either sample_id or audio file")
        raw = await audio.read()
        vd = await orch.deepgram.transcribe_voice_note(
            raw,
            filename=audio.filename or "voice_note.wav",
            content_type=audio.content_type or "audio/wav",
        )
        orch.register_voice_directive(vd)
        return vd.model_dump()

    return router