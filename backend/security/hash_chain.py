"""Tamper-evident SHA-256 hash chain and deterministic stable_digest engine."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from backend.models import AuditEvent, utc_now_iso
from backend.security.redactor import redact_obj

GENESIS_HASH = "0" * 64
VOLATILE_KEYS = frozenset(
    {
        "timestamp_utc",
        "ts_ms",
        "latency_ms",
        "duration_ms",
        "rollback_ms",
        "run_id",
        "box_file_id",
        "folder_id",
        "checked_at_utc",
        "probed_at_utc",
    }
)


def canonical_json(data: Any) -> str:
    """Deterministic UTF-8 JSON with sorted keys and compact separators."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def compute_event_hash(
    seq: int,
    run_id: str,
    timestamp_utc: str,
    state: str,
    event_type: str,
    actor: str,
    payload_sha256: str,
    prev_hash: str,
) -> str:
    material = (
        f"{seq}|{run_id}|{timestamp_utc}|{state}|{event_type}|{actor}|"
        f"{payload_sha256}|{prev_hash}"
    )
    return sha256_text(material)


def build_audit_event(
    *,
    seq: int,
    run_id: str,
    state: str,
    event_type: str,
    actor: str,
    payload: dict[str, Any],
    prev_hash: str,
    timestamp_utc: str | None = None,
) -> AuditEvent:
    ts = timestamp_utc or utc_now_iso()
    safe_payload = redact_obj(payload)
    payload_hash = sha256_text(canonical_json(safe_payload))
    event_hash = compute_event_hash(
        seq=seq,
        run_id=run_id,
        timestamp_utc=ts,
        state=state,
        event_type=event_type,
        actor=actor,
        payload_sha256=payload_hash,
        prev_hash=prev_hash,
    )
    return AuditEvent(
        seq=seq,
        run_id=run_id,
        timestamp_utc=ts,
        state=state,
        event_type=event_type,
        actor=actor,  # type: ignore[arg-type]
        payload=safe_payload,
        payload_sha256=payload_hash,
        prev_hash=prev_hash,
        event_hash=event_hash,
    )


def verify_hash_chain(events: list[AuditEvent]) -> dict[str, Any]:
    """Recompute every payload_sha256 and event_hash from seq 1..N."""
    expected_prev = GENESIS_HASH
    for idx, ev in enumerate(events):
        expected_seq = idx + 1
        if ev.seq != expected_seq:
            return {
                "valid": False,
                "broken_seq": ev.seq,
                "reason": f"Sequence gap: expected {expected_seq}, got {ev.seq}",
                "events_checked": idx,
                "head_hash": events[-1].event_hash if events else GENESIS_HASH,
            }
        if ev.prev_hash != expected_prev:
            return {
                "valid": False,
                "broken_seq": ev.seq,
                "reason": f"prev_hash mismatch at seq {ev.seq}",
                "events_checked": idx,
                "head_hash": events[-1].event_hash if events else GENESIS_HASH,
            }
        recomputed_payload = sha256_text(canonical_json(ev.payload))
        if recomputed_payload != ev.payload_sha256:
            return {
                "valid": False,
                "broken_seq": ev.seq,
                "reason": f"payload_sha256 mismatch at seq {ev.seq} (payload tampered)",
                "events_checked": idx,
                "head_hash": events[-1].event_hash if events else GENESIS_HASH,
            }
        recomputed_hash = compute_event_hash(
            seq=ev.seq,
            run_id=ev.run_id,
            timestamp_utc=ev.timestamp_utc,
            state=ev.state,
            event_type=ev.event_type,
            actor=ev.actor,
            payload_sha256=ev.payload_sha256,
            prev_hash=ev.prev_hash,
        )
        if recomputed_hash != ev.event_hash:
            return {
                "valid": False,
                "broken_seq": ev.seq,
                "reason": f"event_hash mismatch at seq {ev.seq}",
                "events_checked": idx,
                "head_hash": events[-1].event_hash if events else GENESIS_HASH,
            }
        expected_prev = ev.event_hash

    return {
        "valid": True,
        "broken_seq": None,
        "reason": "All hash links and payload digests verified",
        "events_checked": len(events),
        "head_hash": events[-1].event_hash if events else GENESIS_HASH,
    }


def _strip_volatile(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_volatile(v)
            for k, v in obj.items()
            if k not in VOLATILE_KEYS
        }
    if isinstance(obj, list):
        return [_strip_volatile(x) for x in obj]
    return obj


def compute_stable_digest(events: list[AuditEvent]) -> str:
    """Compute a deterministic digest across runs of the same scenario (no timestamps/latencies)."""
    normalized = [
        {
            "seq": ev.seq,
            "state": ev.state,
            "event_type": ev.event_type,
            "actor": ev.actor,
            "payload": _strip_volatile(ev.payload),
        }
        for ev in events
    ]
    return sha256_text(canonical_json(normalized))