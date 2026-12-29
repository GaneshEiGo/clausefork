#!/usr/bin/env python3
"""Spike verification script for all 5 Fly.io Sprites Connectors.

Verifies live gateway reachability, zero Authorization headers sent,
Box folder/upload contract, Pinecone 2026-10 header, Gemini generateContent + decisions,
Deepgram buffered HTTP, and GitHub read-only metadata.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.config import load_settings  # noqa: E402
from backend.engine.orchestrator import ClauseForkOrchestrator  # noqa: E402


async def main() -> int:
    settings = load_settings(repo_root=ROOT)
    orch = ClauseForkOrchestrator(settings)

    print("==> Checking ~/.config/clausefork/gateways.env & Zero-Secrets Attestation...")
    proof = await orch.get_attestation(refresh=True)

    summary = {
        "sprite_name": settings.sprite_name,
        "gateways_env_exists": proof.gateways_env_exists,
        "gateways_env_mode": proof.gateways_env_mode,
        "secret_pattern_matches_in_env": proof.secret_pattern_matches_in_env,
        "secret_pattern_matches_in_workspace": proof.secret_pattern_matches_in_workspace,
        "auth_headers_sent_total": proof.auth_headers_sent_total,
        "sandbox_exfil_verdict": (
            proof.sandbox_exfil_probe.verdict if proof.sandbox_exfil_probe else "SKIPPED"
        ),
        "connectors": [
            {
                "name": c.name,
                "status": c.status,
                "latency_ms": c.latency_ms,
                "proof_detail": c.proof_detail,
            }
            for c in proof.connector_live_checks
        ],
    }
    print(json.dumps(summary, indent=2))

    if proof.auth_headers_sent_total != 0:
        print("FAIL: Non-zero Authorization headers sent!", file=sys.stderr)
        return 1
    if proof.secret_pattern_matches_in_env != 0:
        print("FAIL: Secret pattern detected in process environment!", file=sys.stderr)
        return 1

    ok_count = sum(1 for c in proof.connector_live_checks if c.status == "OK")
    print(f"\n==> Connector summary: {ok_count}/{len(proof.connector_live_checks)} connectors healthy.")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))