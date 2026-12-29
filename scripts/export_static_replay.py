#!/usr/bin/env python3
"""Export a self-contained static replay bundle for GitHub Pages continuity.

Ensures judges can inspect the verified cached run, diffs, and client-side
SHA-256 hash-chain verification even after the Jan 5 welcome credit expires.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.config import load_settings  # noqa: E402
from backend.engine.orchestrator import ClauseForkOrchestrator  # noqa: E402
from backend.security.hash_chain import verify_hash_chain  # noqa: E402


async def main() -> int:
    settings = load_settings(repo_root=ROOT)
    orch = ClauseForkOrchestrator(settings)
    run = await orch.ensure_cached_demo_run()
    events = orch.db.get_events(run.run_id)
    verification = verify_hash_chain(events)

    out_dir = ROOT / "docs"
    out_dir.mkdir(parents=True, exist_ok=True)

    # Copy frontend assets
    frontend_dir = ROOT / "frontend"
    for item in ("index.html", "styles.css"):
        shutil.copy2(frontend_dir / item, out_dir / item)
    js_out = out_dir / "js"
    if js_out.exists():
        shutil.rmtree(js_out)
    shutil.copytree(frontend_dir / "js", js_out)

    # Export static replay JSON payload
    replay_payload = {
        "static_replay": True,
        "run": run.model_dump(),
        "events": [e.model_dump() for e in events],
        "chain_verification": verification,
    }
    (out_dir / "replay_data.json").write_text(
        json.dumps(replay_payload, indent=2), encoding="utf-8"
    )
    print(f"==> Exported static replay bundle to {out_dir}")
    print(f"    run_id={run.run_id} events={len(events)} chain_valid={verification['valid']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))