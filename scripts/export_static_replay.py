#!/usr/bin/env python3
"""Export a self-contained frozen static replay bundle to `frozen/`.

Copies the modular v2.0 frontend (`index.html`, `css/`, `js/`) alongside the
verified cached audit run (`replay_data.json`) so judges can inspect every
diagram, diff, and live browser-side Web Crypto SHA-256 verification even
offline or after the Fly.io welcome credit expires.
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

    out_dir = ROOT / "frozen"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    frontend_dir = ROOT / "frontend"
    shutil.copy2(frontend_dir / "index.html", out_dir / "index.html")
    shutil.copytree(frontend_dir / "css", out_dir / "css")
    shutil.copytree(frontend_dir / "js", out_dir / "js")

    replay_payload = {
        "static_replay": True,
        "run": run.model_dump(),
        "events": [e.model_dump() for e in events],
        "chain_verification": verification,
    }
    (out_dir / "replay_data.json").write_text(
        json.dumps(replay_payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"==> Exported frozen static replay bundle to {out_dir}")
    print(
        f"    run_id={run.run_id} events={len(events)} "
        f"chain_valid={verification['valid']} head={verification['head_hash'][:16]}..."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))