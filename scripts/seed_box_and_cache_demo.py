#!/usr/bin/env python3
"""Seed Box with FIN-SEC-2026 policy and pre-warm the 1-Click Cached Demo run.

Run this once on hackmas-agent before recording the demo video and submitting.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.config import load_settings  # noqa: E402
from backend.engine.orchestrator import ClauseForkOrchestrator  # noqa: E402
from backend.models import CreateRunRequest  # noqa: E402


async def main() -> int:
    settings = load_settings(repo_root=ROOT)
    orch = ClauseForkOrchestrator(settings)

    seed_policy = ROOT / "seed_data" / "policies" / "FIN-SEC-2026_Payment_Security_Policy.md"
    if not seed_policy.exists():
        print(f"ERROR: Seed policy missing at {seed_policy}", file=sys.stderr)
        return 1

    if settings.gateways.get("box"):
        print("==> Uploading seed policy to Box folder 'ClauseFork-Seed-Policies'...")
        try:
            folder_id = await orch.box.ensure_folder(settings.box_policies_folder_name, "0")
            fid, reused = await orch.box.upload_file(
                file_name=seed_policy.name,
                parent_folder_id=folder_id,
                file_bytes=seed_policy.read_bytes(),
                content_type="text/markdown",
            )
            print(f"    Box file_id={fid} (reused_existing={reused})")
        except Exception as exc:
            print(f"    WARNING: Box seed upload failed ({exc}); falling back to local seed.")
    else:
        print("==> Box gateway not configured; warming cached demo using local seed policy.")

    print("==> Executing full seed audit run and saving 1-Click Cached Demo...")
    req = CreateRunRequest(mode="LIVE_SEED", simulate_first_pass_rollback=True)
    run = await orch.execute_run(req, save_as_demo_cache=True)

    print(f"    run_id:          {run.run_id}")
    print(f"    status:          {run.status.value}")
    print(f"    summary_metrics: {run.summary_metrics}")
    print(f"    chain_head_hash: {run.chain_head_hash}")
    print(f"    stable_digest:   {run.stable_digest}")
    print(f"    degraded_flags:  {run.degraded_flags}")
    print(f"    cache_file:      {settings.demo_cache_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))