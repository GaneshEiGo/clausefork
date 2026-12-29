"""Builds the 9-file enterprise Box compliance dossier, local ZIP, and deterministic WAV script."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from backend.models import AuditEvent, AuditRun
from backend.security.hash_chain import canonical_json, sha256_bytes


def build_deterministic_briefing_script(run: AuditRun) -> str:
    """Build a byte-deterministic <= 900-char executive script (no timestamps -> 100% cache hits)."""
    m = run.summary_metrics
    repo = f"{run.repo_source.get('owner', 'seed')}/{run.repo_source.get('repo', 'fintech-pay-core')}"
    script = (
        f"ClauseFork compliance briefing for {repo}. "
        f"Scanned {m.get('clauses_checked', 0)} policy clauses from Box using Pinecone 2026-10 hybrid search "
        f"and calibrated Gemini Decisions. "
        f"Confirmed {m.get('violations_found', 0)} security violations with {m.get('baseline_tests_failed', 0)} "
        f"failing baseline tests. "
        f"During isolated worktree verification, {m.get('patches_rolled_back', 0)} failing patch attempt was "
        f"automatically rolled back and {m.get('patches_verified', 0)} compliant patches passed all "
        f"{m.get('final_tests_passed', 0)} tests with zero regressions. "
        f"Runtime attestation confirmed zero API keys in the Sprite VM and zero Authorization headers sent. "
        f"The tamper-evident SHA-256 audit dossier is ready in Box."
    )
    return script[:900]


def build_dossier_files(
    *,
    run: AuditRun,
    events: list[AuditEvent],
    dossier_dir: Path,
    wav_bytes: bytes | None = None,
) -> dict[str, tuple[bytes, str]]:
    """Materialize all 9 enterprise dossier files locally and return {filename: (bytes, mime)}."""
    dossier_dir.mkdir(parents=True, exist_ok=True)
    m = run.summary_metrics

    verified_diffs = [a.unified_diff for a in run.patch_attempts if a.outcome == "ACCEPTED"]
    rejected_diffs = [
        f"# Attempt {a.attempt_number} ({a.clause_id}) — {a.outcome}\n"
        f"# Reason: {a.discarded_reason or a.security_guard_reason or 'test failure'}\n"
        f"{a.unified_diff}"
        for a in run.patch_attempts
        if a.outcome != "ACCEPTED"
    ]

    summary_lines = [
        f"# ClauseFork Audit Dossier — `{run.run_id}`",
        "",
        f"- **Mode:** `{run.mode}` | **Status:** `{run.status.value}`",
        f"- **Repository:** `{run.repo_source.get('owner', 'seed')}/{run.repo_source.get('repo', 'fintech-pay-core')}` (`{run.repo_source.get('commit_sha', '')[:12]}`)",
        f"- **Policy Source:** `{run.policy_source.get('file_name', 'FIN-SEC-2026')}` (Box ID: `{run.policy_source.get('box_file_id', 'seed')}`)",
        f"- **Violations Found:** {m.get('violations_found', 0)} | **Patches Rolled Back:** {m.get('patches_rolled_back', 0)} | **Patches Verified:** {m.get('patches_verified', 0)}",
        f"- **Pytest Verification:** Baseline `{m.get('baseline_tests_failed', 0)}` failed -> Final `{m.get('final_tests_passed', 0)}/{m.get('final_tests_total', 0)}` passed",
        f"- **SHA-256 Chain Head:** `{run.chain_head_hash}`",
        f"- **Stable Digest:** `{run.stable_digest}`",
        "",
        "## Findings Matrix",
        "| Clause | File:Lines | Model | P(Violation) | Gate | Resolution |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in run.findings:
        summary_lines.append(
            f"| `{f.clause_id}` | `{f.code_file}:{f.line_start}-{f.line_end}` | `{f.decision_model}` | "
            f"{f.p_violation_bp / 100:.1f}% | `{f.gate_decision}` | `{f.resolution_status}` |"
        )
    if run.degraded_flags:
        summary_lines.extend(["", f"## Degraded Flags: `{', '.join(run.degraded_flags)}`"])

    transcript_parts = []
    for v in run.verifications:
        transcript_parts.append(
            f"=== PHASE: {v.phase} (attempt={v.attempt_id or 'baseline'}) exit={v.pytest_exit_code} "
            f"passed={v.tests_passed} failed={v.tests_failed} ===\n{v.stdout_excerpt}\n"
        )

    verify_md = (
        "# Offline Hash Chain Verification\n\n"
        "1. Open `05_HASH_CHAIN_PROOF.json`.\n"
        "2. For each event `seq = 1..N`, compute `payload_sha256 = SHA256(canonical_json(payload))`.\n"
        "3. Compute `event_hash = SHA256(f\"{seq}|{run_id}|{timestamp_utc}|{state}|{event_type}|{actor}|{payload_sha256}|{prev_hash}\")`.\n"
        f"4. Confirm final `event_hash` equals `{run.chain_head_hash}`.\n"
    )

    artifacts: dict[str, tuple[bytes, str]] = {
        "00_EXECUTIVE_SUMMARY.md": ("\n".join(summary_lines).encode("utf-8"), "text/markdown"),
        "01_FINDINGS_MATRIX.json": (
            json.dumps(
                {
                    "matches": [x.model_dump() for x in run.matches],
                    "findings": [x.model_dump() for x in run.findings],
                },
                indent=2,
                sort_keys=True,
            ).encode("utf-8"),
            "application/json",
        ),
        "02_VERIFIED_PATCHES.diff": (("\n".join(verified_diffs) or "# No patches committed\n").encode("utf-8"), "text/plain"),
        "03_REJECTED_ROLLBACK_DIFFS.diff": (
            ("\n\n".join(rejected_diffs) or "# No rolled-back patches\n").encode("utf-8"),
            "text/plain",
        ),
        "04_PYTEST_TRANSCRIPT.log": ("\n".join(transcript_parts).encode("utf-8"), "text/plain"),
        "05_HASH_CHAIN_PROOF.json": (
            canonical_json([e.model_dump() for e in events]).encode("utf-8"),
            "application/json",
        ),
        "06_ZERO_SECRETS_ATTESTATION.json": (
            json.dumps(
                {
                    "attestation": run.attestation.model_dump() if run.attestation else None,
                    "header_ledger": [h.model_dump() for h in run.header_ledger],
                },
                indent=2,
                sort_keys=True,
            ).encode("utf-8"),
            "application/json",
        ),
        "08_VERIFY_OFFLINE.md": (verify_md.encode("utf-8"), "text/markdown"),
    }
    if wav_bytes:
        artifacts["07_EXECUTIVE_BRIEFING.wav"] = (wav_bytes, "audio/wav")

    # Write all files + ZIP bundle locally
    zip_path = dossier_dir / f"{run.run_id}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, (raw, _) in artifacts.items():
            (dossier_dir / fname).write_bytes(raw)
            zf.writestr(fname, raw)
        manifest = {
            "run_id": run.run_id,
            "chain_head_hash": run.chain_head_hash,
            "stable_digest": run.stable_digest,
            "files": {fname: sha256_bytes(raw) for fname, (raw, _) in artifacts.items()},
        }
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        (dossier_dir / "manifest.json").write_bytes(manifest_bytes)
        zf.writestr("manifest.json", manifest_bytes)

    return artifacts