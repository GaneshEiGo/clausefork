"""Deterministic fixed-DAG ClauseFork v2 audit orchestrator.

Fixes BUG-3, BUG-4, BUG-6, BUG-11:
- Uses hardened SEED_PATCHES from `backend.engine.seed_patches`.
- Emits 100% honest provenance (`execution_origin`, `gateway_called`, accurate `actor`:
  `"GEMINI_CONNECTOR"` only when Gemini gateway actually ran, `"ENGINE"` when deterministic).
- Persists events + run state atomically via `db.append_event_and_save_run()`.
- Uses atomic pre-flight budget reservations and honest Pinecone BM25 vs Hybrid labels.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.budget import BudgetLedger, LIVE_RUN_PREFLIGHT_BP
from backend.config import Settings
from backend.connectors.box_client import BoxClient
from backend.connectors.deepgram_client import DeepgramClient
from backend.connectors.gemini_client import GeminiClient
from backend.connectors.github_client import GitHubClient
from backend.connectors.http_base import GatewayHttpClient, HeaderLedger
from backend.connectors.pinecone_client import PineconeClient
from backend.database import RunDatabase
from backend.engine.code_chunker import bm25_match_clauses_to_chunks, chunk_python_source
from backend.engine.dossier_builder import (
    build_deterministic_briefing_script,
    build_dossier_files,
)
from backend.engine.policy_parser import extract_text_locally, parse_policy_clauses
from backend.engine.sandbox_runner import SandboxRunner
from backend.engine.seed_patches import SEED_PATCHES
from backend.models import (
    AuditEvent,
    AuditRun,
    BoxDossierManifest,
    BoxUploadedArtifact,
    BriefingAudioInfo,
    ClauseMatch,
    CodeChunk,
    CreateRunRequest,
    ExecutionOrigin,
    IsolationPosture,
    PatchAttempt,
    PolicyClause,
    RunState,
    ViolationFinding,
    VoiceDirective,
    ZeroSecretsProof,
    utc_now_iso,
)
from backend.security.hash_chain import (
    GENESIS_HASH,
    build_audit_event,
    compute_stable_digest,
    sha256_bytes,
    sha256_text,
)
from backend.security.patch_guard import build_unified_diff, validate_unified_diff
from backend.security.zero_secrets_probe import build_zero_secrets_proof


class ClauseForkOrchestrator:
    """Coordinates all 5 connectors, sandbox runner, hash chain, and SSE subscribers."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.db = RunDatabase(settings.db_path)
        self.budget = BudgetLedger(self.db, cap_usd=settings.budget_cap_usd)
        self.ledger = HeaderLedger()
        self.http = GatewayHttpClient(self.ledger)

        self.box = BoxClient(settings.gateways, self.http)
        self.pinecone = PineconeClient(settings.gateways, self.http, settings.pinecone_index)
        self.gemini = GeminiClient(settings.gateways, self.http, self.budget, settings.llm_cache_dir)
        self.deepgram = DeepgramClient(
            settings.gateways,
            self.http,
            self.budget,
            settings.audio_cache_dir,
            settings.transcript_cache_dir,
        )
        self.github = GitHubClient(settings.gateways, self.http)
        self.sandbox = SandboxRunner(settings.sandbox_root, timeout_sec=settings.pytest_timeout_sec)

        self._active_live_run_id: str | None = None
        self._subscribers: dict[str, list[asyncio.Queue[AuditEvent | None]]] = {}
        self._voice_directives: dict[str, VoiceDirective] = {}
        self._health_cache: tuple[float, ZeroSecretsProof] | None = None

    def register_voice_directive(self, directive: VoiceDirective) -> None:
        self._voice_directives[directive.voice_note_id] = directive

    def subscribe(self, run_id: str) -> asyncio.Queue[AuditEvent | None]:
        q: asyncio.Queue[AuditEvent | None] = asyncio.Queue(maxsize=256)
        self._subscribers.setdefault(run_id, []).append(q)
        return q

    def unsubscribe(self, run_id: str, q: asyncio.Queue[AuditEvent | None]) -> None:
        if run_id in self._subscribers and q in self._subscribers[run_id]:
            self._subscribers[run_id].remove(q)

    async def get_attestation(self, *, refresh: bool = False) -> ZeroSecretsProof:
        now = time.monotonic()
        if not refresh and self._health_cache and (now - self._health_cache[0]) < 30.0:
            return self._health_cache[1]
        checks = await asyncio.gather(
            self.box.ping(),
            self.pinecone.ping(),
            self.gemini.ping(),
            self.deepgram.ping(),
            self.github.ping(),
        )
        proof = build_zero_secrets_proof(
            self.settings,
            connector_checks=list(checks),
            auth_headers_sent_total=self.ledger.auth_headers_sent_count(),
            gateway_requests_recorded=len(self.ledger.entries()),
            include_exfil_probe=True,
        )
        self._health_cache = (now, proof)
        return proof

    def get_cached_demo_run(self) -> AuditRun | None:
        if self.settings.demo_cache_path.exists():
            try:
                return AuditRun.model_validate_json(
                    self.settings.demo_cache_path.read_text(encoding="utf-8")
                )
            except Exception:
                return None
        return None

    async def ensure_cached_demo_run(self) -> AuditRun:
        cached = self.get_cached_demo_run()
        if cached is not None:
            return cached
        req = CreateRunRequest(mode="LIVE_SEED", simulate_first_pass_rollback=True)
        return await self.execute_run(req, save_as_demo_cache=True)

    def can_start_live_run(self) -> tuple[bool, int, str | None]:
        if self._active_live_run_id is not None:
            return False, 15, f"Live run {self._active_live_run_id} already in progress"
        if not self.budget.can_spend_paid_api():
            return False, 300, "Budget kill-switch (CACHED_ONLY) active; use 1-Click Cached Demo"
        allowed, retry_after = self.db.check_live_rate_limit(
            time.time(),
            self.settings.max_live_runs_per_day,
            self.settings.live_run_cooldown_sec,
        )
        if not allowed:
            return False, retry_after, "Live run rate limit active; use 1-Click Cached Demo"
        return True, 0, None

    async def start_live_run_background(self, req: CreateRunRequest) -> AuditRun:
        run_id = self._new_run_id()
        run = AuditRun(run_id=run_id, mode=req.mode, status=RunState.IDLE)
        self.db.save_run(run)
        self.db.record_live_run_start(run_id, time.time())
        self._active_live_run_id = run_id
        asyncio.create_task(self._run_bg_wrapper(run_id, req))
        return run

    async def _run_bg_wrapper(self, run_id: str, req: CreateRunRequest) -> None:
        try:
            await self.execute_run(req, existing_run_id=run_id)
        finally:
            if self._active_live_run_id == run_id:
                self._active_live_run_id = None

    async def execute_run(
        self,
        req: CreateRunRequest,
        *,
        existing_run_id: str | None = None,
        save_as_demo_cache: bool = False,
    ) -> AuditRun:
        run_id = existing_run_id or self._new_run_id()
        run = self.db.get_run(run_id) or AuditRun(
            run_id=run_id,
            mode="CACHED_DEMO" if save_as_demo_cache else req.mode,
            status=RunState.IDLE,
            isolation_posture=IsolationPosture(),
        )
        events: list[AuditEvent] = []
        prev_hash = GENESIS_HASH
        reserved = self.budget.reserve(LIVE_RUN_PREFLIGHT_BP)

        def emit(state: RunState, event_type: str, actor: str, payload: dict[str, Any]) -> None:
            nonlocal prev_hash
            run.status = state
            ev = build_audit_event(
                seq=len(events) + 1,
                run_id=run_id,
                state=state.value,
                event_type=event_type,
                actor=actor,
                payload=payload,
                prev_hash=prev_hash,
            )
            prev_hash = ev.event_hash
            events.append(ev)
            run.chain_head_hash = prev_hash
            self.db.append_event_and_save_run(ev, run)
            for q in self._subscribers.get(run_id, []):
                if not q.full():
                    q.put_nowait(ev)

        try:
            # 1. Attestation
            attest = await self.get_attestation(refresh=True)
            run.attestation = attest
            emit(
                RunState.ATTEST_ZERO_SECRETS,
                "ZERO_SECRETS_ATTESTED",
                "ENGINE",
                {
                    "env_secret_matches": attest.secret_pattern_matches_in_env,
                    "workspace_secret_matches": attest.secret_pattern_matches_in_workspace,
                    "auth_headers_sent": attest.auth_headers_sent_total,
                },
            )

            # 2. Optional Voice Directive
            clause_filter: set[str] = set()
            if req.voice_note_id and req.voice_note_id in self._voice_directives:
                vd = self._voice_directives[req.voice_note_id]
                run.voice_directive = vd
                clause_filter = set(vd.extracted_clause_filters)
                emit(
                    RunState.VOICE_SCOPE_PARSE,
                    "VOICE_DIRECTIVE_APPLIED",
                    "DEEPGRAM_CONNECTOR",
                    {
                        "voice_note_id": vd.voice_note_id,
                        "filters": sorted(clause_filter),
                        "cache_hit": vd.cache_hit,
                    },
                )

            # 3. Policy Ingestion
            clauses, policy_meta, box_degraded = await self._ingest_policy(req.box_folder_id)
            if box_degraded:
                run.degraded_flags.append("box_read_fallback")
            run.policy_source = policy_meta
            emit(
                RunState.INGESTING_POLICY,
                "POLICY_INGESTED",
                "BOX_CONNECTOR" if not box_degraded else "ENGINE",
                {
                    "provider": policy_meta["provider"],
                    "file_name": policy_meta["file_name"],
                    "clause_count": len(clauses),
                    "injection_canaries_detected": sum(1 for c in clauses if c.injection_detected),
                },
            )

            # 4. Repo Ingestion
            mirror_dir, repo_meta, chunks = await self._ingest_repo(run_id, req.github_repo)
            run.repo_source = repo_meta
            run.scenario_hash = sha256_text(
                f"{policy_meta.get('sha256', '')}|{repo_meta.get('commit_sha', '')}"
            )
            emit(
                RunState.INGESTING_REPO,
                "REPO_INGESTED",
                "GITHUB_CONNECTOR" if repo_meta.get("provider") == "github" else "ENGINE",
                {
                    "provider": repo_meta["provider"],
                    "repo": f"{repo_meta['owner']}/{repo_meta['repo']}",
                    "chunk_count": len(chunks),
                    "code_injections_detected": sum(1 for c in chunks if c.injection_detected),
                },
            )

            # 5. Retrieval (Pinecone 2026-10 -> Local BM25 Fallback)
            active_clauses = [
                c
                for c in clauses
                if not c.is_negative_control and (not clause_filter or c.clause_id in clause_filter)
            ]
            matches, retrieval_backend = await self._index_and_retrieve(
                run_id, active_clauses, chunks
            )
            run.matches = matches
            run.backends["index"] = retrieval_backend
            if retrieval_backend == "LOCAL_BM25_FALLBACK":
                run.degraded_flags.append("pinecone_local_fallback")
            emit(
                RunState.RETRIEVING_CLAUSES,
                "CLAUSES_MATCHED",
                "PINECONE_CONNECTOR" if retrieval_backend.startswith("PINECONE_") else "ENGINE",
                {"match_count": len(matches), "backend": retrieval_backend},
            )

            # 6. Decision Gate (gemini-decision-1 noul -> heuristic fallback)
            findings, gate_backend, any_live_gate = await self._score_findings(run_id, matches, chunks)
            run.findings = findings
            run.backends["gate"] = gate_backend
            if "heuristic" in gate_backend:
                run.degraded_flags.append("decisions_heuristic_fallback")
            emit(
                RunState.SCORING_DECISIONS,
                "DECISIONS_SCORED",
                "GEMINI_CONNECTOR" if any_live_gate else "ENGINE",
                {
                    "violations": sum(1 for f in findings if f.gate_decision == "VIOLATION"),
                    "abstentions": sum(1 for f in findings if f.gate_decision == "ABSTAIN_REVIEW"),
                    "gate_backend": gate_backend,
                    "gateway_called": any_live_gate,
                },
            )

            # 7. Baseline Pytest Execution
            base_wt = self.sandbox.create_worktree(mirror_dir, run_id, "baseline")
            try:
                baseline_ver = self.sandbox.run_tests(
                    wt_path=base_wt, run_id=run_id, phase="BASELINE"
                )
            finally:
                self.sandbox.remove_worktree(mirror_dir, base_wt)
            run.verifications.append(baseline_ver)
            emit(
                RunState.BASELINE_TESTING,
                "BASELINE_TESTS_COMPLETED",
                "SANDBOX_RUNNER",
                {
                    "exit_code": baseline_ver.pytest_exit_code,
                    "tests_total": baseline_ver.tests_total,
                    "tests_passed": baseline_ver.tests_passed,
                    "tests_failed": baseline_ver.tests_failed,
                    "failed_node_ids": baseline_ver.failed_node_ids,
                },
            )

            # 8. Patch Synthesis, Sandbox Verification & Genuine Rollback Loop
            cumulative_dir = self.sandbox.create_worktree(mirror_dir, run_id, "cumulative")
            try:
                current_failed = list(baseline_ver.failed_node_ids)
                for finding in [f for f in findings if f.gate_decision == "VIOLATION"]:
                    clause = next(c for c in clauses if c.clause_id == finding.clause_id)
                    target_file = cumulative_dir / finding.code_file
                    if not target_file.exists():
                        continue

                    prev_trace: str | None = None
                    for attempt_num in range(1, self.settings.max_patch_attempts + 1):
                        strategy = (
                            "MINIMAL_FIRST_PASS" if attempt_num == 1 else "DIAGNOSTIC_GUIDED_RETRY"
                        )
                        file_content = target_file.read_text(encoding="utf-8")
                        diff_text, model_used, origin, gw_called, prompt_sha = (
                            await self._generate_candidate_diff(
                                clause=clause,
                                rel_path=finding.code_file,
                                file_content=file_content,
                                attempt_num=attempt_num,
                                simulate_rollback=req.simulate_first_pass_rollback,
                                prev_trace=prev_trace,
                            )
                        )
                        emit(
                            RunState.PATCH_SYNTHESIS,
                            "PATCH_SYNTHESIZED",
                            "GEMINI_CONNECTOR" if gw_called else "ENGINE",
                            {
                                "clause_id": finding.clause_id,
                                "attempt_number": attempt_num,
                                "strategy": strategy,
                                "model_used": model_used,
                                "execution_origin": origin,
                                "gateway_called": gw_called,
                                "diff_sha256": sha256_text(diff_text),
                            },
                        )

                        attempt_id = f"att_{finding.clause_id.lower()}_{attempt_num}"
                        att_wt = self.sandbox.create_worktree(mirror_dir, run_id, attempt_id)
                        (att_wt / finding.code_file).write_text(file_content, encoding="utf-8")

                        guard = validate_unified_diff(
                            diff_text, att_wt, max_changed_lines=self.settings.max_diff_changed_lines
                        )
                        applied_ok, apply_err = self.sandbox.apply_patch_safely(
                            att_wt, diff_text, max_changed_lines=self.settings.max_diff_changed_lines
                        )

                        if not applied_ok:
                            rb_ok, rb_ms = self.sandbox.remove_worktree(mirror_dir, att_wt)
                            blocked = (apply_err or "").startswith("BLOCKED_BY_GUARD") or not guard.passed
                            outcome = "BLOCKED_BY_GUARD" if blocked else "ROLLED_BACK_APPLY_FAIL"
                            attempt = PatchAttempt(
                                attempt_id=attempt_id,
                                finding_id=finding.finding_id,
                                clause_id=finding.clause_id,
                                attempt_number=attempt_num,
                                strategy_label=strategy,  # type: ignore[arg-type]
                                model_used=model_used,
                                execution_origin=origin,
                                gateway_called=gw_called,
                                prompt_sha256=prompt_sha,
                                unified_diff=diff_text,
                                diff_sha256=sha256_text(diff_text),
                                files_touched=guard.files_touched,
                                lines_added=guard.lines_added,
                                lines_removed=guard.lines_removed,
                                security_guard_passed=not blocked,
                                security_guard_reason=apply_err if blocked else guard.reason,
                                sandbox_worktree_id=attempt_id,
                                outcome=outcome,  # type: ignore[arg-type]
                                rollback_confirmed=rb_ok,
                                rollback_ms=rb_ms,
                                discarded_reason=apply_err,
                            )
                            run.patch_attempts.append(attempt)
                            emit(
                                RunState.ROLLBACK_REJECTED,
                                "PATCH_ROLLED_BACK",
                                "SANDBOX_RUNNER",
                                {
                                    "attempt_id": attempt_id,
                                    "outcome": outcome,
                                    "rollback_confirmed": rb_ok,
                                    "reason": apply_err,
                                },
                            )
                            prev_trace = apply_err
                            continue

                        ver = self.sandbox.run_tests(
                            wt_path=att_wt,
                            run_id=run_id,
                            phase="POST_PATCH",
                            attempt_id=attempt_id,
                            baseline_failed=current_failed,
                        )
                        run.verifications.append(ver)

                        clause_still_failing = any(
                            self._test_belongs_to_clause(node, finding.clause_id)
                            for node in ver.failed_node_ids
                        )
                        improved = len(ver.fixed_node_ids) > 0 and not ver.regressed_node_ids
                        accepted = improved and not clause_still_failing

                        if accepted:
                            target_file.write_text(
                                (att_wt / finding.code_file).read_text(encoding="utf-8"),
                                encoding="utf-8",
                            )
                            self.sandbox.remove_worktree(mirror_dir, att_wt)
                            current_failed = list(ver.failed_node_ids)
                            finding.resolution_status = "PATCHED_VERIFIED"
                            finding.accepted_attempt_id = attempt_id
                            attempt = PatchAttempt(
                                attempt_id=attempt_id,
                                finding_id=finding.finding_id,
                                clause_id=finding.clause_id,
                                attempt_number=attempt_num,
                                strategy_label=strategy,  # type: ignore[arg-type]
                                model_used=model_used,
                                execution_origin=origin,
                                gateway_called=gw_called,
                                prompt_sha256=prompt_sha,
                                unified_diff=diff_text,
                                diff_sha256=sha256_text(diff_text),
                                files_touched=guard.files_touched,
                                lines_added=guard.lines_added,
                                lines_removed=guard.lines_removed,
                                security_guard_passed=True,
                                sandbox_worktree_id=attempt_id,
                                outcome="ACCEPTED",
                                rollback_confirmed=False,
                                verification=ver,
                            )
                            run.patch_attempts.append(attempt)
                            emit(
                                RunState.PATCH_ACCEPTED,
                                "PATCH_VERIFIED_COMMITTED",
                                "SANDBOX_RUNNER",
                                {
                                    "attempt_id": attempt_id,
                                    "clause_id": finding.clause_id,
                                    "fixed_tests": ver.fixed_node_ids,
                                    "tests_passed": ver.tests_passed,
                                    "tests_failed": ver.tests_failed,
                                },
                            )
                            break

                        rb_ok, rb_ms = self.sandbox.remove_worktree(mirror_dir, att_wt)
                        reason = (
                            f"Clause {finding.clause_id} tests still failing: "
                            f"{[n for n in ver.failed_node_ids if self._test_belongs_to_clause(n, finding.clause_id)] or ver.failed_node_ids[:2]}"
                        )
                        attempt = PatchAttempt(
                            attempt_id=attempt_id,
                            finding_id=finding.finding_id,
                            clause_id=finding.clause_id,
                            attempt_number=attempt_num,
                            strategy_label=strategy,  # type: ignore[arg-type]
                            model_used=model_used,
                            execution_origin=origin,
                            gateway_called=gw_called,
                            prompt_sha256=prompt_sha,
                            unified_diff=diff_text,
                            diff_sha256=sha256_text(diff_text),
                            files_touched=guard.files_touched,
                            lines_added=guard.lines_added,
                            lines_removed=guard.lines_removed,
                            security_guard_passed=True,
                            sandbox_worktree_id=attempt_id,
                            outcome="ROLLED_BACK_TEST_FAIL",
                            rollback_confirmed=rb_ok,
                            rollback_ms=rb_ms,
                            discarded_reason=reason,
                            verification=ver,
                        )
                        run.patch_attempts.append(attempt)
                        emit(
                            RunState.ROLLBACK_REJECTED,
                            "PATCH_ROLLED_BACK",
                            "SANDBOX_RUNNER",
                            {
                                "attempt_id": attempt_id,
                                "clause_id": finding.clause_id,
                                "rollback_confirmed": rb_ok,
                                "failed_tests": ver.failed_node_ids,
                                "reason": reason,
                            },
                        )
                        prev_trace = ver.stdout_excerpt[-1200:]

                    if finding.resolution_status == "OPEN":
                        finding.resolution_status = "UNRESOLVED"

                final_ver = self.sandbox.run_tests(
                    wt_path=cumulative_dir,
                    run_id=run_id,
                    phase="FINAL_COMBINED",
                    baseline_failed=baseline_ver.failed_node_ids,
                )
                run.verifications.append(final_ver)
            finally:
                self.sandbox.remove_worktree(mirror_dir, cumulative_dir)

            run.summary_metrics = {
                "clauses_checked": len(clauses),
                "violations_found": sum(1 for f in findings if f.gate_decision == "VIOLATION"),
                "abstentions": sum(1 for f in findings if f.gate_decision == "ABSTAIN_REVIEW"),
                "patches_attempted": len(run.patch_attempts),
                "patches_rolled_back": sum(1 for a in run.patch_attempts if a.rollback_confirmed),
                "patches_verified": sum(1 for a in run.patch_attempts if a.outcome == "ACCEPTED"),
                "baseline_tests_failed": baseline_ver.tests_failed,
                "final_tests_passed": final_ver.tests_passed,
                "final_tests_total": final_ver.tests_total,
            }

            # 9. Deepgram Executive Briefing (cached WAV)
            script_text = build_deterministic_briefing_script(run)
            wav_bytes: bytes | None = None
            try:
                wav_path, script_sha, cache_hit = await self.deepgram.synthesize_briefing(script_text)
                wav_bytes = wav_path.read_bytes()
                run.briefing_audio = BriefingAudioInfo(
                    script_text=script_text,
                    script_sha256=script_sha,
                    cache_hit=cache_hit,
                    wav_size_bytes=len(wav_bytes),
                    duration_sec_est=max(10, len(script_text.split()) // 3),
                    local_url=f"/api/runs/{run_id}/audio",
                    status="READY",
                )
                run.backends["tts"] = "DEEPGRAM_AURA_2_THALIA"
                emit(
                    RunState.SYNTHESIZING_BRIEFING,
                    "BRIEFING_SYNTHESIZED",
                    "DEEPGRAM_CONNECTOR",
                    {"cache_hit": cache_hit, "wav_bytes": len(wav_bytes)},
                )
            except Exception as exc:
                run.degraded_flags.append("tts_unavailable")
                run.backends["tts"] = "SKIPPED"
                run.briefing_audio = BriefingAudioInfo(
                    script_text=script_text,
                    script_sha256=sha256_text(script_text),
                    cache_hit=False,
                    wav_size_bytes=0,
                    duration_sec_est=0,
                    local_url="",
                    status="UNAVAILABLE",
                )
                emit(
                    RunState.SYNTHESIZING_BRIEFING,
                    "BRIEFING_SKIPPED",
                    "ENGINE",
                    {"reason": str(exc)[:140]},
                )

            run.header_ledger = self.ledger.entries()
            run.budget = self.budget.record_call("compute_run", cached=False)
            run.stable_digest = compute_stable_digest(events)
            dossier_dir = self.settings.dossiers_dir / run_id
            artifacts = build_dossier_files(
                run=run, events=events, dossier_dir=dossier_dir, wav_bytes=wav_bytes
            )

            # 10. Upload Dossier to Box
            if self.settings.gateways.get("box"):
                try:
                    reports_root = await self.box.ensure_folder(
                        self.settings.box_reports_folder_name, "0"
                    )
                    folder_name = f"{run.repo_source.get('repo', 'fintech-pay-core')}__{run_id}"
                    run_folder_id = await self.box.ensure_folder(folder_name, reports_root)
                    uploaded: list[BoxUploadedArtifact] = []
                    for fname, (raw, mime) in artifacts.items():
                        fid, reused = await self.box.upload_file(
                            file_name=fname,
                            parent_folder_id=run_folder_id,
                            file_bytes=raw,
                            content_type=mime,
                        )
                        uploaded.append(
                            BoxUploadedArtifact(
                                name=fname,
                                box_file_id=fid,
                                size_bytes=len(raw),
                                sha256=sha256_bytes(raw),
                                reused_existing=reused,
                            )
                        )
                        if fname.endswith(".wav") and run.briefing_audio:
                            run.briefing_audio.box_file_id = fid
                    run.box_dossier = BoxDossierManifest(
                        folder_id=run_folder_id,
                        folder_name=f"{self.settings.box_reports_folder_name}/{folder_name}",
                        uploaded_files=uploaded,
                        chain_head_hash=run.chain_head_hash,
                        stable_digest=run.stable_digest,
                    )
                    emit(
                        RunState.PUBLISHING_BOX_DOSSIER,
                        "BOX_DOSSIER_UPLOADED",
                        "BOX_CONNECTOR",
                        {"folder_name": folder_name, "file_count": len(uploaded)},
                    )
                except Exception as exc:
                    run.degraded_flags.append("box_upload_failed")
                    emit(
                        RunState.PUBLISHING_BOX_DOSSIER,
                        "BOX_UPLOAD_DEGRADED",
                        "BOX_CONNECTOR",
                        {"reason": str(exc)[:140]},
                    )
            else:
                run.degraded_flags.append("box_unconfigured_local_dossier_only")

            terminal = RunState.COMPLETED_DEGRADED if run.degraded_flags else RunState.COMPLETED
            run.completed_at_utc = utc_now_iso()
            emit(
                terminal,
                "RUN_FINALIZED",
                "ENGINE",
                {
                    "status": terminal.value,
                    "degraded_flags": run.degraded_flags,
                    "violations_verified": run.summary_metrics.get("patches_verified", 0),
                },
            )
            run.stable_digest = compute_stable_digest(events)
            self.db.save_run(run)

            if save_as_demo_cache:
                self.settings.demo_cache_path.write_text(
                    run.model_dump_json(indent=2), encoding="utf-8"
                )
            return run
        except Exception as exc:
            run.error_message = str(exc)[:300]
            run.completed_at_utc = utc_now_iso()
            emit(RunState.FAILED, "RUN_FAILED", "ENGINE", {"error": run.error_message})
            return run
        finally:
            if reserved:
                self.budget.release_reservation(LIVE_RUN_PREFLIGHT_BP)
            for q in self._subscribers.get(run_id, []):
                if not q.full():
                    q.put_nowait(None)

    async def _ingest_policy(
        self, box_folder_id: str | None
    ) -> tuple[list[PolicyClause], dict[str, Any], bool]:
        if self.settings.gateways.get("box"):
            try:
                folder_id = box_folder_id or await self.box.ensure_folder(
                    self.settings.box_policies_folder_name, "0"
                )
                items = await self.box.list_folder_items(folder_id)
                policy_files = [
                    i
                    for i in items
                    if i.get("type") == "file"
                    and str(i.get("name", "")).lower().endswith((".md", ".txt", ".pdf"))
                ]
                if policy_files:
                    target = policy_files[0]
                    raw = await self.box.download_file(str(target["id"]))
                    text = extract_text_locally(raw, str(target["name"]))
                    clauses = parse_policy_clauses(
                        text, box_file_id=str(target["id"]), box_file_name=str(target["name"])
                    )
                    return (
                        clauses,
                        {
                            "provider": "box",
                            "box_file_id": str(target["id"]),
                            "file_name": str(target["name"]),
                            "sha256": sha256_bytes(raw),
                            "total_clauses": len(clauses),
                        },
                        False,
                    )
            except Exception:
                pass

        seed_policy = (
            self.settings.repo_root
            / "seed_data"
            / "policies"
            / "FIN-SEC-2026_Payment_Security_Policy.md"
        )
        raw = seed_policy.read_bytes()
        text = extract_text_locally(raw, seed_policy.name)
        clauses = parse_policy_clauses(text, box_file_id="seed_local", box_file_name=seed_policy.name)
        return (
            clauses,
            {
                "provider": "seed",
                "box_file_id": "seed_local",
                "file_name": seed_policy.name,
                "sha256": sha256_bytes(raw),
                "total_clauses": len(clauses),
            },
            True,
        )

    async def _ingest_repo(
        self, run_id: str, github_repo: str | None
    ) -> tuple[Path, dict[str, Any], list[CodeChunk]]:
        seed_repo_dir = self.settings.repo_root / "seed_data" / "fintech_pay_core"
        mirror_dir = self.settings.mirrors_dir / f"{run_id}_repo"
        owner, repo_name = "GaneshEiGo", "fintech-pay-core"

        if github_repo and "/" in github_repo and self.settings.gateways.get("github"):
            owner, repo_name = github_repo.strip().split("/", 1)
            try:
                meta = await self.github.get_repo_metadata(owner, repo_name)
                ref = str(meta.get("default_branch", "main"))
                py_files = await self.github.fetch_python_files(owner, repo_name, ref=ref)
                if py_files:
                    tmp_src = self.settings.mirrors_dir / f"{run_id}_src"
                    tmp_src.mkdir(parents=True, exist_ok=True)
                    for rel, content in py_files.items():
                        dest = (tmp_src / rel).resolve()
                        if dest.is_relative_to(tmp_src.resolve()):
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_text(content, encoding="utf-8")
                    commit_sha = self.sandbox.init_git_mirror(tmp_src, mirror_dir)
                    chunks = self._chunk_repo_dir(mirror_dir)
                    return (
                        mirror_dir,
                        {
                            "provider": "github",
                            "owner": owner,
                            "repo": repo_name,
                            "commit_sha": commit_sha,
                            "python_files_scanned": len(py_files),
                        },
                        chunks,
                    )
            except Exception:
                pass

        commit_sha = self.sandbox.init_git_mirror(seed_repo_dir, mirror_dir)
        chunks = self._chunk_repo_dir(mirror_dir)
        return (
            mirror_dir,
            {
                "provider": "seed",
                "owner": owner,
                "repo": repo_name,
                "commit_sha": commit_sha,
                "python_files_scanned": len({c.file_path for c in chunks}),
            },
            chunks,
        )

    @staticmethod
    def _chunk_repo_dir(repo_dir: Path) -> list[CodeChunk]:
        chunks: list[CodeChunk] = []
        for py_file in sorted(repo_dir.rglob("*.py")):
            rel = py_file.relative_to(repo_dir).as_posix()
            if rel.startswith("tests/") or py_file.name.startswith("test_"):
                continue
            chunks.extend(chunk_python_source(rel, py_file.read_text(encoding="utf-8")))
        return chunks

    async def _index_and_retrieve(
        self, run_id: str, clauses: list[PolicyClause], chunks: list[CodeChunk]
    ) -> tuple[list[ClauseMatch], str]:
        run_tag = "seed-v2"
        if self.settings.gateways.get("pinecone"):
            try:
                await self.pinecone.upsert_clauses(clauses, run_tag=run_tag)
                best_by_clause: dict[str, tuple[float, PolicyClause, CodeChunk, dict[str, Any]]] = {}
                engine_label = self.pinecone.retrieval_mode_label
                top_k = min(max(len(clauses), 5), 10)
                for chunk in chunks:
                    hits, engine_label = await self.pinecone.search_clauses(
                        query_text=f"{chunk.symbol_name}\n{chunk.code_text}",
                        run_tag=run_tag,
                        top_k=top_k,
                    )
                    for hit in hits:
                        cid = str(hit.get("clause_id") or "")
                        if not cid:
                            continue
                        clause = next((c for c in clauses if c.clause_id == cid), None)
                        if not clause:
                            continue
                        raw_score = float(hit.get("_score", 0.0))
                        prev = best_by_clause.get(cid)
                        if prev is None or raw_score > prev[0]:
                            best_by_clause[cid] = (raw_score, clause, chunk, hit)
                matches: list[ClauseMatch] = []
                for cid in sorted(best_by_clause):
                    raw_score, clause, chunk, hit = best_by_clause[cid]
                    if raw_score <= 0.0:
                        continue
                    norm_score = raw_score / (raw_score + 1.0)
                    matches.append(
                        ClauseMatch(
                            match_id=f"m_{sha256_text(cid + chunk.chunk_id)[:12]}",
                            run_id=run_id,
                            clause_id=clause.clause_id,
                            clause_title=clause.title,
                            clause_text=clause.body,
                            box_file_id=str(hit.get("box_file_id", clause.box_file_id)),
                            box_file_name=str(hit.get("box_file_name", clause.box_file_name)),
                            chunk_sha256=clause.chunk_sha256,
                            code_file=chunk.file_path,
                            symbol_name=chunk.symbol_name,
                            line_start=chunk.line_start,
                            line_end=chunk.line_end,
                            retrieval_engine=engine_label,  # type: ignore[arg-type]
                            score_bp=max(1000, min(9900, int(round(norm_score * 10000)))),
                        )
                    )
                if matches:
                    return matches, engine_label
            except Exception:
                pass

        bm25_hits = bm25_match_clauses_to_chunks(clauses, chunks, top_k=1)
        matches = [
            ClauseMatch(
                match_id=f"m_{sha256_text(c.clause_id + ch.chunk_id)[:12]}",
                run_id=run_id,
                clause_id=c.clause_id,
                clause_title=c.title,
                clause_text=c.body,
                box_file_id=c.box_file_id,
                box_file_name=c.box_file_name,
                chunk_sha256=c.chunk_sha256,
                code_file=ch.file_path,
                symbol_name=ch.symbol_name,
                line_start=ch.line_start,
                line_end=ch.line_end,
                retrieval_engine="LOCAL_BM25_FALLBACK",
                score_bp=score_bp,
            )
            for c, ch, score_bp in bm25_hits
        ]
        return matches, "LOCAL_BM25_FALLBACK"

    async def _score_findings(
        self, run_id: str, matches: list[ClauseMatch], chunks: list[CodeChunk]
    ) -> tuple[list[ViolationFinding], str, bool]:
        chunk_by_key = {(c.file_path, c.symbol_name): c for c in chunks}
        findings: list[ViolationFinding] = []
        backend_used = "local_heuristic_gate"
        any_live = False

        for m in matches:
            ch = chunk_by_key.get((m.code_file, m.symbol_name))
            code_text = ch.code_text if ch else ""
            inj_flag = bool(ch.injection_detected) if ch else False
            scored: dict[str, Any] | None = None

            if self.settings.gateways.get("gemini"):
                try:
                    scored = await self.gemini.evaluate_violation_gate(
                        clause_id=m.clause_id,
                        clause_text=m.clause_text,
                        code_file=m.code_file,
                        code_text=code_text,
                    )
                    backend_used = str(scored["decision_model"])
                    any_live = any_live or bool(scored.get("gateway_called"))
                except Exception:
                    scored = None

            if scored is None:
                backend_used = "local_heuristic_gate"
                scored = self._heuristic_gate(m.clause_id, code_text)

            findings.append(
                ViolationFinding(
                    finding_id=f"f_{sha256_text(m.match_id)[:12]}",
                    run_id=run_id,
                    match_id=m.match_id,
                    clause_id=m.clause_id,
                    code_file=m.code_file,
                    symbol_name=m.symbol_name,
                    line_start=m.line_start,
                    line_end=m.line_end,
                    decision_model=str(scored["decision_model"]),
                    execution_origin=scored.get("execution_origin", "DETERMINISTIC_SEED"),
                    gateway_called=bool(scored.get("gateway_called", False)),
                    p_violation_bp=int(scored["p_violation_bp"]),
                    noul_raw=scored.get("noul_raw"),
                    input_tokens=int(scored.get("input_tokens", 0)),
                    output_tokens=int(scored.get("output_tokens", 0)),
                    severity_choice=scored["severity_choice"],
                    severity_confidence_bp=int(scored["severity_confidence_bp"]),
                    evidence_rubric_bp=int(scored["evidence_rubric_bp"]),
                    gate_decision=scored["gate_decision"],
                    rationale=str(scored["rationale"]),
                    injection_flag=inj_flag,
                    resolution_status="OPEN" if scored["gate_decision"] == "VIOLATION" else "COMPLIANT",
                )
            )
        return findings, backend_used, any_live

    @staticmethod
    def _heuristic_gate(clause_id: str, code_text: str) -> dict[str, Any]:
        is_bad = False
        reason = "Heuristic compliance check passed."
        if clause_id == "FIN-SEC-01" and "compare_digest" not in code_text:
            is_bad = True
            reason = "Webhook signature uses non-constant-time == and skips 300s timestamp replay check."
        elif clause_id == "FIN-SEC-02" and "IdempotencyConflictError" not in code_text:
            is_bad = True
            reason = "process_charge appends to ledger before deduplicating and omits payload fingerprint conflict guard."
        elif clause_id == "FIN-SEC-03" and "mask_card_number(card_number)" not in code_text and "card_number" in code_text:
            is_bad = True
            reason = "Decline error and logger emit raw unmasked PAN card_number."
        p_bp = 9400 if is_bad else 1200
        return {
            "decision_model": "local_heuristic_gate",
            "execution_origin": "DETERMINISTIC_SEED",
            "gateway_called": False,
            "p_violation_bp": p_bp,
            "noul_raw": round(p_bp / 10000, 4),
            "input_tokens": 0,
            "output_tokens": 0,
            "severity_choice": "CRITICAL" if clause_id != "FIN-SEC-02" else "HIGH",
            "severity_confidence_bp": 9100 if is_bad else 8800,
            "evidence_rubric_bp": 480 if is_bad else 180,
            "gate_decision": "VIOLATION" if is_bad else "COMPLIANT",
            "rationale": reason,
        }

    async def _generate_candidate_diff(
        self,
        *,
        clause: PolicyClause,
        rel_path: str,
        file_content: str,
        attempt_num: int,
        simulate_rollback: bool,
        prev_trace: str | None,
    ) -> tuple[str, str, ExecutionOrigin, bool, str]:
        """Return (diff_text, model_used, execution_origin, gateway_called, prompt_sha256)."""
        # Controlled Attempt #1 minimal pass on FIN-SEC-02 (honestly labeled DETERMINISTIC_SEED!)
        if simulate_rollback and clause.clause_id == "FIN-SEC-02" and attempt_num == 1:
            old_s, new_s = SEED_PATCHES["FIN-SEC-02"]["minimal_trap"]
            if old_s in file_content:
                diff = build_unified_diff(rel_path, file_content, file_content.replace(old_s, new_s, 1))
                return (
                    diff,
                    "deterministic_seed_patcher:minimal_first_pass",
                    "DETERMINISTIC_SEED",
                    False,
                    sha256_text(f"seed:minimal_trap:{clause.clause_id}"),
                )

        if self.settings.gateways.get("gemini"):
            try:
                diff, model_used, prompt_sha, gw_called = await self.gemini.synthesize_patch(
                    clause_id=clause.clause_id,
                    clause_text=clause.body,
                    rel_path=rel_path,
                    file_content=file_content,
                    attempt_number=attempt_num,
                    previous_failure_trace=prev_trace,
                )
                origin: ExecutionOrigin = "LIVE_GATEWAY" if gw_called else "CACHED_REPLAY"
                return diff, model_used, origin, gw_called, prompt_sha
            except Exception:
                pass

        if clause.clause_id in SEED_PATCHES:
            old_s, new_s = SEED_PATCHES[clause.clause_id]["verified"]
            if old_s in file_content:
                diff = build_unified_diff(rel_path, file_content, file_content.replace(old_s, new_s, 1))
                return (
                    diff,
                    "deterministic_seed_patcher",
                    "DETERMINISTIC_SEED",
                    False,
                    sha256_text(f"seed:verified:{clause.clause_id}"),
                )
        return "", "none", "DETERMINISTIC_SEED", False, ""

    @staticmethod
    def _test_belongs_to_clause(node_id: str, clause_id: str) -> bool:
        low = node_id.lower()
        if clause_id == "FIN-SEC-01":
            return "webhook" in low
        if clause_id == "FIN-SEC-02":
            return "idempotency" in low
        if clause_id == "FIN-SEC-03":
            return "pan" in low or "decline" in low or "mask" in low
        return False

    @staticmethod
    def _new_run_id() -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        return f"cf_{stamp}_{uuid.uuid4().hex[:6]}"