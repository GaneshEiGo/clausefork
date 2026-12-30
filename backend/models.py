"""Strict Pydantic v2 data contracts for ClauseFork v2 (OpenAPI-aligned)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class RunState(str, Enum):
    IDLE = "IDLE"
    ATTEST_ZERO_SECRETS = "ATTEST_ZERO_SECRETS"
    VOICE_SCOPE_PARSE = "VOICE_SCOPE_PARSE"
    INGESTING_POLICY = "INGESTING_POLICY"
    INGESTING_REPO = "INGESTING_REPO"
    INDEXING_PINECONE = "INDEXING_PINECONE"
    RETRIEVING_CLAUSES = "RETRIEVING_CLAUSES"
    SCORING_DECISIONS = "SCORING_DECISIONS"
    BASELINE_TESTING = "BASELINE_TESTING"
    PATCH_SYNTHESIS = "PATCH_SYNTHESIS"
    SANDBOX_PATCHING = "SANDBOX_PATCHING"
    SANDBOX_TESTING = "SANDBOX_TESTING"
    ROLLBACK_REJECTED = "ROLLBACK_REJECTED"
    PATCH_ACCEPTED = "PATCH_ACCEPTED"
    SYNTHESIZING_BRIEFING = "SYNTHESIZING_BRIEFING"
    PUBLISHING_BOX_DOSSIER = "PUBLISHING_BOX_DOSSIER"
    COMPLETED = "COMPLETED"
    COMPLETED_DEGRADED = "COMPLETED_DEGRADED"
    FAILED = "FAILED"


TERMINAL_STATES = frozenset(
    {RunState.COMPLETED, RunState.COMPLETED_DEGRADED, RunState.FAILED}
)

ExecutionOrigin = Literal["LIVE_GATEWAY", "DETERMINISTIC_SEED", "CACHED_REPLAY"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IsolationPosture(StrictModel):
    worktree_isolated: bool = True
    stripped_env: bool = True
    rlimits_enforced: bool = True
    ast_static_egress_guard: bool = True
    pytest_autoload_disabled: bool = True
    kernel_netns_available: bool = False
    summary: str = (
        "git worktree + env -i + RLIMIT + AST static egress guard "
        "(kernel unshare -n unavailable on Sprite)"
    )


class PolicyClause(StrictModel):
    clause_id: str
    title: str
    body: str
    box_file_id: str
    box_file_name: str
    section: str = ""
    severity_hint: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"
    chunk_sha256: str
    tags: list[str] = Field(default_factory=list)
    is_negative_control: bool = False
    injection_detected: bool = False


class CodeChunk(StrictModel):
    chunk_id: str
    file_path: str
    symbol_name: str
    line_start: int
    line_end: int
    code_text: str
    text_sha256: str
    injection_detected: bool = False


class ClauseMatch(StrictModel):
    match_id: str
    run_id: str
    clause_id: str
    clause_title: str
    clause_text: str
    box_file_id: str
    box_file_name: str
    chunk_sha256: str
    code_file: str
    symbol_name: str
    line_start: int
    line_end: int
    retrieval_engine: Literal[
        "PINECONE_2026_10_HYBRID",
        "PINECONE_2026_10_BM25",
        "LOCAL_BM25_FALLBACK",
    ]
    score_bp: int = Field(ge=0, le=10000)


class ViolationFinding(StrictModel):
    finding_id: str
    run_id: str
    match_id: str
    clause_id: str
    code_file: str
    symbol_name: str
    line_start: int
    line_end: int
    decision_model: str
    execution_origin: ExecutionOrigin = "DETERMINISTIC_SEED"
    gateway_called: bool = False
    p_violation_bp: int = Field(ge=0, le=10000)
    noul_raw: float | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    severity_choice: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    severity_confidence_bp: int = Field(ge=0, le=10000)
    evidence_rubric_bp: int = Field(ge=100, le=500)
    gate_decision: Literal["VIOLATION", "ABSTAIN_REVIEW", "COMPLIANT"]
    rationale: str
    injection_flag: bool = False
    resolution_status: Literal[
        "OPEN", "PATCHED_VERIFIED", "UNRESOLVED", "ABSTAINED", "COMPLIANT"
    ] = "OPEN"
    accepted_attempt_id: str | None = None


class VerificationResult(StrictModel):
    verification_id: str
    run_id: str
    attempt_id: str | None = None
    phase: Literal["BASELINE", "POST_PATCH", "FINAL_COMBINED"]
    pytest_exit_code: int
    tests_total: int
    tests_passed: int
    tests_failed: int
    tests_errored: int = 0
    failed_node_ids: list[str] = Field(default_factory=list)
    fixed_node_ids: list[str] = Field(default_factory=list)
    regressed_node_ids: list[str] = Field(default_factory=list)
    duration_ms: int
    stdout_excerpt: str = ""
    transcript_sha256: str


class PatchAttempt(StrictModel):
    attempt_id: str
    finding_id: str
    clause_id: str
    attempt_number: int = Field(ge=1, le=3)
    strategy_label: Literal["MINIMAL_FIRST_PASS", "DIAGNOSTIC_GUIDED_RETRY"]
    model_used: str
    execution_origin: ExecutionOrigin = "DETERMINISTIC_SEED"
    gateway_called: bool = False
    prompt_sha256: str = ""
    unified_diff: str
    diff_sha256: str
    files_touched: list[str] = Field(default_factory=list)
    lines_added: int = 0
    lines_removed: int = 0
    security_guard_passed: bool
    security_guard_reason: str | None = None
    sandbox_worktree_id: str
    outcome: Literal[
        "ACCEPTED",
        "ROLLED_BACK_TEST_FAIL",
        "ROLLED_BACK_APPLY_FAIL",
        "BLOCKED_BY_GUARD",
    ]
    rollback_confirmed: bool = False
    rollback_ms: int = 0
    discarded_reason: str | None = None
    verification: VerificationResult | None = None


class AuditEvent(StrictModel):
    seq: int = Field(ge=1)
    run_id: str
    timestamp_utc: str
    state: str
    event_type: str
    actor: Literal[
        "ENGINE",
        "BOX_CONNECTOR",
        "PINECONE_CONNECTOR",
        "GEMINI_CONNECTOR",
        "DEEPGRAM_CONNECTOR",
        "GITHUB_CONNECTOR",
        "SANDBOX_RUNNER",
    ]
    payload: dict[str, Any] = Field(default_factory=dict)
    payload_sha256: str
    prev_hash: str
    event_hash: str


class HeaderLedgerEntry(StrictModel):
    seq: int
    connector: str
    method: str
    path: str
    status_code: int
    latency_ms: int
    attempts: int = 1
    headers_sent: list[str]
    auth_header_sent: bool = False
    cached: bool = False


class ConnectorHealth(StrictModel):
    name: str
    gateway_host_masked: str
    auth_header_sent_by_vm: bool = False
    status: Literal["OK", "DEGRADED", "UNCONFIGURED"]
    latency_ms: int
    attempts: int = 1
    recovered_after_retry: bool = False
    proof_detail: str


class ExfiltrationProbeResult(StrictModel):
    probed_at_utc: str
    attempted_env_dump_leaks: int
    attempted_gateway_config_read_blocked: bool
    subprocess_env_keys: list[str]
    verdict: Literal["ZERO_LEAK_CONFIRMED", "LEAK_DETECTED"]


class ZeroSecretsProof(StrictModel):
    checked_at_utc: str
    env_vars_scanned_count: int
    secret_pattern_matches_in_env: int
    workspace_files_scanned_count: int
    secret_pattern_matches_in_workspace: int
    workspace_total_pattern_occurrences: int = 0
    skipped_large_files_count: int = 0
    git_tracked_secret_files: int
    gateways_env_exists: bool
    gateways_env_mode: str | None
    auth_headers_sent_total: int
    gateway_requests_recorded: int
    connector_live_checks: list[ConnectorHealth] = Field(default_factory=list)
    sandbox_exfil_probe: ExfiltrationProbeResult | None = None


class VoiceDirective(StrictModel):
    voice_note_id: str
    filename: str
    transcript: str
    extracted_clause_filters: list[str] = Field(default_factory=list)
    deepgram_model: str = "nova-3"
    cache_hit: bool = False


class BoxUploadedArtifact(StrictModel):
    name: str
    box_file_id: str
    size_bytes: int
    sha256: str
    reused_existing: bool = False


class BoxDossierManifest(StrictModel):
    folder_id: str
    folder_name: str
    uploaded_files: list[BoxUploadedArtifact] = Field(default_factory=list)
    chain_head_hash: str
    stable_digest: str


class BriefingAudioInfo(StrictModel):
    script_text: str
    script_sha256: str
    cache_hit: bool
    wav_size_bytes: int
    duration_sec_est: int
    local_url: str
    box_file_id: str | None = None
    status: Literal["READY", "SKIPPED", "UNAVAILABLE"] = "READY"


class BudgetSnapshot(StrictModel):
    cap_usd_bp: int = 8000
    est_spent_usd_bp: int = 0
    reserved_usd_bp: int = 0
    reconciled_usd_bp: int | None = None
    llm_calls: int = 0
    tts_calls: int = 0
    stt_calls: int = 0
    input_tokens_total: int = 0
    output_tokens_total: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    kill_switch_level: Literal["NORMAL", "TTS_LIMITED", "GATES_CAPPED", "PRO_CAPPED", "CACHED_ONLY"] = "NORMAL"


class AuditRun(StrictModel):
    run_id: str
    mode: Literal["CACHED_DEMO", "LIVE_SEED", "LIVE_CUSTOM"]
    status: RunState = RunState.IDLE
    scenario_hash: str = ""
    created_at_utc: str = Field(default_factory=utc_now_iso)
    completed_at_utc: str | None = None
    policy_source: dict[str, Any] = Field(default_factory=dict)
    repo_source: dict[str, Any] = Field(default_factory=dict)
    isolation_posture: IsolationPosture = Field(default_factory=IsolationPosture)
    voice_directive: VoiceDirective | None = None
    summary_metrics: dict[str, int] = Field(default_factory=dict)
    backends: dict[str, str] = Field(default_factory=dict)
    matches: list[ClauseMatch] = Field(default_factory=list)
    findings: list[ViolationFinding] = Field(default_factory=list)
    patch_attempts: list[PatchAttempt] = Field(default_factory=list)
    verifications: list[VerificationResult] = Field(default_factory=list)
    briefing_audio: BriefingAudioInfo | None = None
    box_dossier: BoxDossierManifest | None = None
    attestation: ZeroSecretsProof | None = None
    header_ledger: list[HeaderLedgerEntry] = Field(default_factory=list)
    degraded_flags: list[str] = Field(default_factory=list)
    chain_head_hash: str = ""
    stable_digest: str = ""
    budget: BudgetSnapshot = Field(default_factory=BudgetSnapshot)
    error_message: str | None = None


class CreateRunRequest(StrictModel):
    mode: Literal["LIVE_SEED", "LIVE_CUSTOM"] = "LIVE_SEED"
    box_folder_id: str | None = None
    github_repo: str | None = None
    voice_note_id: str | None = None
    simulate_first_pass_rollback: bool = True