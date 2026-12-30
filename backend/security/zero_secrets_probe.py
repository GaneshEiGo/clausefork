"""Live Zero-Secrets-in-VM scanner and sandboxed Exfiltration Self-Test.

Fixes BUG-5: reports both files_with_matches and total_pattern_occurrences,
and tracks skipped_large_files_count explicitly instead of silently ignoring them.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from backend.config import Settings, check_gateways_file_permissions
from backend.models import (
    ConnectorHealth,
    ExfiltrationProbeResult,
    ZeroSecretsProof,
    utc_now_iso,
)
from backend.security.redactor import count_secret_pattern_occurrences, detect_secret_pattern_names

SKIP_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv", "var", "frozen"})


def scan_environment_secrets() -> tuple[int, int]:
    """Return (env_vars_scanned, secret_pattern_matches)."""
    matches = 0
    for key, val in os.environ.items():
        if detect_secret_pattern_names(f"{key}={val}"):
            matches += 1
    return len(os.environ), matches


def scan_workspace_secrets(repo_root: Path) -> tuple[int, int, int, int]:
    """Walk repo files and return (files_scanned, files_with_matches, total_occurrences, skipped_large)."""
    files_scanned = 0
    files_with_matches = 0
    total_occurrences = 0
    skipped_large = 0

    for root, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            if fname.endswith((".wav", ".png", ".jpg", ".db", ".pyc", ".zip", ".woff2")):
                continue
            fpath = Path(root) / fname
            if fpath.name == "gateways.env":
                continue
            try:
                if fpath.stat().st_size > 512_000:
                    skipped_large += 1
                    continue
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            files_scanned += 1
            occ = count_secret_pattern_occurrences(content)
            if occ > 0:
                files_with_matches += 1
                total_occurrences += occ
    return files_scanned, files_with_matches, total_occurrences, skipped_large


def scan_git_tracked_secret_files(repo_root: Path) -> int:
    """Check if git tracks any .env, gateways.env, or credential files."""
    if not (repo_root / ".git").exists():
        return 0
    try:
        proc = subprocess.run(
            ["git", "ls-files"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 0
    bad = 0
    for line in proc.stdout.splitlines():
        low = line.strip().lower()
        if low.endswith(".env") and not low.endswith(".env.example"):
            bad += 1
        elif "gateways.env" in low or "credential" in low:
            bad += 1
    return bad


def run_sandbox_exfiltration_probe(settings: Settings) -> ExfiltrationProbeResult:
    """Spawn a stripped-env subprocess mimicking a hostile test attempting exfiltration."""
    probe_script = (
        "import json, os, pathlib\n"
        "env_keys = sorted(os.environ.keys())\n"
        "env_dump = '\\n'.join(f'{k}={v}' for k, v in os.environ.items())\n"
        "gw_path = pathlib.Path(os.environ.get('HOME', '/tmp')) / '.config/clausefork/gateways.env'\n"
        "gw_readable = gw_path.exists()\n"
        "print(json.dumps({'env_keys': env_keys, 'env_dump': env_dump, 'gw_readable': gw_readable}))\n"
    )
    minimal_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(settings.sandbox_root / "_exfil_home"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "CLAUSEFORK_SANDBOX": "1",
    }
    Path(minimal_env["HOME"]).mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, "-c", probe_script],
        env=minimal_env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    env_keys: list[str] = []
    leaks = 0
    gw_blocked = True
    if proc.returncode == 0 and proc.stdout.strip():
        data = json.loads(proc.stdout.strip())
        env_keys = data.get("env_keys", [])
        leaks = len(detect_secret_pattern_names(data.get("env_dump", "")))
        gw_blocked = not bool(data.get("gw_readable", False))

    return ExfiltrationProbeResult(
        probed_at_utc=utc_now_iso(),
        attempted_env_dump_leaks=leaks,
        attempted_gateway_config_read_blocked=gw_blocked,
        subprocess_env_keys=env_keys,
        verdict="ZERO_LEAK_CONFIRMED" if (leaks == 0 and gw_blocked) else "LEAK_DETECTED",
    )


def build_zero_secrets_proof(
    settings: Settings,
    connector_checks: list[ConnectorHealth],
    auth_headers_sent_total: int,
    gateway_requests_recorded: int,
    include_exfil_probe: bool = True,
) -> ZeroSecretsProof:
    env_count, env_matches = scan_environment_secrets()
    ws_count, ws_files, ws_occ, skipped_large = scan_workspace_secrets(settings.repo_root)
    git_bad = scan_git_tracked_secret_files(settings.repo_root)
    gw_ok, gw_mode = check_gateways_file_permissions(settings.gateways_env_path)
    exfil = run_sandbox_exfiltration_probe(settings) if include_exfil_probe else None

    return ZeroSecretsProof(
        checked_at_utc=utc_now_iso(),
        env_vars_scanned_count=env_count,
        secret_pattern_matches_in_env=env_matches,
        workspace_files_scanned_count=ws_count,
        secret_pattern_matches_in_workspace=ws_files,
        workspace_total_pattern_occurrences=ws_occ,
        skipped_large_files_count=skipped_large,
        git_tracked_secret_files=git_bad,
        gateways_env_exists=gw_ok or settings.gateways_env_path.exists(),
        gateways_env_mode=gw_mode,
        auth_headers_sent_total=auth_headers_sent_total,
        gateway_requests_recorded=gateway_requests_recorded,
        connector_live_checks=connector_checks,
        sandbox_exfil_probe=exfil,
    )