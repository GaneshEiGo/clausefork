"""Isolated git worktree sandbox and stripped-env pytest runner with hard rollback.

Fixes BUG-2 & BUG-9:
- Preserves redacted stderr on `git apply --check` failures instead of swallowing it.
- Uses `--whitespace=nowarn` (never mutates whitespace via `--whitespace=fix`).
- Runs post-patch `validate_python_ast_safety()` on every touched .py file before pytest.
- Enforces `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, `RLIMIT_CPU` / `RLIMIT_FSIZE`,
  `start_new_session=True` + `os.killpg` cleanup on timeout, and read-only `tests/`.
"""

from __future__ import annotations

import importlib.util
import os
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path

from backend.models import VerificationResult
from backend.security.hash_chain import sha256_text
from backend.security.patch_guard import validate_python_ast_safety, validate_unified_diff
from backend.security.redactor import redact_text

PYTEST_FAILED_RE = re.compile(r"^FAILED\s+([^\s]+)", re.MULTILINE)
PYTEST_SUMMARY_PASSED_RE = re.compile(r"(\d+)\s+passed")
PYTEST_SUMMARY_FAILED_RE = re.compile(r"(\d+)\s+failed")
PYTEST_SUMMARY_ERROR_RE = re.compile(r"(\d+)\s+error")


def _apply_child_rlimits() -> None:
    """Apply conservative POSIX resource limits inside sandbox test child processes."""
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
        resource.setrlimit(resource.RLIMIT_FSIZE, (10 * 1024 * 1024, 10 * 1024 * 1024))
    except (ValueError, OSError):
        pass


class SandboxRunner:
    """Manages isolated git worktrees, AST-checked patch apply, pytest execution, and rollback."""

    def __init__(self, sandbox_root: Path, timeout_sec: int = 25) -> None:
        self.sandbox_root = sandbox_root.resolve()
        self.sandbox_root.mkdir(parents=True, exist_ok=True)
        self.timeout_sec = timeout_sec

    def init_git_mirror(self, source_dir: Path, mirror_dir: Path) -> str:
        """Create a fresh deterministic git repo mirror from source_dir and return HEAD SHA."""
        if mirror_dir.exists():
            self._force_writable(mirror_dir)
            shutil.rmtree(mirror_dir)
        shutil.copytree(
            source_dir,
            mirror_dir,
            ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", ".git", "*.pyc"),
        )
        self._git(mirror_dir, ["init", "-q"])
        self._git(mirror_dir, ["config", "user.email", "clausefork@local.invalid"])
        self._git(mirror_dir, ["config", "user.name", "ClauseFork Sandbox"])
        self._git(mirror_dir, ["add", "."])
        self._git(mirror_dir, ["commit", "-q", "-m", "Baseline target snapshot"])
        rc, out, _ = self._git(mirror_dir, ["rev-parse", "HEAD"])
        return out.strip()

    def create_worktree(self, mirror_dir: Path, run_id: str, attempt_id: str) -> Path:
        wt_path = self.sandbox_root / run_id / attempt_id
        if wt_path.exists():
            self._force_writable(wt_path)
            shutil.rmtree(wt_path)
        wt_path.parent.mkdir(parents=True, exist_ok=True)
        self._git(mirror_dir, ["worktree", "add", "--detach", str(wt_path), "HEAD"])
        return wt_path

    def remove_worktree(self, mirror_dir: Path, wt_path: Path) -> tuple[bool, int]:
        """Idempotently remove worktree and return (confirmed_clean, rollback_ms)."""
        t0 = time.perf_counter()
        if wt_path.exists():
            self._force_writable(wt_path)
        try:
            self._git(mirror_dir, ["worktree", "remove", "--force", str(wt_path)], check=False)
        except Exception:
            pass
        if wt_path.exists():
            shutil.rmtree(wt_path, ignore_errors=True)
        self._git(mirror_dir, ["worktree", "prune"], check=False)
        ms = int((time.perf_counter() - t0) * 1000)
        return (not wt_path.exists()), ms

    def apply_patch_safely(
        self, wt_path: Path, diff_text: str, max_changed_lines: int = 80
    ) -> tuple[bool, str | None]:
        """Validate diff with PatchGuard, run git apply --check/apply, then AST-validate touched files."""
        guard = validate_unified_diff(diff_text, wt_path, max_changed_lines=max_changed_lines)
        if not guard.passed:
            return False, f"BLOCKED_BY_GUARD: {guard.reason}"

        patch_file = wt_path / ".clausefork_candidate.patch"
        try:
            patch_file.write_text(diff_text, encoding="utf-8")
            rc, out, err = self._git(wt_path, ["apply", "--check", str(patch_file)], check=False)
            if rc != 0:
                detail = redact_text((err or out or f"exit {rc}").strip()[:300])
                return False, f"git apply --check failed: {detail}"

            rc2, out2, err2 = self._git(
                wt_path, ["apply", "--whitespace=nowarn", str(patch_file)], check=False
            )
            if rc2 != 0:
                detail = redact_text((err2 or out2 or f"exit {rc2}").strip()[:300])
                return False, f"git apply failed: {detail}"

            # Post-patch AST syntax & static egress safety validation
            for rel in guard.files_touched:
                target = wt_path / rel
                if target.exists() and target.suffix == ".py":
                    ast_ok, ast_reason = validate_python_ast_safety(
                        target.read_text(encoding="utf-8"), rel_path=rel
                    )
                    if not ast_ok:
                        return False, f"BLOCKED_BY_GUARD: {ast_reason}"
            return True, None
        finally:
            if patch_file.exists():
                patch_file.unlink(missing_ok=True)

    def run_tests(
        self,
        *,
        wt_path: Path,
        run_id: str,
        phase: str,
        attempt_id: str | None = None,
        baseline_failed: list[str] | None = None,
    ) -> VerificationResult:
        """Execute allowlisted pytest (or unittest fallback) inside stripped env + RLIMIT."""
        tests_dir = wt_path / "tests"
        if tests_dir.exists():
            self._set_readonly(tests_dir)

        minimal_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "HOME": str(self.sandbox_root / "_pytest_home"),
            "PYTHONPATH": str(wt_path),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            "CLAUSEFORK_SANDBOX": "1",
        }
        Path(minimal_env["HOME"]).mkdir(parents=True, exist_ok=True)

        has_pytest = importlib.util.find_spec("pytest") is not None
        if has_pytest:
            cmd = [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                "--tb=short",
                "--no-header",
            ]
        else:
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]

        t0 = time.perf_counter()
        proc = subprocess.Popen(
            cmd,
            cwd=str(wt_path),
            env=minimal_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
            start_new_session=True,
            preexec_fn=_apply_child_rlimits if os.name == "posix" else None,
        )
        try:
            stdout, stderr = proc.communicate(timeout=self.timeout_sec)
            exit_code = proc.returncode
            combined = f"{stdout}\n{stderr}".strip()
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.communicate()
            exit_code = 124
            combined = f"TIMEOUT after {self.timeout_sec}s (process group terminated)"
        finally:
            if tests_dir.exists():
                self._force_writable(tests_dir)

        duration_ms = int((time.perf_counter() - t0) * 1000)
        sanitized = redact_text(combined)
        transcript_sha = sha256_text(sanitized)

        if has_pytest:
            failed_nodes = PYTEST_FAILED_RE.findall(sanitized)
            m_pass = PYTEST_SUMMARY_PASSED_RE.search(sanitized)
            m_fail = PYTEST_SUMMARY_FAILED_RE.search(sanitized)
            m_err = PYTEST_SUMMARY_ERROR_RE.search(sanitized)
            passed = int(m_pass.group(1)) if m_pass else 0
            failed = int(m_fail.group(1)) if m_fail else len(failed_nodes)
            errored = int(m_err.group(1)) if m_err else 0
            total = passed + failed + errored
        else:
            failed_nodes = re.findall(r"^(?:FAIL|ERROR):\s+([^\s]+)", sanitized, re.MULTILINE)
            m_ran = re.search(r"Ran\s+(\d+)\s+test", sanitized)
            total = int(m_ran.group(1)) if m_ran else len(failed_nodes)
            failed = len(failed_nodes)
            passed = max(0, total - failed)
            errored = 0

        base_set = set(baseline_failed or [])
        curr_set = set(failed_nodes)
        fixed = sorted(base_set - curr_set) if baseline_failed is not None else []
        regressed = sorted(curr_set - base_set) if baseline_failed is not None else []

        return VerificationResult(
            verification_id=f"ver_{uuid.uuid4().hex[:12]}",
            run_id=run_id,
            attempt_id=attempt_id,
            phase=phase,  # type: ignore[arg-type]
            pytest_exit_code=exit_code,
            tests_total=total,
            tests_passed=passed,
            tests_failed=failed,
            tests_errored=errored,
            failed_node_ids=failed_nodes,
            fixed_node_ids=fixed,
            regressed_node_ids=regressed,
            duration_ms=duration_ms,
            stdout_excerpt=sanitized[-4000:],
            transcript_sha256=transcript_sha,
        )

    @staticmethod
    def _set_readonly(root: Path) -> None:
        for p in [root, *root.rglob("*")]:
            try:
                mode = p.stat().st_mode
                os.chmod(p, mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
            except OSError:
                pass

    @staticmethod
    def _force_writable(root: Path) -> None:
        for p in [root, *root.rglob("*")]:
            try:
                mode = p.stat().st_mode
                os.chmod(p, mode | stat.S_IWUSR)
            except OSError:
                pass

    @staticmethod
    def _git(cwd: Path, args: list[str], check: bool = True) -> tuple[int, str, str]:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
            check=check,
        )
        return proc.returncode, proc.stdout, proc.stderr