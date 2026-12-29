"""Deterministic Diff & Path Security Guard + Safe Unified Diff Builder.

Blocks path traversal, symlink escapes, edits to test suites/configs,
excessive blast radius, and newly introduced dangerous dynamic-exec imports.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from pathlib import Path

BLOCKED_PATH_PREFIXES = (
    "tests/",
    "test/",
    ".git/",
    ".github/",
)
BLOCKED_FILENAMES = frozenset(
    {
        "conftest.py",
        "pytest.ini",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "gateways.env",
        ".env",
    }
)
BANNED_ADDED_PATTERNS = (
    re.compile(r"\bimport\s+(?:subprocess|socket|urllib|requests|httpx)\b"),
    re.compile(r"\bfrom\s+(?:subprocess|socket|urllib|requests|httpx)\s+import\b"),
    re.compile(r"\b(?:os\.system|os\.popen|eval|exec|__import__)\s*\("),
)


@dataclass(frozen=True)
class PatchGuardReport:
    passed: bool
    reason: str | None
    files_touched: list[str]
    lines_added: int
    lines_removed: int


def build_unified_diff(rel_path: str, old_text: str, new_text: str) -> str:
    """Deterministically generate a clean git-compatible unified diff."""
    clean_path = rel_path.lstrip("./")
    diff_lines = difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f"a/{clean_path}",
        tofile=f"b/{clean_path}",
        n=3,
    )
    return "".join(diff_lines)


def _normalize_diff_path(raw: str) -> str:
    path = raw.strip().split("\t", 1)[0].strip()
    if path.startswith("a/") or path.startswith("b/"):
        path = path[2:]
    return path


def validate_unified_diff(
    diff_text: str,
    sandbox_root: Path,
    max_changed_lines: int = 80,
) -> PatchGuardReport:
    """Validate a unified diff before git apply ever touches disk."""
    if not diff_text or not diff_text.strip():
        return PatchGuardReport(False, "Empty diff payload", [], 0, 0)

    if len(diff_text.encode("utf-8")) > 65536:
        return PatchGuardReport(False, "Diff exceeds 64 KB cap", [], 0, 0)

    if "GIT binary patch" in diff_text or "Binary files " in diff_text:
        return PatchGuardReport(False, "Binary diffs are forbidden", [], 0, 0)

    files_touched: list[str] = []
    lines_added = 0
    lines_removed = 0
    has_hunk = False

    resolved_root = sandbox_root.resolve()

    for line in diff_text.splitlines():
        if line.startswith("new file mode ") or line.startswith("old mode ") or line.startswith("new mode "):
            if "120000" in line:
                return PatchGuardReport(False, "Symlink mode changes are forbidden", files_touched, lines_added, lines_removed)

        if line.startswith("--- ") or line.startswith("+++ "):
            raw_target = line[4:].strip()
            if raw_target == "/dev/null":
                continue
            rel = _normalize_diff_path(raw_target)
            if not rel:
                return PatchGuardReport(False, "Blank diff path header", files_touched, lines_added, lines_removed)
            if rel.startswith("/") or rel.startswith("\\") or ".." in Path(rel).parts:
                return PatchGuardReport(
                    False, f"Path traversal blocked: {rel}", files_touched, lines_added, lines_removed
                )
            lower_rel = rel.lower()
            if any(lower_rel.startswith(p) for p in BLOCKED_PATH_PREFIXES):
                return PatchGuardReport(
                    False, f"Modifying protected path is forbidden: {rel}", files_touched, lines_added, lines_removed
                )
            fname = Path(rel).name.lower()
            if fname in BLOCKED_FILENAMES or fname.startswith(".") or fname.endswith(".env"):
                return PatchGuardReport(
                    False, f"Modifying protected file is forbidden: {rel}", files_touched, lines_added, lines_removed
                )
            if not lower_rel.endswith(".py"):
                return PatchGuardReport(
                    False, f"Only .py source files may be patched: {rel}", files_touched, lines_added, lines_removed
                )
            candidate = sandbox_root / rel
            if candidate.is_symlink():
                return PatchGuardReport(
                    False, f"Symlink target rejected: {rel}", files_touched, lines_added, lines_removed
                )
            try:
                resolved_target = candidate.resolve()
            except OSError:
                return PatchGuardReport(
                    False, f"Unresolvable target path: {rel}", files_touched, lines_added, lines_removed
                )
            if not resolved_target.is_relative_to(resolved_root):
                return PatchGuardReport(
                    False, f"Target escapes sandbox root: {rel}", files_touched, lines_added, lines_removed
                )
            if rel not in files_touched:
                files_touched.append(rel)

        elif line.startswith("@@ "):
            has_hunk = True
        elif line.startswith("+") and not line.startswith("+++"):
            lines_added += 1
            added_code = line[1:]
            for pat in BANNED_ADDED_PATTERNS:
                if pat.search(added_code):
                    return PatchGuardReport(
                        False,
                        f"Disallowed dynamic execution or network import added: {added_code.strip()[:80]}",
                        files_touched,
                        lines_added,
                        lines_removed,
                    )
        elif line.startswith("-") and not line.startswith("---"):
            lines_removed += 1

    if not has_hunk or not files_touched:
        return PatchGuardReport(
            False, "Malformed unified diff (missing valid file headers or @@ hunk)", files_touched, lines_added, lines_removed
        )
    if len(files_touched) > 3:
        return PatchGuardReport(
            False, f"Diff touches too many files ({len(files_touched)} > 3)", files_touched, lines_added, lines_removed
        )
    if (lines_added + lines_removed) > max_changed_lines:
        return PatchGuardReport(
            False,
            f"Blast radius exceeded ({lines_added + lines_removed} > {max_changed_lines} lines)",
            files_touched,
            lines_added,
            lines_removed,
        )

    return PatchGuardReport(True, None, files_touched, lines_added, lines_removed)