"""Deterministic Diff & AST Security Guard + EOF-Safe Unified Diff Builder.

Fixes BUG-1 & BUG-9:
- Normalizes missing EOF newlines with `\\ No newline at end of file` so `git apply`
  succeeds on all 4 EOF newline combinations.
- Blocks path traversal, symlink escapes, git rename/copy tricks, binary diffs,
  edits to test suites/configs, malformed @@ hunk counts, and AST-level dynamic
  execution / network / reflection imports (`subprocess`, `socket`, `ctypes`, `importlib`,
  `builtins`, `eval`, `exec`, `getattr(__builtins__, ...)`).
"""

from __future__ import annotations

import ast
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
BANNED_MODULES = frozenset(
    {
        "subprocess",
        "socket",
        "urllib",
        "requests",
        "httpx",
        "http",
        "ctypes",
        "importlib",
        "builtins",
        "shutil",
        "pty",
        "multiprocessing",
    }
)
BANNED_CALL_NAMES = frozenset({"eval", "exec", "compile", "__import__", "breakpoint"})
BANNED_OS_ATTRS = frozenset({"system", "popen", "execv", "execve", "execl", "spawnl", "fork"})
HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
BANNED_ADDED_LINE_RE = re.compile(
    r"\b(?:subprocess|socket|ctypes|importlib|os\.system|os\.popen|__import__|eval\s*\(|exec\s*\(|urllib\.request)\b"
)


@dataclass(frozen=True)
class PatchGuardReport:
    passed: bool
    reason: str | None
    files_touched: list[str]
    lines_added: int
    lines_removed: int


def build_unified_diff(rel_path: str, old_text: str, new_text: str) -> str:
    """Deterministically generate a git-apply-safe unified diff for all 4 EOF newline states."""
    clean_path = rel_path.lstrip("./")
    raw_lines = list(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{clean_path}",
            tofile=f"b/{clean_path}",
            n=3,
        )
    )
    if not raw_lines:
        return ""

    normalized: list[str] = []
    for line in raw_lines:
        if line.endswith("\n"):
            normalized.append(line)
        else:
            normalized.append(line + "\n")
            normalized.append("\\ No newline at end of file\n")
    return "".join(normalized)


def _normalize_diff_path(raw: str) -> str:
    path = raw.strip().split("\t", 1)[0].strip()
    if path.startswith("a/") or path.startswith("b/"):
        path = path[2:]
    return path


def validate_python_ast_safety(source: str, rel_path: str = "<candidate>") -> tuple[bool, str | None]:
    """Parse candidate Python file with AST and block network/exec/reflection egress."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        return False, f"Post-patch SyntaxError in {rel_path}:{exc.lineno}: {exc.msg}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                if root_mod in BANNED_MODULES:
                    return False, f"AST guard blocked forbidden import '{alias.name}'"
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".", 1)[0]
            if mod in BANNED_MODULES:
                return False, f"AST guard blocked forbidden from-import '{node.module}'"
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id in BANNED_CALL_NAMES:
                    return False, f"AST guard blocked dangerous builtin call '{node.func.id}()'"
                if node.func.id == "getattr" and node.args:
                    first = node.args[0]
                    if isinstance(first, ast.Name) and first.id in ("__builtins__", "builtins", "os"):
                        return False, "AST guard blocked reflection getattr() on builtins/os"
            elif isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    if node.func.value.id == "os" and node.func.attr in BANNED_OS_ATTRS:
                        return False, f"AST guard blocked os.{node.func.attr}()"
                    if node.func.value.id in BANNED_MODULES:
                        return False, f"AST guard blocked {node.func.value.id}.{node.func.attr}()"
    return True, None


def validate_unified_diff(
    diff_text: str,
    sandbox_root: Path,
    max_changed_lines: int = 80,
) -> PatchGuardReport:
    """Validate a unified diff structurally and for path/mode/hunk safety before git apply."""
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
    in_hunk = False
    hunk_old_rem = 0
    hunk_new_rem = 0

    resolved_root = sandbox_root.resolve()

    for line in diff_text.splitlines():
        if line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            return PatchGuardReport(
                False, "Git rename/copy diff headers are forbidden", files_touched, lines_added, lines_removed
            )
        if line.startswith(("new file mode ", "old mode ", "new mode ")):
            if "120000" in line:
                return PatchGuardReport(
                    False, "Symlink mode changes are forbidden", files_touched, lines_added, lines_removed
                )

        if line.startswith("--- ") or line.startswith("+++ "):
            in_hunk = False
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
            m = HUNK_HEADER_RE.match(line)
            if not m:
                return PatchGuardReport(
                    False, f"Malformed hunk header: {line[:60]}", files_touched, lines_added, lines_removed
                )
            if in_hunk and (hunk_old_rem != 0 or hunk_new_rem != 0):
                return PatchGuardReport(
                    False, "Hunk line count mismatch in prior hunk", files_touched, lines_added, lines_removed
                )
            has_hunk = True
            in_hunk = True
            hunk_old_rem = int(m.group(2)) if m.group(2) is not None else 1
            hunk_new_rem = int(m.group(4)) if m.group(4) is not None else 1

        elif in_hunk:
            if line.startswith("\\ No newline at end of file"):
                continue
            elif line.startswith("+") and not line.startswith("+++"):
                added_body = line[1:]
                m_bad = BANNED_ADDED_LINE_RE.search(added_body)
                if m_bad:
                    return PatchGuardReport(
                        False,
                        f"Disallowed runtime/egress token in added line: {m_bad.group(0)}",
                        files_touched,
                        lines_added,
                        lines_removed,
                    )
                lines_added += 1
                hunk_new_rem -= 1
            elif line.startswith("-") and not line.startswith("---"):
                lines_removed += 1
                hunk_old_rem -= 1
            elif line.startswith(" "):
                hunk_old_rem -= 1
                hunk_new_rem -= 1

    if in_hunk and (hunk_old_rem != 0 or hunk_new_rem != 0):
        return PatchGuardReport(
            False, "Hunk line count mismatch in final hunk", files_touched, lines_added, lines_removed
        )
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