"""Centralized redaction and secret-pattern detection for ClauseFork."""

from __future__ import annotations

import re
from typing import Any

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("pinecone_key", re.compile(r"\bpcsk_[A-Za-z0-9_-]{20,}\b")),
    ("fly_token", re.compile(r"\bfm2_[A-Za-z0-9_-]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_header", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{12,}=*")),
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "generic_kv_secret",
        re.compile(
            r"(?i)\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|private[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}"
        ),
    ),
]

GATEWAY_URL_RE = re.compile(
    r"https?://(?:sprite\.internal|api\.sprites\.dev)/v1/gateway/([a-z0-9_-]+)/([A-Za-z0-9_-]+)",
    re.IGNORECASE,
)
HOME_PATH_RE = re.compile(r"/home/[A-Za-z0-9._-]+/")
PAN_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}(\d{4})\b")


def detect_secret_pattern_names(text: str) -> list[str]:
    """Return names of matched secret patterns (never returns matched values)."""
    if not text:
        return []
    hits: list[str] = []
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            hits.append(name)
    return hits


def redact_text(text: str) -> str:
    """Scrub gateway URLs, host paths, card PANs, and accidental token patterns."""
    if not text:
        return text
    cleaned = GATEWAY_URL_RE.sub(
        lambda m: f"sprite.internal/v1/gateway/{m.group(1)}/<redacted>", text
    )
    cleaned = HOME_PATH_RE.sub("/home/<user>/", cleaned)
    cleaned = PAN_RE.sub(lambda m: f"****-****-****-{m.group(1)}", cleaned)
    for name, pattern in SECRET_PATTERNS:
        cleaned = pattern.sub(f"[REDACTED:{name}]", cleaned)
    return cleaned


def redact_obj(obj: Any) -> Any:
    """Recursively scrub strings inside dicts/lists prior to persistence or SSE."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(item) for item in obj]
    if isinstance(obj, tuple):
        return [redact_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): redact_obj(v) for k, v in obj.items()}
    return obj