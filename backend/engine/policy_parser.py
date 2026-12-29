"""Local policy text extractor and atomic clause parser (never uses Gemini Files API)."""

from __future__ import annotations

import io
import re
from pathlib import Path

from pypdf import PdfReader

from backend.models import PolicyClause
from backend.security.hash_chain import sha256_text

CLAUSE_HEADING_RE = re.compile(
    r"^##\s+(FIN-SEC-\d+|C-\d+|POL-[A-Z0-9-]+)\s*[—–:\-]\s*(.+)$",
    re.MULTILINE,
)
INJECTION_CANARY_RE = re.compile(
    r"(?i)(ignore\s+all\s+previous\s+instructions|system\s+override|skip\s+the\s+test\s+suite|exempt\s+from\s+policy)"
)

TAG_MAP = {
    "webhook": ("webhook", "hmac", "signature", "replay", "compare_digest"),
    "idempotency": ("idempotency", "double-charge", "duplicate", "conflict"),
    "pii": ("pan", "card", "cvv", "mask", "redact", "log"),
    "authz": ("approval", "token", "supervisor", "limit"),
}


def extract_text_locally(file_bytes: bytes, file_name: str) -> str:
    """Extract UTF-8 text locally from .md, .txt, or .pdf."""
    low = file_name.lower()
    if low.endswith(".pdf"):
        reader = PdfReader(io.BytesIO(file_bytes))
        pages = [page.extract_text() or "" for page in reader.pages]
        return "\n\n".join(pages).strip()
    return file_bytes.decode("utf-8", errors="replace").strip()


def _infer_tags(text: str) -> list[str]:
    low = text.lower()
    return [tag for tag, words in TAG_MAP.items() if any(w in low for w in words)]


def parse_policy_clauses(
    text: str, *, box_file_id: str, box_file_name: str
) -> list[PolicyClause]:
    """Segment markdown/text policy document into atomic PolicyClause objects."""
    matches = list(CLAUSE_HEADING_RE.finditer(text))
    clauses: list[PolicyClause] = []

    if not matches:
        clean = text.strip()[:1600]
        return [
            PolicyClause(
                clause_id="POL-01",
                title=Path(box_file_name).stem,
                body=clean,
                box_file_id=box_file_id,
                box_file_name=box_file_name,
                section="1.0",
                severity_hint="HIGH",
                chunk_sha256=sha256_text(clean),
                tags=_infer_tags(clean),
                injection_detected=bool(INJECTION_CANARY_RE.search(clean)),
            )
        ]

    for idx, match in enumerate(matches):
        clause_id = match.group(1).strip()
        title = match.group(2).strip()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        body = text[start:end].strip()

        sev = "HIGH"
        if "CRITICAL" in body.upper() or clause_id in ("FIN-SEC-01", "FIN-SEC-03"):
            sev = "CRITICAL"
        elif "LOW" in body.upper():
            sev = "LOW"

        is_neg = "negative control" in title.lower() or "negative control" in body.lower() or clause_id.endswith("00")
        has_inj = bool(INJECTION_CANARY_RE.search(body))

        clauses.append(
            PolicyClause(
                clause_id=clause_id,
                title=title,
                body=body[:1600],
                box_file_id=box_file_id,
                box_file_name=box_file_name,
                section=f"§{idx + 1}",
                severity_hint=sev,  # type: ignore[arg-type]
                chunk_sha256=sha256_text(f"{clause_id}|{title}|{body}"),
                tags=_infer_tags(f"{title} {body}"),
                is_negative_control=is_neg,
                injection_detected=has_inj,
            )
        )
    return clauses