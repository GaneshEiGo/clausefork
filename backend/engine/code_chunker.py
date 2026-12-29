"""Python AST code chunker and deterministic local BM25 fallback retriever."""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from pathlib import Path

from backend.engine.policy_parser import INJECTION_CANARY_RE
from backend.models import CodeChunk, PolicyClause
from backend.security.hash_chain import sha256_text

TOKEN_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]{1,}")


def chunk_python_source(file_path: str, source: str) -> list[CodeChunk]:
    """Extract top-level functions and class methods with exact line bounds."""
    lines = source.splitlines()
    chunks: list[CodeChunk] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        body = source[:1600]
        return [
            CodeChunk(
                chunk_id=sha256_text(f"{file_path}:1:{len(lines)}")[:16],
                file_path=file_path,
                symbol_name=Path(file_path).stem,
                line_start=1,
                line_end=max(1, len(lines)),
                code_text=body,
                text_sha256=sha256_text(body),
                injection_detected=bool(INJECTION_CANARY_RE.search(body)),
            )
        ]

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", start) or start
            snippet = "\n".join(lines[start - 1 : end])[:1600]
            chunks.append(
                CodeChunk(
                    chunk_id=sha256_text(f"{file_path}:{node.name}:{start}:{end}")[:16],
                    file_path=file_path,
                    symbol_name=node.name,
                    line_start=start,
                    line_end=end,
                    code_text=snippet,
                    text_sha256=sha256_text(snippet),
                    injection_detected=bool(INJECTION_CANARY_RE.search(snippet)),
                )
            )

    chunks.sort(key=lambda c: (c.file_path, c.line_start))
    return chunks


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in TOKEN_RE.findall(text):
        for part in raw.lower().split("_"):
            if len(part) >= 2:
                tokens.append(part)
    return tokens


def bm25_match_clauses_to_chunks(
    clauses: list[PolicyClause], chunks: list[CodeChunk], top_k: int = 1
) -> list[tuple[PolicyClause, CodeChunk, int]]:
    """Deterministic BM25 fallback returning (clause, best_chunk, score_bp)."""
    if not clauses or not chunks:
        return []

    doc_tokens = [_tokenize(f"{c.symbol_name} {c.file_path} {c.code_text}") for c in chunks]
    avg_len = sum(len(d) for d in doc_tokens) / max(1, len(doc_tokens))
    df: Counter[str] = Counter()
    for d in doc_tokens:
        for tok in set(d):
            df[tok] += 1

    n_docs = len(doc_tokens)
    results: list[tuple[PolicyClause, CodeChunk, int]] = []
    for clause in clauses:
        q_tokens = _tokenize(f"{clause.title} {clause.body} {' '.join(clause.tags)}")
        scored: list[tuple[float, CodeChunk]] = []
        for chunk, d_toks in zip(chunks, doc_tokens):
            tf = Counter(d_toks)
            score = 0.0
            dl = len(d_toks)
            for qt in q_tokens:
                if qt not in tf:
                    continue
                idf = math.log(1.0 + (n_docs - df[qt] + 0.5) / (df[qt] + 0.5))
                freq = tf[qt]
                denom = freq + 1.5 * (1.0 - 0.75 + 0.75 * (dl / max(1.0, avg_len)))
                score += idf * ((freq * 2.5) / max(0.001, denom))
            scored.append((score, chunk))
        scored.sort(key=lambda x: x[0], reverse=True)
        max_score = scored[0][0] if scored and scored[0][0] > 0 else 1.0
        for raw_score, best_chunk in scored[:top_k]:
            if raw_score > 0:
                bp = max(2500, min(9900, int(round((raw_score / max(max_score, 4.0)) * 9500))))
                results.append((clause, best_chunk, bp))
    return results