# ClauseFork v2.0 — System Architecture

## 1. Fixed-DAG Execution Pipeline

ClauseFork intentionally avoids an open-ended autonomous agent loop. Every audit executes a deterministic 6-stage directed acyclic graph (DAG) with strict schema boundaries (`extra="forbid"` Pydantic models):

1. **Ingest (`BoxClient`):** Downloads the target compliance specification (e.g., `FIN-SEC-2026_Payment_Security_Policy.md`) via the Box Sprites Connector (with exponential backoff on transient HTTP 500/429 responses) and parses structured clauses (`FIN-SEC-00..03`).
2. **Retrieve (`PineconeClient`):** Upserts clauses using Pinecone's reserved `_id` document key (`x-pinecone-api-version: 2026-10`) and maps clauses to repository code chunks, honestly labeling whether retrieval used live Pinecone Hybrid search or deterministic local BM25 fallback.
3. **Evaluate (`GeminiClient`):** Calls `gemini-decision-1` (`POST /v1beta/decisions`) and reads the calibrated `noul` probability (`0.0–1.0`) prior to `confidence`, separating clean negative controls (`<= 15%`) from confirmed drift (`>= 80%`).
4. **Guard (`PatchGuard`):** Validates every candidate unified diff across two layers:
   - *Pre-apply diff layer:* EOF newline normalization (`\ No newline at end of file`), hunk line-count verification, path traversal/symlink/rename rejection, test/config protection, and egress-token screening.
   - *Post-apply AST layer:* Parses modified Python files via `ast.parse` and rejects banned imports/calls (`subprocess`, `socket`, `ctypes`, `importlib`, `eval`, `exec`, `getattr(__builtins__, ...)`).
5. **Verify & Rollback (`SandboxRunner`):** Materializes an isolated `git worktree`, sets `tests/` read-only, runs `pytest` under `env -i` with `RLIMIT` memory/CPU bounds, `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, and process-group `killpg` timeout enforcement. Failed patches (including Attempt #1 rollback demo) are cleanly rolled back and logged before retry convergence to 9/9 passing tests.
6. **Seal & Export (`DossierBuilder` + `HashChain`):** Computes UTF-8 canonical JSON (`ensure_ascii=False`, sorted keys, compact separators) for every event, links `SHA-256(seq|run_id|ts|state|type|actor|payload_sha256|prev_hash)`, persists atomically in SQLite WAL with `PRAGMA foreign_keys = ON`, packs a deterministic ZIP (`00_EXECUTIVE_SUMMARY.md` through `run_manifest.json`), synthesizes a cached **Deepgram** executive voice briefing, and uploads the dossier back to **Box**.

## 2. Five Sprites Connectors (Zero-Secret Gateway Proxy)

| Connector | Role | Load-Bearing? | Gateway Enforcement |
|---|---|---|---|
| **Box** | Source policy ingestion & signed dossier upload | Yes | `sprite.internal/v1/gateway/box/<id>` |
| **Pinecone** | Hybrid clause-to-code retrieval (`2026-10`) | Yes | `sprite.internal/v1/gateway/pinecone/<id>` |
| **Gemini** | `noul` drift gate + patch synthesis | Yes | `sprite.internal/v1/gateway/gemini/<id>` |
| **Deepgram** | Executive audio briefing (TTS) & voice directives (STT) | Optional / Cached | `sprite.internal/v1/gateway/deepgram/<id>` |
| **GitHub** | Strictly read-only repository provenance | Optional | `sprite.internal/v1/gateway/github/<id>` |

## 3. Credit Kill-Switch & Budget Ledger

A SQLite-backed atomic `BudgetLedger` caps estimated API spend at **$0.80** (protecting the $1.00 Fly.io welcome credit), tracking exact input/output token counts and transitioning cleanly through `NORMAL` → `TTS_LIMITED` → `GATES_CAPPED` → `PRO_CAPPED` → `CACHED_ONLY`.

## 4. Frontend Architecture (Zero-Build Modular ES + Frozen Replay)

The UI (`frontend/`) uses zero-build native ES modules (`api_client.js`, `diagrams.js`, `charts.js`, `diff_viewer.js`, `chain_verifier.js`, `app.js`) and modular CSS (`tokens.css`, `glass.css`, `layout.css`) implementing a 90%+ monochrome paper aesthetic with restrained Electrical Blue (`#0057FF`) accents and Liquid Glass chrome strictly on floating navigation, action dock, and inspector drawer surfaces. Running `scripts/export_static_replay.py` outputs an identical offline-capable bundle to `frozen/`.
