# ClauseFork v2.0 — Zero-Secret Spec-to-Code Drift Auditor & Patch Verifier

**Fly.io Hack-mas 2026** · Runs on a **Fly.io Sprite** (`hackmas-agent`) · **5 Sprites Connectors** (Zero API keys inside the VM)

- **Repository:** `https://github.com/GaneshEiGo/clausefork`
- **Live Sprite Demo:** `https://hackmas-agent-car6c.sprites.app`

ClauseFork audits compliance policy clauses from **Box**, retrieves candidate source symbols via **Pinecone** (with honest BM25 fallback labeling), scores policy drift using **Gemini** `noul` probability calibration, generates and AST-guards minimal unified diffs, executes real `pytest` verification inside an `env -i` isolated `git worktree` (demonstrating a real rollback on Attempt #1 before converging to **9/9 passing tests**), seals every audit event in a **UTF-8 SHA-256 hash chain** verifiable in the browser via Web Crypto, and exports a deterministic dossier back to **Box** with a **Deepgram** executive voice briefing.

## Key Engineering Highlights (v2.0)

- **Zero-Secrets Architecture:** All 5 external APIs (**Box**, **Pinecone**, **Gemini**, **Deepgram**, **GitHub**) route exclusively through Fly.io Sprites Connector gateways (`http://sprite.internal/v1/gateway/<provider>/<id>`). `auth_headers_sent_total == 0`, `secret_pattern_matches_in_workspace == 0`, and live `POST /api/security/exfil-probe` proves an isolated subprocess sees zero env secrets and cannot read `gateways.env` (`0o600`).
- **Two-Layer PatchGuard Security:** Pre-apply diff guard blocks path traversal, symlinks, git renames, binary diffs, test/config edits, malformed hunks, and egress tokens; post-apply Python AST guard blocks `subprocess`, `socket`, `ctypes`, `importlib`, `eval`, `exec`, and `getattr(__builtins__, ...)`.
- **Calibrated `noul` Decision Gate:** Reads `noul` before `confidence` on `gemini-decision-1`, preventing negative-control probability inversion (verified Brier Score `0.0027`, FPR `0.0000` on `FIN-SEC-00`).
- **Deterministic Pipeline & Cryptographic Verification:** Fixed 6-stage DAG (zero autonomous tool-call loop) with byte-for-byte Python ↔ JavaScript Web Crypto SHA-256 hash-chain parity and an interactive 1-byte tamper simulator in the UI.
- **Frozen Static Replay Continuity:** `python3 scripts/export_static_replay.py` exports a self-contained `frozen/` bundle that runs 100% client-side offline after hackathon credits expire.

## Quickstart (On Fly.io Sprite or Local)

```bash
# 1. Install dependencies
python3 -m pip install -r requirements.txt

# 2. Run the full 16-test security, parity & end-to-end suite
python3 -m unittest discover -s tests -v

# 3. Run the quantitative evaluation benchmark (writes docs/EVAL_REPORT.md)
python3 scripts/run_eval.py

# 4. Start the FastAPI server (on Fly.io Sprite: port 8080 with --url-auth public)
uvicorn backend.main:app --host 0.0.0.0 --port 8080

# 5. Export offline frozen static replay bundle to frozen/
python3 scripts/export_static_replay.py
```

## Documentation

- [docs/ARCHITECTURE.md](https://www.google.com/search?q=docs%2FARCHITECTURE.md) — Fixed-DAG pipeline, 5 Sprites Connectors, SQLite WAL schema, and frontend design system
- [docs/SECURITY\_MODEL.md](https://www.google.com/search?q=docs%2FSECURITY_MODEL.md) — Threat model, Zero-Secrets attestation, two-layer PatchGuard, and `env -i` worktree isolation
- [docs/EVAL\_REPORT.md](https://www.google.com/search?q=docs%2FEVAL_REPORT.md) — Automated Precision/Recall/F1/FPR/Brier & adversarial block-rate benchmark
- [docs/DEMO\_SCRIPT.md](https://www.google.com/search?q=docs%2FDEMO_SCRIPT.md) — 2-minute live judge walkthrough & video recording script
