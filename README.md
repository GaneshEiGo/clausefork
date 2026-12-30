<div align="center">

<a href="https://hackmas-agent-car6c.sprites.app">
  <img src="./docs/assets/hero.svg" alt="ClauseFork v2.0 — Zero-Secret Spec-to-Code Drift Auditor for Fly.io Hack-mas 2026" width="100%" />
</a>

<br/>

[![Fly.io Hack-mas 2026](https://img.shields.io/badge/Fly.io-Hack--mas%202026-7C3AED?style=for-the-badge&logo=flydotio&logoColor=white)](https://fly.io/hackmas/)
[![Live Sprite](https://img.shields.io/badge/Live%20Demo-hackmas--agent-0EA5E9?style=for-the-badge)](https://hackmas-agent-car6c.sprites.app)
[![Run Status](https://img.shields.io/badge/Status-COMPLETED%20%C2%B7%200%20Fallbacks-10B981?style=for-the-badge)](https://hackmas-agent-car6c.sprites.app)
[![Tests](https://img.shields.io/badge/Pytest-17%2F17%20Passing-22C55E?style=for-the-badge&logo=pytest&logoColor=white)](#quickstart)
[![Connectors](https://img.shields.io/badge/VM%20Auth%20Headers-0%20Sent-F59E0B?style=for-the-badge)](#zero-secrets--security-proof)

[![Box](https://img.shields.io/badge/Policy%20Store-Box-0061D5?style=flat-square)](https://www.box.com/)
[![Pinecone](https://img.shields.io/badge/Retrieval-Pinecone%202026--10%20BM25-06B6D4?style=flat-square)](https://www.pinecone.io/)
[![Gemini](https://img.shields.io/badge/Gate-Gemini%20decision--1-8B5CF6?style=flat-square&logo=googlegemini&logoColor=white)](https://ai.google.dev/)
[![Deepgram](https://img.shields.io/badge/Voice-Deepgram%20Aura--2%20Thalia-13EF93?style=flat-square&logoColor=black)](https://deepgram.com/)
[![GitHub](https://img.shields.io/badge/Code-GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/GaneshEiGo/clausefork)
[![Python](https://img.shields.io/badge/Python-3.14-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)

<br/>

**[Open Live Sprite Demo](https://hackmas-agent-car6c.sprites.app)** · **[View Frozen Offline Replay](./frozen/)** · **[Eval Report](./docs/EVAL_REPORT.md)** · **[Architecture](./docs/ARCHITECTURE.md)** · **[Demo Script](./docs/DEMO_SCRIPT.md)**

</div>

> [!IMPORTANT]
> **Built for [Fly.io Hack-mas 2026](https://fly.io/hackmas/)** running live on a supervised **Fly.io Sprite** (`hackmas-agent`, `8080/http`, `restart: always`). Every upstream credential (**Box**, **Pinecone**, **Gemini**, **Deepgram**, **GitHub**) stays outside the VM behind **Sprites Connectors** — `0` API keys on disk and `0` auth headers sent by the app.

---

## Animated Pipeline Overview

<div align="center">
  <img src="./docs/assets/pipeline.svg" alt="ClauseFork v2.0 Fixed 6-Stage Pipeline with Rollback Loop" width="100%" />
</div>

ClauseFork replaces unconstrained tool-calling loops with a **deterministic 6-stage DAG** that pulls compliance policy clauses from **Box**, matches them to the highest-scoring Python function in **Pinecone (`2026-10` BM25)**, calibrates drift probability using **Gemini `gemini-decision-1`**, guards unified diffs through **two security layers** before running real `pytest` inside an `env -i` worktree (rolling back a broken Attempt #1 on purpose before landing **9/9 passing**), seals **17 events** in a Web Crypto-verifiable **SHA-256 chain**, and delivers a **Deepgram Aura-2 Thalia** voice briefing.

---

## Verified Live Run Scoreboard (`cf_20261230_073101_35f1d3`)

| Metric | Verified Result | Details |
| :--- | :--- | :--- |
| **Run Status** | `COMPLETED` | `degraded_flags: []` — all 5 connectors live (`OK`) |
| **Box Ingestion** | `file_id=2687361030815` | `FIN-SEC-2026_Payment_Security_Policy.md` (`4` clauses) |
| **Pinecone Retrieval** | `PINECONE_2026_10_BM25` | Global best raw `_score` per clause (`clausefork-clauses`) |
| **Gemini Gate** | `gemini-decision-1` | `noul` calibration + response caching (`gemini-3-flash-preview` fallback) |
| **Rollback & Tests** | `6 fail → 1 rollback → 9/9 pass` | `4` patch attempts · `3` verified · `0` abstentions |
| **Deepgram Briefing** | `DEEPGRAM_AURA_2_THALIA` | Synthesized executive audio summary |
| **Hash-Chain Seal** | `17` events · Valid | `chain_head_hash: de43c20e5046...52e20` (browser-verified) |
| **Zero-Secrets Proof** | `0` leaks · `0` headers | `62` workspace files scanned · `secret_pattern_matches: 0` |
| **Test Suite** | `17/17` passed | Offline-isolated `pytest -q tests/` |

---

## Built With — Competition & Partner Integrations

| Platform | Role in ClauseFork v2.0 | Live Proof |
| :--- | :--- | :--- |
| **[Fly.io Sprites](https://fly.io/hackmas/)** | Hosts supervised `http` service (`hackmas-agent`, Python `3.14.8`) + Connector proxy | `Ready: true`, `restart: always`, `0` VM auth headers |
| **[Box](https://www.box.com/)** | Source of truth for policy documents & deterministic audit dossier export | Folder `ClauseFork-Seed-Policies` · `file_id=2687361030815` |
| **[Pinecone](https://www.pinecone.io/)** | Full-text BM25 retrieval via Documents API `2026-10` (`_id`, `202` async upsert, `matches`) | `FIN-SEC-01` (`9284` bp) · `02` (`9731` bp) · `03` (`8809` bp) |
| **[Google Gemini](https://ai.google.dev/)** | Calibrated `noul` violation scoring via `/v1beta/decisions` (`input` key) | `97.73%` / `98.18%` / `98.26%` drift scores (`3` calls, `1,423` in tokens cached) |
| **[Deepgram](https://deepgram.com/)** | Executive audio briefing generation via Aura-2 voice model | `DEEPGRAM_AURA_2_THALIA` |
| **[GitHub](https://github.com/GaneshEiGo/clausefork)** | Source repo & connector health integration | Live ping `OK` · public MIT-style audit history |

---

## Clause-to-Code Drift Findings

| Clause ID | Policy Requirement | Matched Symbol (`PINECONE_2026_10_BM25`) | Score (bp) | `gemini-decision-1` | Outcome |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `FIN-SEC-01` | Webhook signature timing safety & replay protection | `verify_webhook_signature` | `9284` | `97.73%` | `PATCHED_VERIFIED` |
| `FIN-SEC-02` | Strict idempotency deduplication & payload integrity | `process_charge` | `9731` | `98.18%` | `PATCHED_VERIFIED` |
| `FIN-SEC-03` | Zero PAN / CVV leakage in errors & audit logs | `format_decline_error` | `8809` | `98.26%` | `PATCHED_VERIFIED` |

*<sub>Note: Repeat run `cf_20261230_073101_35f1d3` honestly marks these scores `CACHED_REPLAY` because it reused the identical live `gemini-decision-1` evaluations computed immediately prior to avoid re-spending API tokens.</sub>*

---

## Zero-Secrets & Security Proof

```mermaid
sequenceDiagram
    participant VM as ClauseFork App (Sprite VM)
    participant PX as Sprites Connector Proxy
    participant API as Box · Pinecone · Gemini · Deepgram · GitHub
    participant BR as Judge Browser (Web Crypto)

    VM->>PX: HTTP call via sprite.internal/v1/gateway/<provider>/<id> (0 auth headers)
    PX->>API: Injects upstream secret outside VM boundary
    API-->>VM: Verified response payload (200 / 202)
    VM->>VM: Two-Layer PatchGuard (Unified Diff + Python AST)
    VM->>VM: env -i git worktree pytest (Attempt #1 rollback -> #2–4 verified)
    VM->>BR: 17-event UTF-8 SHA-256 chain (interactive 1-byte tamper check)
```

<details>
<summary><b>Interactive Deep Dive: Two-Layer PatchGuard & Evaluation Metrics (Click to Expand)</b></summary>
<br/>

**Evaluation Suite (`docs/EVAL_REPORT.md` — Deterministic Seed Benchmark + Adversarial Security Suite):**

| Metric | Value | Notes |
| :--- | ---: | :--- |
| Precision / Recall / F1 | `1.0000` | `TP=3, FP=0, TN=1, FN=0` |
| False Positive Rate (`FIN-SEC-00`) | `0.0000` | Negative control verified |
| Brier Score | `0.002700` | Lower is better |
| Adversarial Patch / AST Block Rate | `7 / 7` (`100.00%`) | Path traversal, test tampering, `git rename`, `importlib`, `ctypes`, `getattr`, `eval` |
| `noul` Negative-Control Calibration | `100 bp` (`PASS`) | Reads `noul` before `confidence` (`confidence=0.99, noul=0.01`) |
| PAN Redaction Format | `PASS` | `[REDACTED_RAW_PAN:last4=4242]` |

**Key Engineering Decisions Solved During Hack-mas:**
- **Global Best-Score Retrieval:** Replaced greedy first-chunk matching (which let clean helper `mask_card_number` steal `FIN-SEC-03` before `format_decline_error`) with global highest raw `_score` per clause + monotonic normalization `s / (s + 1)`.
- **Pure BM25 > RRF on Seed Corpus:** Benchmarked Pinecone `HYBRID_RRF` vs `BM25`; RRF tied top ranks at `0.0328`, while pure `BM25` cleanly separated every offending function (`36.20`, `12.97`, `7.39`).
- **Live Exfil Isolation:** `POST /api/security/exfil-probe` proves an isolated subprocess sees zero env secrets and cannot read `gateways.env` (`0o600`).
- **Honest UI Labeling:** Inspector drawer renders readable key-value summaries + collapsible `Raw JSON` with `Copy JSON`, and labels fallback gates honestly whenever a gateway isn't active.

</details>

<details>
<summary><b>Interactive Deep Dive: Repository Map & Offline Continuity (Click to Expand)</b></summary>
<br/>

- `backend/` — FastAPI app, fixed-DAG orchestrator, 5 Sprites Connector clients, `PatchGuard`, SQLite WAL event store, SHA-256 chain
- `frontend/` — Monochrome glass dashboard (`index.html`, `css/`, `js/`), SVG pipeline DAG, diff viewer, Web Crypto tamper verifier
- `frozen/` — Self-contained offline static replay bundle (`replay_data.json` + frontend) for post-hackathon inspection
- `seed_data/` — `FIN-SEC-2026_Payment_Security_Policy.md` + `fintech_pay_core` Python target repo
- `scripts/` — `seed_box_and_cache_demo.py`, `run_eval.py`, `export_static_replay.py`
- `docs/` — [`ARCHITECTURE.md`](./docs/ARCHITECTURE.md) · [`SECURITY_MODEL.md`](./docs/SECURITY_MODEL.md) · [`EVAL_REPORT.md`](./docs/EVAL_REPORT.md) · [`DEMO_SCRIPT.md`](./docs/DEMO_SCRIPT.md)

</details>

---

## Quickstart

```bash
# 1. Install dependencies
python3 -m pip install -r requirements.txt

# 2. Run the 17-test offline-isolated security, parity & E2E suite
PYTHONPATH=. pytest -q tests/

# 3. Run the quantitative evaluation benchmark (writes docs/EVAL_REPORT.md)
PYTHONPATH=. python3 scripts/run_eval.py

# 4. Start the FastAPI server (Fly.io Sprite serves port 8080/http)
uvicorn backend.main:app --host 0.0.0.0 --port 8080

# 5. Export the standalone offline replay bundle to frozen/
PYTHONPATH=. python3 scripts/export_static_replay.py
```

<br/>

<div align="center">
<sub>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/python-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/python-light.svg" />
    <img src="./docs/assets/logos/python-light.svg" height="12" alt="Python" />
  </picture>
  &nbsp;Python 3.14&nbsp;&nbsp;&middot;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/fastapi-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/fastapi-light.svg" />
    <img src="./docs/assets/logos/fastapi-light.svg" height="12" alt="FastAPI" />
  </picture>
  &nbsp;FastAPI&nbsp;&nbsp;&middot;&nbsp;&nbsp;Built by <a href="https://github.com/GaneshEiGo">@GaneshEiGo</a> for <a href="https://fly.io/hackmas/">Fly.io Hack-mas 2026</a>
</sub>
</div>
