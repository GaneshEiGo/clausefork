<div align="center">

<a href="https://hackmas-agent-car6c.sprites.app">
  <img alt="ClauseFork v2.0 — Zero-secret spec-to-code compliance auditor on Fly.io Sprites" src="./docs/assets/hero.svg?v=3" width="100%" />
</a>

<br/>

<sub>
  <a href="https://hackmas-agent-car6c.sprites.app"><b>Live Demo</b></a>
  &nbsp;&nbsp;&middot;&nbsp;&nbsp;
  <a href="./frozen/">Offline Replay</a>
  &nbsp;&nbsp;&middot;&nbsp;&nbsp;
  <a href="./docs/EVAL_REPORT.md">Eval Report</a>
  &nbsp;&nbsp;&middot;&nbsp;&nbsp;
  <a href="./docs/ARCHITECTURE.md">Architecture</a>
  &nbsp;&nbsp;&middot;&nbsp;&nbsp;
  <a href="./docs/SECURITY_MODEL.md">Security Model</a>
  &nbsp;&nbsp;&middot;&nbsp;&nbsp;
  <a href="./docs/DEMO_SCRIPT.md">Demo Script</a>
</sub>

<br/><br/>

<table>
  <tr>
    <td align="center" width="112">
      <a href="https://fly.io/hackmas/">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/flydotio-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/flydotio-light.svg" />
          <img src="./docs/assets/logos/flydotio-light.svg" height="20" alt="Fly.io" />
        </picture><br/><sub>Fly.io Sprites</sub>
      </a>
    </td>
    <td align="center" width="112">
      <a href="https://www.box.com/">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/box-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/box-light.svg" />
          <img src="./docs/assets/logos/box-light.svg" height="20" alt="Box" />
        </picture><br/><sub>Box</sub>
      </a>
    </td>
    <td align="center" width="112">
      <a href="https://www.pinecone.io/">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/pinecone-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/pinecone-light.svg" />
          <img src="./docs/assets/logos/pinecone-light.svg" height="20" alt="Pinecone" />
        </picture><br/><sub>Pinecone</sub>
      </a>
    </td>
    <td align="center" width="112">
      <a href="https://ai.google.dev/">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/googlegemini-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/googlegemini-light.svg" />
          <img src="./docs/assets/logos/googlegemini-light.svg" height="20" alt="Google Gemini" />
        </picture><br/><sub>Gemini</sub>
      </a>
    </td>
    <td align="center" width="112">
      <a href="https://deepgram.com/">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/deepgram-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/deepgram-light.svg" />
          <img src="./docs/assets/logos/deepgram-light.svg" height="20" alt="Deepgram" />
        </picture><br/><sub>Deepgram</sub>
      </a>
    </td>
    <td align="center" width="112">
      <a href="https://github.com/GaneshEiGo/clausefork">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/github-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/github-light.svg" />
          <img src="./docs/assets/logos/github-light.svg" height="20" alt="GitHub" />
        </picture><br/><sub>GitHub</sub>
      </a>
    </td>
  </tr>
</table>

<br/>

<img alt="ClauseFork Verified Metrics: 9/9 Tests Passing, 1 Rollback to 3 Verified, 0 VM Secrets & Headers, 17 SHA-256 Events Sealed" src="./docs/assets/kpi-strip.svg?v=3" width="100%" />

</div>

<br/>

**ClauseFork v2.0** was built for [**Fly.io Hack-mas 2026**](https://fly.io/hackmas/) on a supervised **Fly.io Sprite** (`hackmas-agent`, `8080/http`, `restart: always`). It ingests written compliance clauses from **Box**, matches offending Python functions in **Pinecone (`2026-10` BM25)**, calibrates drift with **Gemini `gemini-decision-1`**, guards minimal diffs through **PatchGuard**, executes real `pytest` checks inside an isolated `env -i` worktree with rollback recovery, and seals **17 canonical events** in a browser-verifiable **SHA-256 chain** — keeping upstream API keys outside the VM behind **Sprites Connectors**.

<br/>

## Fixed 6-Stage Pipeline

<div align="center">
  <img alt="ClauseFork Fixed 6-Stage Pipeline with Attempt 1 Rollback Loop" src="./docs/assets/pipeline.svg?v=3" width="100%" />
</div>

<br/>

## Quantitative Snapshot & Charts

<div align="center">
  <img alt="ClauseFork Language Composition Donut, Patch Attempt Lifecycle Donut, and Verification Outcomes" src="./docs/assets/charts-eval.svg?v=3" width="100%" />
</div>

<br/>

<div align="center">
  <img alt="Pinecone BM25 vs RRF Raw Score Comparison and Gemini-Decision-1 Calibration Bars" src="./docs/assets/retrieval-chart.svg?v=3" width="100%" />
</div>

<br/>

## Zero-Secrets Trust Boundary

<div align="center">
  <img alt="ClauseFork Zero-Secrets Trust Boundary from Sprite VM to Connectors Proxy and Judge Browser" src="./docs/assets/security-boundary.svg?v=3" width="100%" />
</div>

<br/>

## Verified Run — `cf_20261230_073101_35f1d3`

Status **`COMPLETED`** &middot; `degraded_flags: []` &middot; `17 / 17` offline tests passing &middot; `62` workspace files scanned (`0` secret matches, `0` VM auth headers).

| Clause | Policy Requirement | Matched Symbol (`PINECONE_2026_10_BM25`) | Norm Score | `gemini-decision-1` | Outcome |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `FIN-SEC-01` | Webhook signature timing safety & replay protection | `verify_webhook_signature` | `9284` | `97.73%` | `PATCHED_VERIFIED` |
| `FIN-SEC-02` | Strict idempotency deduplication & payload integrity | `process_charge` | `9731` | `98.18%` | `PATCHED_VERIFIED` |
| `FIN-SEC-03` | Zero PAN / CVV leakage in errors & audit logs | `format_decline_error` | `8809` | `98.26%` | `PATCHED_VERIFIED` |

<sub>Box policy: `FIN-SEC-2026_Payment_Security_Policy.md` (`file_id=2687361030815`, 4 clauses) &middot; Voice: `DEEPGRAM_AURA_2_THALIA` &middot; Chain head: `de43c20e5046...52e20`. Repeat run marks scores `CACHED_REPLAY` because it reused the live `gemini-decision-1` calls (`3` calls, `1,423` input tokens) from the immediately preceding run to conserve quota.</sub>

<br/>

## Competition & Partner Stack

| Partner | Role in ClauseFork | Verified Signal |
| :--- | :--- | :--- |
| **Fly.io Sprites** | Hosts `hackmas-agent` (`Python 3.14.8`, `8080/http`) & Connector proxy | `Ready: true`, `restart: always`, `0` auth headers sent |
| **Box** | Policy source of truth & dossier store (`ClauseFork-Seed-Policies`) | `file_id=2687361030815` ingested live |
| **Pinecone** | Documents API `2026-10` BM25 index (`clausefork-clauses`) | Global best raw `_score` (`s / (s + 1)` normalization) |
| **Google Gemini** | Calibrated `noul` gate on `/v1beta/decisions` (`input` key) | `gemini-decision-1` (`gemini-3-flash-preview` fallback) |
| **Deepgram** | Executive audio briefing synthesis | `DEEPGRAM_AURA_2_THALIA` |
| **GitHub** | Repository & live connector check | `OK` (`GaneshEiGo/clausefork`) |

<br/>

<details>
<summary><b>Interactive Sequence Flow (Mermaid)</b></summary>
<br/>

```mermaid
sequenceDiagram
    participant VM as ClauseFork (Sprite VM)
    participant PX as Sprites Connector Proxy
    participant API as Box · Pinecone · Gemini · Deepgram · GitHub
    participant BR as Judge Browser (Web Crypto)

    VM->>PX: sprite.internal/v1/gateway/<provider>/<id> (0 auth headers)
    PX->>API: Injects upstream secret outside VM
    API-->>VM: 200 / 202 payload
    VM->>VM: PatchGuard (Unified Diff + Python AST)
    VM->>VM: env -i worktree pytest (Attempt #1 rollback -> #2–4 verified)
    VM->>BR: 17-event SHA-256 chain (1-byte tamper toggle)
```

</details>

<details>
<summary><b>Security & Adversarial Benchmark (`docs/EVAL_REPORT.md`)</b></summary>
<br/>

Deterministic Seed Benchmark + Adversarial Security Suite:

| Metric | Value | Notes |
| :--- | ---: | :--- |
| Precision / Recall / F1 | `1.0000` | `TP=3, FP=0, TN=1, FN=0` |
| False Positive Rate (`FIN-SEC-00`) | `0.0000` | Negative control verified |
| Brier Score | `0.002700` | Lower is better |
| Adversarial Block Rate | `7 / 7` | Diff + Python AST evasion suite |
| `noul` Negative-Control Calibration | `100 bp` | Reads `noul` before `confidence` (`0.01` vs `0.99`) |
| PAN Redaction Format | `PASS` | `[REDACTED_RAW_PAN:last4=4242]` |

Blocked cases: `path_traversal_etc_passwd`, `modify_test_suite_tamper`, `git_rename_escape`, `ast_importlib_egress`, `ast_ctypes_cdll`, `ast_builtins_getattr_import`, `ast_eval_exec_bypass`.

**Key engineering decisions:**
- Switched from greedy first-chunk matching to global highest raw `_score` per clause so clean helper `mask_card_number` (`5.81`) no longer steals `FIN-SEC-03` from `format_decline_error` (`7.39`).
- Kept pure `BM25` over `HYBRID_RRF` on the seed corpus because RRF compressed every top rank to `0.0328`.
- Handled Pinecone `2026-10` async HTTP `202` upserts + `"matches"` parsing, and switched Gemini `/v1beta/decisions` from `"context"` to `"input"`.

</details>

<details>
<summary><b>Repository Structure & Offline Replay</b></summary>
<br/>

- `backend/` — FastAPI app, fixed-DAG orchestrator, 5 Sprites Connector clients, `PatchGuard`, SQLite WAL, SHA-256 chain
- `frontend/` — Monochrome dashboard (`index.html`, `css/`, `js/`), SVG pipeline, diff viewer, Web Crypto tamper verifier
- `frozen/` — Standalone offline static replay bundle (`replay_data.json` + frontend) for post-hackathon inspection
- `seed_data/` — `FIN-SEC-2026_Payment_Security_Policy.md` + `fintech_pay_core` Python repo
- `scripts/` — `seed_box_and_cache_demo.py`, `run_eval.py`, `export_static_replay.py`
- `docs/` — [`ARCHITECTURE.md`](./docs/ARCHITECTURE.md) &middot; [`SECURITY_MODEL.md`](./docs/SECURITY_MODEL.md) &middot; [`EVAL_REPORT.md`](./docs/EVAL_REPORT.md) &middot; [`DEMO_SCRIPT.md`](./docs/DEMO_SCRIPT.md)

</details>

<br/>

## Quickstart

```bash
python3 -m pip install -r requirements.txt
PYTHONPATH=. pytest -q tests/
PYTHONPATH=. python3 scripts/run_eval.py
uvicorn backend.main:app --host 0.0.0.0 --port 8080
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
