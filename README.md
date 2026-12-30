<div align="center">

<a href="https://hackmas-agent-car6c.sprites.app">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/hero-light.svg" />
    <img alt="ClauseFork v2.0 — Zero-secret spec-to-code compliance auditor on Fly.io Sprites" src="./docs/assets/hero-light.svg" width="100%" />
  </picture>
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
    <td align="center" width="110">
      <a href="https://fly.io/hackmas/">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/flydotio-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/flydotio-light.svg" />
          <img src="./docs/assets/logos/flydotio-light.svg" height="20" alt="Fly.io" />
        </picture><br/><sub>Fly.io Sprites</sub>
      </a>
    </td>
    <td align="center" width="110">
      <a href="https://www.box.com/">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/box-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/box-light.svg" />
          <img src="./docs/assets/logos/box-light.svg" height="20" alt="Box" />
        </picture><br/><sub>Box</sub>
      </a>
    </td>
    <td align="center" width="110">
      <a href="https://www.pinecone.io/">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/pinecone-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/pinecone-light.svg" />
          <img src="./docs/assets/logos/pinecone-light.svg" height="20" alt="Pinecone" />
        </picture><br/><sub>Pinecone</sub>
      </a>
    </td>
    <td align="center" width="110">
      <a href="https://ai.google.dev/">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/googlegemini-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/googlegemini-light.svg" />
          <img src="./docs/assets/logos/googlegemini-light.svg" height="20" alt="Google Gemini" />
        </picture><br/><sub>Gemini</sub>
      </a>
    </td>
    <td align="center" width="110">
      <a href="https://deepgram.com/">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/logos/deepgram-dark.svg" />
          <source media="(prefers-color-scheme: light)" srcset="./docs/assets/logos/deepgram-light.svg" />
          <img src="./docs/assets/logos/deepgram-light.svg" height="20" alt="Deepgram" />
        </picture><br/><sub>Deepgram</sub>
      </a>
    </td>
    <td align="center" width="110">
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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/metrics-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/metrics-light.svg" />
  <img alt="ClauseFork Verified Metrics: 9/9 Tests Passing, 1 Rollback to 3 Verified, 0 VM Secrets & Headers, 17 SHA-256 Events Sealed" src="./docs/assets/metrics-light.svg" width="100%" />
</picture>

</div>

<br/>

**ClauseFork v2.0** was built for [**Fly.io Hack-mas 2026**](https://fly.io/hackmas/) on a supervised **Fly.io Sprite** (`hackmas-agent`, `8080/http`, `restart: always`). It turns written compliance policies into AST-guarded, `pytest`-verified code patches — while every upstream credential stays outside the VM behind **Sprites Connectors**.

<br/>

## Architecture

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/pipeline-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/pipeline-light.svg" />
    <img alt="ClauseFork Fixed 6-Stage Pipeline with Attempt 1 Rollback Loop" src="./docs/assets/pipeline-light.svg" width="100%" />
  </picture>
</div>

<br/>

## Verified Run — `cf_20261230_073101_35f1d3`

Status **`COMPLETED`** · `degraded_flags: []` · `17 / 17` offline tests passing · `62` workspace files scanned (`0` secret matches, `0` VM auth headers).

| Clause | Requirement | Matched Symbol (`PINECONE_2026_10_BM25`) | Score | `gemini-decision-1` | Outcome |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `FIN-SEC-01` | Webhook signature timing safety & replay protection | `verify_webhook_signature` | `9284` | `97.73%` | `PATCHED_VERIFIED` |
| `FIN-SEC-02` | Strict idempotency deduplication & payload integrity | `process_charge` | `9731` | `98.18%` | `PATCHED_VERIFIED` |
| `FIN-SEC-03` | Zero PAN / CVV leakage in errors & audit logs | `format_decline_error` | `8809` | `98.26%` | `PATCHED_VERIFIED` |

<sub>Box source: `FIN-SEC-2026_Payment_Security_Policy.md` (`file_id=2687361030815`, 4 clauses) · Voice: `DEEPGRAM_AURA_2_THALIA` · Chain head: `de43c20e5046...52e20`. Repeat run marks scores `CACHED_REPLAY` because it reused the live `gemini-decision-1` calls (`3` calls, `1,423` input tokens) from the immediately preceding run to conserve quota.</sub>

<br/>

## Competition & Partner Stack

| Partner | Role in ClauseFork | Verified Signal |
| :--- | :--- | :--- |
| **Fly.io Sprites** | Hosts `hackmas-agent` (`Python 3.14.8`, `8080/http`) & Connector proxy | `Ready: true`, `restart: always`, `0` auth headers sent |
| **Box** | Policy source of truth & dossier destination (`ClauseFork-Seed-Policies`) | `file_id=2687361030815` ingested live |
| **Pinecone** | Documents API `2026-10` BM25 index (`clausefork-clauses`) | Global best raw `_score` (`s / (s + 1)` normalization) |
| **Google Gemini** | Calibrated `noul` gate on `/v1beta/decisions` (`input` key) | `gemini-decision-1` (`gemini-3-flash-preview` fallback) |
| **Deepgram** | Executive audio briefing synthesis | `DEEPGRAM_AURA_2_THALIA` |
| **GitHub** | Repository & live connector check | `OK` (`GaneshEiGo/clausefork`) |

<br/>

<details>
<summary><b>Security & Zero-Secrets Proof</b></summary>
<br/>

- **Proxy boundary:** All 5 external services route through `http://sprite.internal/v1/gateway/<provider>/<id>`; `auth_headers_sent_total == 0` and `secret_pattern_matches_in_workspace == 0` across `62` files.
- **Exfiltration check:** `POST /api/security/exfil-probe` verifies an isolated subprocess sees zero env secrets and cannot read `gateways.env` (`0o600`).
- **Two-layer PatchGuard (`7 / 7` adversarial cases blocked):** Pre-apply diff guard rejects path traversal, test tampering, and `git rename/copy`; post-apply Python AST guard rejects `importlib`, `ctypes`, `getattr(__builtins__, ...)`, and `eval/exec`.
- **Tamper-evident audit chain:** `17` canonical UTF-8 events chained with SHA-256 and verified directly inside the judge's browser via Web Crypto, including a 1-byte tamper toggle.

</details>

<details>
<summary><b>Evaluation Metrics & Engineering Notes</b></summary>
<br/>

Measured in [`docs/EVAL_REPORT.md`](./docs/EVAL_REPORT.md) (Deterministic Seed Benchmark + Adversarial Security Suite):

| Metric | Value | Notes |
| :--- | ---: | :--- |
| Precision / Recall / F1 | `1.0000` | `TP=3, FP=0, TN=1, FN=0` |
| False Positive Rate (`FIN-SEC-00`) | `0.0000` | Negative control verified |
| Brier Score | `0.002700` | Lower is better |
| Adversarial Block Rate | `7 / 7` | Diff + Python AST evasion suite |
| `noul` Negative-Control Calibration | `100 bp` | Reads `noul` before `confidence` (`0.01` vs `0.99`) |

**Key fixes during Hack-mas:**
- Replaced greedy first-chunk matching with global highest raw `_score` per clause so clean helper `mask_card_number` no longer intercepts `FIN-SEC-03` from `format_decline_error`.
- Benchmarked Pinecone `HYBRID_RRF` vs `BM25`; RRF tied top ranks at `0.0328`, while pure `BM25` separated every offending function (`36.20`, `12.97`, `7.39`).
- Accepted Pinecone `2026-10` HTTP `202` async upserts and parsed `"matches"`; switched Gemini `/v1beta/decisions` payload from `"context"` to `"input"`.

</details>

<details>
<summary><b>Repository Structure & Offline Replay</b></summary>
<br/>

- `backend/` — FastAPI server, fixed-DAG orchestrator, 5 Sprites Connector clients, `PatchGuard`, SQLite WAL, SHA-256 chain
- `frontend/` — Monochrome dashboard (`index.html`, `css/`, `js/`), SVG pipeline, diff viewer, Web Crypto tamper verifier
- `frozen/` — Standalone offline static replay bundle (`replay_data.json` + frontend) so judges can inspect everything post-hackathon
- `seed_data/` — `FIN-SEC-2026_Payment_Security_Policy.md` + `fintech_pay_core` Python repo
- `scripts/` — `seed_box_and_cache_demo.py`, `run_eval.py`, `export_static_replay.py`
- `docs/` — [`ARCHITECTURE.md`](./docs/ARCHITECTURE.md) · [`SECURITY_MODEL.md`](./docs/SECURITY_MODEL.md) · [`EVAL_REPORT.md`](./docs/EVAL_REPORT.md) · [`DEMO_SCRIPT.md`](./docs/DEMO_SCRIPT.md)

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
