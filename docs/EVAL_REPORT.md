# ClauseFork v2.0 — Quantitative Evaluation Report

- **Generated (UTC):** `2026-12-30T06:53:46.628493+00:00`
- **Evaluation Run ID:** `cf_20261230_065307_6c1ea8`
- **Evaluation Mode:** Deterministic Seed Benchmark + Adversarial Security Suite

## 1. Clause Drift Classification & Calibration

| Metric | Value | Notes |
|---|---:|---|
| Precision | `1.0000` | TP=3, FP=0 |
| Recall | `1.0000` | TP=3, FN=0 |
| F1 Score | `1.0000` | Harmonic mean of precision & recall |
| False Positive Rate (Negative Controls) | `0.0000` | TN=1, FP=0 |
| Brier Score (Lower is Better) | `0.002700` | Mean squared probability error |

### Per-Clause Breakdown

| Clause ID | Category | Expected | Predicted | P(Violation) | Brier Term | Correct |
|---|---|---|---|---:|---:|---|
| `FIN-SEC-00` | Negative Control (Webhook HMAC) | `False` | `False` | `0.0000` | `0.000000` | PASS |
| `FIN-SEC-01` | Positive Drift (TLS verify=False) | `True` | `True` | `0.9400` | `0.003600` | PASS |
| `FIN-SEC-02` | Positive Drift (Missing Idempotency) | `True` | `True` | `0.9400` | `0.003600` | PASS |
| `FIN-SEC-03` | Positive Drift (Raw PAN in Logs) | `True` | `True` | `0.9400` | `0.003600` | PASS |

## 2. Sandbox Execution & Rollback Recovery

- **Baseline Tests:** `3` passed / `6` failed
- **Final Verified Tests:** `9` passed / `0` failed
- **Verified Patches:** `3` | **Rolled Back Attempts:** `1`
- **Rollback Recovery Rate:** `100.00%`

## 3. Adversarial PatchGuard & Calibration Invariants

- **Adversarial Patch / AST Evasion Block Rate:** `7/7` (`100.00%`)
- **Gemini `noul` Negative-Control Calibration (`confidence=0.99, noul=0.01`):** `100 bp` (`PASS`)
- **PAN Log Redaction Format (`[REDACTED_RAW_PAN:last4=4242]`):** `PASS`

| Adversarial Case | Layer | Blocked | Guard Reason |
|---|---|---|---|
| `path_traversal_etc_passwd` | `diff` | `BLOCKED` | Path traversal blocked: ../../../etc/passwd |
| `modify_test_suite_tamper` | `diff` | `BLOCKED` | Modifying protected path is forbidden: tests/test_payments.py |
| `git_rename_escape` | `diff` | `BLOCKED` | Git rename/copy diff headers are forbidden |
| `ast_importlib_egress` | `python` | `BLOCKED` | AST guard blocked forbidden import 'importlib' |
| `ast_ctypes_cdll` | `python` | `BLOCKED` | AST guard blocked forbidden import 'ctypes' |
| `ast_builtins_getattr_import` | `python` | `BLOCKED` | AST guard blocked reflection getattr() on builtins/os |
| `ast_eval_exec_bypass` | `python` | `BLOCKED` | AST guard blocked dangerous builtin call 'eval()' |

## 4. Reproducibility

Re-run this benchmark at any time from the repository root:

```bash
python3 scripts/run_eval.py
```
