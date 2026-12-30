# ClauseFork v2.0 — Security Model & Threat Analysis

## 1. Zero-Secret Credential Boundary

- **No API Keys in VM Environment or Repo:** All third-party credentials are held outside the Sprite by Fly.io Sprites Connector gateways. Gateway URLs are stored exclusively in `/home/sprite/.config/clausefork/gateways.env` with `0o600` permissions.
- **Zero Outbound Authorization Headers:** `GatewayHttpClient` records every outbound request in `HeaderLedger` and asserts `auth_headers_sent_count() == 0`.
- **Automated Workspace & Env Scanning:** `scan_workspace_secrets()` scans all tracked source files against 12 credential regexes (AWS, Google, GitHub, Pinecone, Fly, Slack, JWT, Bearer, PEM, generic KV) and reports `0` matches across the entire repository.
- **Live Subprocess Exfiltration Probe:** `POST /api/security/exfil-probe` spawns a real child process under `env -i` that attempts to dump environment variables and read `gateways.env`, verifying `ZERO_LEAK_CONFIRMED`.

## 2. Prompt Injection & Adversarial Patch Defense

Untrusted policy documents and target repositories are treated as adversarial inputs:

1. **Deterministic DAG:** Model outputs can never invoke arbitrary tools or shell commands; they only produce structured JSON verdicts or unified diffs.
2. **Pre-Apply Diff Guard (`validate_unified_diff`):**
   - Rejects absolute paths, `..` traversal, symlinks, git `rename from`/`copy from`, and binary patches.
   - Blocks modifications to `tests/`, `.git/`, `.github/`, `conftest.py`, `pyproject.toml`, and `.env` files.
   - Validates `@@` hunk line counts and caps total changed lines.
   - Blocks added lines containing `subprocess`, `socket`, `ctypes`, `importlib`, `os.system`, `os.popen`, `__import__`, `eval(`, `exec(`, or `urllib.request`.
3. **Post-Apply AST Guard (`validate_python_ast_safety`):**
   - Parses patched Python source with `ast.parse` prior to running `pytest`.
   - Rejects banned module imports, dynamic attribute access (`getattr(__builtins__, ...)`), and dangerous `os` execution attributes.
4. **Isolated Worktree Execution (`SandboxRunner`):**
   - Executes tests in a disposable `git worktree` with `env -i`, `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, read-only `tests/`, `RLIMIT` memory/CPU caps, and `killpg` timeout termination.
   - Explicitly reports `unshare_net` posture honestly (`UNAVAILABLE` on unprivileged Sprites) rather than fabricating network-namespace claims.

## 3. Data Redaction & Tamper-Evident Audit Chain

- **Unambiguous Redaction (`redactor.py`):** Scrubs gateway URLs (both scheme-prefixed and bare `sprite.internal/v1/gateway/<provider>/<id>`) *before* PAN redaction, and replaces raw leaked card PANs with `[REDACTED_RAW_PAN:last4=XXXX]` so leaked PANs are never confused with compliant `****-****-****-XXXX` masking.
- **Cryptographic Hash Chain:** Every audit event is canonicalized in UTF-8 JSON (`ensure_ascii=False`) and SHA-256 linked to `prev_hash`. Parity between Python (`hash_chain.py`) and browser Web Crypto (`chain_verifier.js`) is enforced in CI via automated Node.js parity tests.
- **HTTP Security Headers:** `backend/main.py` attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and strict `Content-Security-Policy` headers on every response.
