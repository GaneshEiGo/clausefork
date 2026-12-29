"""ClauseFork configuration and isolated GatewayRegistry.

Gateway URLs are loaded from ~/.config/clausefork/gateways.env (chmod 600,
outside Git) into a private in-memory object that masks URLs in __repr__/__str__
and NEVER exports them into os.environ or child subprocesses.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

REQUIRED_CONNECTORS = ("gemini", "box", "pinecone", "deepgram", "github")

GATEWAY_ENV_MAP = {
    "gemini": "GEMINI_GATEWAY_URL",
    "box": "BOX_GATEWAY_URL",
    "pinecone": "PINECONE_GATEWAY_URL",
    "deepgram": "DEEPGRAM_GATEWAY_URL",
    "github": "GITHUB_GATEWAY_URL",
}


class GatewayRegistry:
    """Private container for Sprites 2 internal gateway URLs (never leaked to repr/env)."""

    def __init__(self, urls: dict[str, str]) -> None:
        self._urls: dict[str, str] = {
            k: v.rstrip("/") for k, v in urls.items() if v and v.strip()
        }

    def get(self, connector: str) -> str | None:
        return self._urls.get(connector.lower())

    def require(self, connector: str) -> str:
        url = self.get(connector)
        if not url:
            raise RuntimeError(
                f"Gateway URL for connector '{connector}' is not configured in gateways.env"
            )
        return url

    def configured_names(self) -> list[str]:
        return sorted(self._urls.keys())

    def masked_host(self, connector: str) -> str:
        url = self.get(connector)
        if not url:
            return "unconfigured"
        return f"sprite.internal/v1/gateway/{connector}/<redacted>"

    def __repr__(self) -> str:
        return f"GatewayRegistry(configured={self.configured_names()})"

    __str__ = __repr__


@dataclass(frozen=True)
class Settings:
    repo_root: Path
    data_dir: Path
    sandbox_root: Path
    gateways_env_path: Path
    pinecone_index: str = "clausefork-clauses"
    box_policies_folder_name: str = "ClauseFork-Seed-Policies"
    box_reports_folder_name: str = "ClauseFork-Reports"
    sprite_name: str = "hackmas-agent"
    budget_cap_usd: float = 0.80
    max_live_runs_per_day: int = 10
    live_run_cooldown_sec: int = 60
    max_patch_attempts: int = 2
    pytest_timeout_sec: int = 25
    max_diff_changed_lines: int = 80
    gateways: GatewayRegistry = field(default_factory=lambda: GatewayRegistry({}))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "runs.db"

    @property
    def audio_cache_dir(self) -> Path:
        return self.data_dir / "cache" / "audio"

    @property
    def transcript_cache_dir(self) -> Path:
        return self.data_dir / "cache" / "transcripts"

    @property
    def llm_cache_dir(self) -> Path:
        return self.data_dir / "cache" / "llm"

    @property
    def demo_cache_path(self) -> Path:
        return self.data_dir / "cache" / "demo_seed_run.json"

    @property
    def dossiers_dir(self) -> Path:
        return self.data_dir / "dossiers"

    @property
    def mirrors_dir(self) -> Path:
        return self.data_dir / "mirrors"

    def ensure_dirs(self) -> None:
        for path in (
            self.data_dir,
            self.audio_cache_dir,
            self.transcript_cache_dir,
            self.llm_cache_dir,
            self.dossiers_dir,
            self.mirrors_dir,
            self.sandbox_root,
        ):
            path.mkdir(parents=True, exist_ok=True)


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE file without mutating os.environ."""
    parsed: dict[str, str] = {}
    if not path.exists() or not path.is_file():
        return parsed
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and value:
            parsed[key] = value
    return parsed


def check_gateways_file_permissions(path: Path) -> tuple[bool, str | None]:
    """Verify gateways.env exists and has 0600 permissions."""
    if not path.exists():
        return False, None
    mode = stat.S_IMODE(path.stat().st_mode)
    return mode == 0o600, oct(mode)


def load_settings(
    repo_root: Path | None = None,
    data_dir: Path | None = None,
    gateways_env_path: Path | None = None,
) -> Settings:
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    gw_path = (
        gateways_env_path
        or Path(
            os.environ.get(
                "CLAUSEFORK_GATEWAYS_FILE",
                str(Path.home() / ".config" / "clausefork" / "gateways.env"),
            )
        )
    ).expanduser()

    file_values = parse_env_file(gw_path)

    urls: dict[str, str] = {}
    for conn_name, env_key in GATEWAY_ENV_MAP.items():
        if env_key in file_values:
            urls[conn_name] = file_values[env_key]

    default_data = Path(
        file_values.get("CLAUSEFORK_DATA_DIR")
        or os.environ.get("CLAUSEFORK_DATA_DIR")
        or str(root / "var")
    )
    resolved_data = (data_dir or default_data).resolve()
    sandbox_root = Path(
        os.environ.get("CLAUSEFORK_SANDBOX_ROOT", "/tmp/clausefork-sandboxes")
    )

    budget_raw = file_values.get("CLAUSEFORK_BUDGET_CAP_USD") or os.environ.get(
        "CLAUSEFORK_BUDGET_CAP_USD", "0.80"
    )
    try:
        budget_cap = min(0.80, max(0.10, float(budget_raw)))
    except ValueError:
        budget_cap = 0.80

    settings = Settings(
        repo_root=root,
        data_dir=resolved_data,
        sandbox_root=sandbox_root,
        gateways_env_path=gw_path,
        pinecone_index=file_values.get("PINECONE_INDEX_NAME", "clausefork-clauses"),
        budget_cap_usd=budget_cap,
        gateways=GatewayRegistry(urls),
    )
    settings.ensure_dirs()
    return settings