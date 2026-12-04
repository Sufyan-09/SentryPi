"""M01 — configuration and environment (FR-all).

Loads ``.env`` + ``config/hardware.<profile>.yaml`` and validates everything with
Pydantic. The app refuses to start on invalid configuration with a clear message
(T-CF-01) rather than failing later in a service thread.
"""

from __future__ import annotations

import functools
import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Validated runtime configuration. Every field maps to ``SENTRYPI_<NAME>``."""

    model_config = SettingsConfigDict(
        env_prefix="SENTRYPI_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["dev", "prod"] = "dev"
    hal: Literal["mock", "lab", "real"] = "mock"
    topology: Literal["behind_router", "downstream_of_router"] = "behind_router"

    data_dir: Path = Path("./data")
    db_path: Path = Path("./data/sentrypi.db")
    config_dir: Path = REPO_ROOT / "config"

    cache_backend: Literal["auto", "memory", "redis"] = "auto"
    redis_url: str = "redis://localhost:6379/0"

    secret_key: str = "change-me-dev-only"
    jwt_access_min: int = 15
    idle_timeout_min: int = 15  # OQ-05: middleware, not Flask-Limiter

    bridge_watchdog_s: int = 90
    grace_listen_h: int = 24
    grace_review_h: int = 48
    grace_fragile_h: int = 72

    ntfy_base: str = "https://ntfy.sh"
    ntfy_topic_prefix: str = "sentrypi"
    # Random topic secret generated at first boot and persisted so the ntfy topic
    # is unpredictable (T-NT-04). Empty means "generate on first use".
    ntfy_topic_secret: str = ""
    whatsapp_enabled: bool = False
    whatsapp_token: str = ""
    whatsapp_phone_id: str = ""
    whatsapp_to: str = ""

    nvd_api_key: str = ""

    llm_enabled: bool = True
    llm_mode: Literal["template", "llama"] = "template"
    llm_model_path: Path = Path("./data/models/qwen2.5-1.5b-instruct-q4_k_m.gguf")

    time_scale: float = 1.0
    retention_days: int = 30
    disk_warn_pct: int = 80
    disk_prune_pct: int = 90
    log_level: str = "INFO"

    # Anomaly detection (OQ-09 defaults, tunable)
    anomaly_min_clean_snapshots: int = 500
    anomaly_min_days: int = 7
    anomaly_contamination_abort_pct: float = 30.0
    anomaly_extension_days: int = 3
    anomaly_contamination: float = 0.05

    # Not part of the appliance config: overridden by tests.
    hal_profile: str | None = None

    @field_validator("log_level")
    @classmethod
    def _upper(cls, v: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if v.upper() not in allowed:
            raise ValueError(f"log_level must be one of {sorted(allowed)}")
        return v.upper()

    @model_validator(mode="after")
    def _check_grace_order(self) -> Settings:
        if not (self.grace_listen_h <= self.grace_review_h <= self.grace_fragile_h):
            raise ValueError(
                "grace windows must satisfy listen <= review <= fragile "
                f"(got {self.grace_listen_h}/{self.grace_review_h}/{self.grace_fragile_h})"
            )
        if not (0 <= self.disk_warn_pct < self.disk_prune_pct <= 100):
            raise ValueError("require 0 <= disk_warn_pct < disk_prune_pct <= 100")
        if self.env == "prod" and self.secret_key.startswith("change-me"):
            raise ValueError("SENTRYPI_SECRET_KEY must be set to a real value when env=prod")
        return self

    def ensure_dirs(self) -> None:
        for sub in ("models", "scenarios", "pcaps", "logs"):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def hardware_profile(self) -> dict[str, Any]:
        """Load ``config/hardware.<profile>.yaml``; defaults to the HAL mode name."""
        name = self.hal_profile or ("dev" if self.hal in {"mock", "lab"} else "pi5")
        path = self.config_dir / f"hardware.{name}.yaml"
        if not path.exists():
            raise FileNotFoundError(f"hardware profile not found: {path}")
        with path.open(encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}


@functools.lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings singleton."""
    settings = Settings()
    settings.ensure_dirs()
    return settings


def reset_settings_cache() -> None:
    """Test hook: drop the singleton so the next call re-reads the environment."""
    get_settings.cache_clear()


def main() -> int:
    """``python -m sentrypi.settings`` — validate config and print a summary."""
    try:
        s = get_settings()
    except Exception as exc:  # noqa: BLE001 - surfaced verbatim to the operator
        print(f"[FATAL] invalid SentryPi configuration:\n  {exc}")
        print("Fix .env (see .env.example) and retry. The appliance will not start.")
        return 2
    profile = s.hardware_profile()
    print(f"SentryPi {os.environ.get('SENTRYPI_ENV', s.env)}")
    print(f"  hal={s.hal} profile={profile.get('profile')} topology={s.topology}")
    print(f"  db={s.db_path} cache={s.cache_backend} llm={s.llm_mode}")
    print(f"  grace={s.grace_listen_h}/{s.grace_review_h}/{s.grace_fragile_h} h")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
