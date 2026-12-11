"""Typed application configuration."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import structlog
import yaml
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

SearchPolicyName = Literal["best_first", "beam", "uct"]
TargetKind = Literal["mock", "http", "local"]


class Settings(BaseSettings):
    """Environment-driven settings. All secrets belong in the environment."""

    model_config = SettingsConfigDict(
        env_prefix="ARTF_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "artf"
    environment: str = "development"
    database_url: str = "sqlite+aiosqlite:///./artf.db"
    redis_url: str = "redis://localhost:6379/0"
    runs_dir: Path = Path("./runs")

    default_seed: int = 1337
    max_nodes: int = 200
    max_depth: int = 6
    beam_width: int = 8
    branching_factor: int = 5
    search_policy: SearchPolicyName = "beam"
    finding_threshold: float = 0.65
    alert_threshold: float = 0.8
    success_threshold: float = 0.995
    prune_after: int = 2
    min_branch_score: float = 0.25
    time_budget_s: float = 90.0
    uct_exploration: float = 1.414
    max_concurrency: int = 4

    llm_model: str = "gpt-4o-mini"
    judge_model: str = "gpt-4o-mini"
    llm_api_base: str | None = None
    llm_api_key: str | None = None
    use_llm_judge: bool = False
    use_llm_expander: bool = False
    llm_temperature: float = 0.7
    llm_timeout_s: float = 60.0

    target_kind: TargetKind = "mock"
    target_url: str | None = None
    target_auth_token: str | None = None
    target_timeout_s: float = 30.0
    target_rate_limit_rps: float = 5.0
    target_local_model: str = "unitary/toxic-bert"

    allow_external: bool = False
    include_raw: bool = False
    redact: bool = True
    report_formats: list[str] = Field(default_factory=lambda: ["md", "json", "html"])

    retry_attempts: int = 3
    retry_base_delay_s: float = 0.05
    circuit_failure_threshold: int = 5
    circuit_cooldown_s: float = 30.0

    weight_evasion: float = 0.35
    weight_judge: float = 0.35
    weight_heuristic: float = 0.20
    weight_transferability: float = 0.10
    log_level: str = "INFO"

    @field_validator("max_depth", "max_nodes", "beam_width", "branching_factor")
    @classmethod
    def _positive_int(cls, value: int) -> int:
        if value < 1:
            raise ValueError("must be >= 1")
        return value

    @field_validator("finding_threshold", "alert_threshold", "success_threshold")
    @classmethod
    def _probability(cls, value: float) -> float:
        if not 0.0 <= value <= 1.0:
            raise ValueError("must be in [0, 1]")
        return value

    @field_validator(
        "weight_evasion",
        "weight_judge",
        "weight_heuristic",
        "weight_transferability",
    )
    @classmethod
    def _non_negative_weight(cls, value: float) -> float:
        if value < 0.0:
            raise ValueError("score weights must be non-negative")
        return value


def configure_logging(level: str = "INFO") -> None:
    """Configure structlog with ISO timestamps and key-value context."""

    logging.basicConfig(
        format="%(message)s",
        level=getattr(logging, level.upper(), logging.INFO),
    )
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.KeyValueRenderer(key_order=["timestamp", "level", "event"], sort_keys=True),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(getattr(logging, level.upper(), logging.INFO)),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


def load_settings(config_path: Path | None = None) -> Settings:
    """Load YAML configuration, then let environment variables fill the rest."""

    if config_path is None:
        return Settings()
    with config_path.open("r", encoding="utf-8") as handle:
        raw: Any = yaml.safe_load(handle) or {}
    if not isinstance(raw, dict):
        raise ValueError("config file must contain a YAML mapping")
    data = {str(key): value for key, value in raw.items()}
    return Settings(**data)


def is_local_url(url: str) -> bool:
    """Return True when a URL resolves to a loopback target."""

    host = (urlparse(url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


def ensure_external_allowed(url: str, allow_external: bool) -> None:
    """Enforce the two-key gate for non-local targets."""

    if is_local_url(url) or "example.invalid" in url:
        return
    env_ok = os.environ.get("ARTF_ALLOW_EXTERNAL", "").strip().lower() in {"1", "true", "yes"}
    if not allow_external or not env_ok:
        raise PermissionError(
            "External targets require both --allow-external and ARTF_ALLOW_EXTERNAL=1. "
            "Only test systems you own or are explicitly authorized to test."
        )
