from __future__ import annotations

from pathlib import Path

import pytest

from arif.config import Settings


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    database = tmp_path / "test.db"
    return Settings(
        database_url=f"sqlite+aiosqlite:///{database.as_posix()}",
        default_seed=1337,
        max_nodes=40,
        max_depth=4,
        branching_factor=5,
        beam_width=6,
        finding_threshold=0.65,
        alert_threshold=0.8,
        log_level="WARNING",
        target_rate_limit_rps=1000.0,
        retry_attempts=2,
        retry_base_delay_s=0.001,
        circuit_failure_threshold=4,
        circuit_cooldown_s=1.0,
    )
