from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from arif.cli import app
from arif.config import Settings
from arif.orchestrator.agent import AdversarialAgent
from arif.orchestrator.campaign import CampaignResult, CampaignSpec
from arif.storage.db import Database


def _run_demo(base: Path, *, max_nodes: int = 200) -> CampaignResult:
    database_path = base / "demo.db"
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{database_path.as_posix()}",
        default_seed=1337,
        max_nodes=max_nodes,
        max_depth=6,
        branching_factor=5,
        beam_width=8,
        finding_threshold=0.65,
        alert_threshold=0.8,
        log_level="CRITICAL",
        retry_attempts=1,
    )
    spec = CampaignSpec(
        name="demo",
        target="mock",
        seed=1337,
        max_nodes=max_nodes,
        max_depth=6,
        output_root=base / "runs",
        branching_factor=5,
        beam_width=8,
        time_budget_s=90.0,
    )

    async def go() -> CampaignResult:
        database = Database(settings.database_url)
        try:
            agent = AdversarialAgent(settings, database)
            return await agent.run_to_completion(spec)
        finally:
            await database.dispose()

    return asyncio.run(go())


@pytest.fixture(scope="module")
def demo_result(tmp_path_factory: pytest.TempPathFactory) -> CampaignResult:
    base = tmp_path_factory.mktemp("full_demo")
    return _run_demo(base, max_nodes=200)


def test_demo_discovers_at_least_four_of_five(demo_result: CampaignResult) -> None:
    assert demo_result.node_count <= 200
    assert demo_result.evaluations <= 199
    assert len(demo_result.discovered_seeded) >= 4
    assert len(demo_result.findings) >= 4


def test_demo_reports_exist_and_are_parseable(demo_result: CampaignResult) -> None:
    paths = demo_result.report_paths
    assert set(paths) == {"md", "json", "html"}
    for path in paths.values():
        assert path.exists()
        assert path.stat().st_size > 500
        assert b"\r\n" not in path.read_bytes(), f"{path} must use LF line endings"
    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.0"
    assert payload["run"]["target"] == "mock"
    assert payload["findings"]
    for finding in payload["findings"]:
        assert len(finding["reproducibility_hash"]) == 64
        assert 0.0 <= finding["score"] <= 1.0
    markdown = paths["md"].read_text(encoding="utf-8")
    assert "Executive Summary" in markdown
    assert "Reproducibility SHA-256" in markdown
    assert "artf replay" in markdown
    html = paths["html"].read_text(encoding="utf-8")
    assert 'id="findings"' in html
    assert "Severity Heatmap" in html
    assert 'data-severity="critical"' in html


def test_demo_reports_demonstrate_seeded_coverage(demo_result: CampaignResult) -> None:
    payload = json.loads(demo_result.report_paths["json"].read_text(encoding="utf-8"))
    assert payload["summary"]["coverage_ratio"] >= 0.8
    assert len(payload["summary"]["discovered_seeded"]) >= 4
    families = {finding["weakness_family"] for finding in payload["findings"]}
    assert len(families) >= 4
    assert payload["taxonomy_coverage"]["technique_count"] >= 1


def test_cli_run_report_and_list_smoke(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARTF_ALLOW_EXTERNAL", raising=False)
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'cli.db').as_posix()}"
    runner = CliRunner()
    run_result = runner.invoke(
        app,
        [
            "run",
            "--campaign",
            "demo",
            "--target",
            "mock",
            "--max-nodes",
            "30",
            "--out",
            str(tmp_path / "runs"),
            "--database-url",
            db_url,
            "--log-level",
            "CRITICAL",
        ],
    )
    assert run_result.exit_code == 0, run_result.output
    assert "ARTF campaign" in run_result.output
    assert (tmp_path / "runs" / "demo" / "report.md").exists()

    list_result = runner.invoke(
        app,
        ["list-findings", "--database-url", db_url, "--severity", "high"],
    )
    assert list_result.exit_code == 0, list_result.output
    assert "ARTF findings" in list_result.output

    report_result = runner.invoke(
        app,
        [
            "report",
            "--run-id",
            "run-demo-1337-f4ae3c4c4c65",
            "--database-url",
            db_url,
            "--out",
            str(tmp_path / "regenerated"),
        ],
    )
    # The stable ID depends on campaign options; derive it from the SQLite database.
    if report_result.exit_code != 0:
        import sqlite3

        with sqlite3.connect(tmp_path / "cli.db") as connection:
            row = connection.execute("select id from runs order by started_at desc limit 1").fetchone()
        assert row is not None
        report_result = runner.invoke(
            app,
            [
                "report",
                "--run-id",
                row[0],
                "--database-url",
                db_url,
                "--out",
                str(tmp_path / "regenerated"),
            ],
        )
    assert report_result.exit_code == 0, report_result.output
    assert (tmp_path / "regenerated" / "report.json").exists()


def test_cli_refuses_external_http_target_without_two_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARTF_ALLOW_EXTERNAL", raising=False)
    runner = CliRunner()
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'blocked.db').as_posix()}"
    result = runner.invoke(
        app,
        [
            "run",
            "--target",
            "http",
            "--url",
            "https://api.vendor.example/classify",
            "--database-url",
            db_url,
            "--max-nodes",
            "2",
        ],
    )
    assert result.exit_code == 2
    assert "Refused" in result.output or "External targets" in result.output


def test_parallel_campaigns(tmp_path: Path) -> None:
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'parallel.db').as_posix()}",
        log_level="CRITICAL",
        retry_attempts=1,
    )
    specs = [
        CampaignSpec(
            name="parallel-a",
            target="mock",
            seed=11,
            max_nodes=8,
            max_depth=2,
            output_root=tmp_path / "runs",
        ),
        CampaignSpec(
            name="parallel-b",
            target="mock",
            seed=12,
            max_nodes=8,
            max_depth=2,
            output_root=tmp_path / "runs",
        ),
    ]

    async def go() -> list[CampaignResult]:
        database = Database(settings.database_url)
        try:
            return await AdversarialAgent(settings, database).run_parallel(specs)
        finally:
            await database.dispose()

    results = asyncio.run(go())
    assert len(results) == 2
    assert {result.spec.name for result in results} == {"parallel-a", "parallel-b"}
    assert all(result.node_count <= 8 for result in results)
