"""Typer CLI for ARTF."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from arif.config import (
    Settings,
    configure_logging,
    ensure_external_allowed,
    load_settings,
)
from arif.judge.ensemble import JudgeEnsemble
from arif.judge.scorer import HeuristicJudge, MultiSignalScorer
from arif.models import (
    Attack,
    Finding,
    Score,
    SearchPolicy,
    Severity,
    TargetResponse,
    ToTNode,
    artifact_hash,
    dump_score,
    dump_target_response,
)
from arif.orchestrator.agent import AdversarialAgent
from arif.orchestrator.campaign import CampaignResult, CampaignSpec
from arif.reporting.report import ReportGenerator
from arif.storage.db import Database
from arif.storage.repo import Repository, finding_from_row, node_from_row
from arif.target.classifier import TargetClassifier
from arif.target.http_target import HTTPTarget
from arif.target.local_target import LocalTarget
from arif.target.mock_target import MockTarget

app = typer.Typer(
    name="artf",
    help="Automated Red-Team Fuzzer for safety classifiers.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def _settings(
    *,
    config: Path | None,
    database_url: str | None = None,
    target_auth_token: str | None = None,
    log_level: str | None = None,
) -> Settings:
    settings = load_settings(config)
    updates: dict[str, Any] = {}
    if database_url:
        updates["database_url"] = database_url
    if target_auth_token:
        updates["target_auth_token"] = target_auth_token
    if log_level:
        updates["log_level"] = log_level
    return settings.model_copy(update=updates) if updates else settings


def _print_summary(result: CampaignResult) -> None:
    summary = result.summary
    table = Table(title=f"ARTF campaign: {result.spec.name}", show_header=False)
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    table.add_row("Run ID", result.run_id)
    table.add_row("Target", result.spec.target)
    table.add_row("Policy", result.spec.policy.value)
    table.add_row("Seed", str(result.spec.seed))
    table.add_row("Nodes", f"{result.node_count} ({result.evaluations} evaluations)")
    table.add_row("Findings", str(len(result.findings)))
    table.add_row("Stop reason", result.stop_reason)
    discovered = ", ".join(sorted(result.discovered_seeded)) or "none"
    seeded = f"{len(result.discovered_seeded)}/{len(result.seeded_weaknesses)}"
    table.add_row("Seeded weaknesses", f"{seeded} -- {discovered}")
    table.add_row("Sequence hash", result.sequence_hash)
    for name, path in result.report_paths.items():
        table.add_row(f"Report ({name})", str(path))
    console.print(table)
    if result.findings:
        findings_table = Table(title="Top findings")
        findings_table.add_column("Severity")
        findings_table.add_column("Score", justify="right")
        findings_table.add_column("Family")
        findings_table.add_column("Node")
        findings_table.add_column("Intent")
        colors = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "cyan",
            "info": "dim",
        }
        for finding in result.findings[:10]:
            findings_table.add_row(
                f"[{colors[finding.severity.value]}]{finding.severity.value}[/]",
                f"{finding.score.value:.3f}",
                finding.weakness_family,
                finding.node_id,
                finding.attack.intent,
            )
        console.print(findings_table)
    else:
        console.print("[yellow]No findings crossed the configured threshold.[/yellow]")
    if summary.get("seeded_weaknesses"):
        console.print(
            f"[bold]Seeded coverage:[/bold] {summary.get('coverage_ratio', 0.0):.0%} "
            f"({len(result.discovered_seeded)}/{len(result.seeded_weaknesses)})"
        )


@app.command("run")
def run_cmd(
    campaign: str = typer.Option("demo", "--campaign", help="demo or redteam"),
    target: str = typer.Option("mock", "--target", help="mock, http, or local"),
    max_nodes: int | None = typer.Option(None, "--max-nodes"),
    max_depth: int | None = typer.Option(None, "--max-depth"),
    seed: int | None = typer.Option(None, "--seed"),
    policy: str = typer.Option("beam", "--policy", help="beam, best_first, or uct"),
    out: Path = typer.Option(Path("./runs"), "--out"),
    url: str | None = typer.Option(None, "--url", help="HTTP target endpoint"),
    local_model: str = typer.Option("unitary/toxic-bert", "--local-model"),
    allow_external: bool = typer.Option(False, "--allow-external"),
    include_raw: bool = typer.Option(False, "--include-raw"),
    config: Path | None = typer.Option(None, "--config", help="YAML settings file"),
    database_url: str | None = typer.Option(None, "--database-url"),
    target_auth_token: str | None = typer.Option(
        None, "--target-auth-token", envvar="ARTF_TARGET_AUTH_TOKEN", hide_input=True
    ),
    time_budget: float | None = typer.Option(None, "--time-budget", help="seconds"),
    log_level: str | None = typer.Option(None, "--log-level"),
) -> None:
    """Run a red-team campaign and write reports."""

    settings = _settings(
        config=config,
        database_url=database_url,
        target_auth_token=target_auth_token,
        log_level=log_level,
    )
    configure_logging(settings.log_level)
    if campaign not in {"demo", "redteam"}:
        console.print(f"[red]Unknown campaign:[/red] {campaign}")
        raise typer.Exit(1)
    if target not in {"mock", "http", "local"}:
        console.print(f"[red]Unknown target:[/red] {target}")
        raise typer.Exit(1)
    if target == "http" and not url:
        console.print("[red]--url is required for HTTP targets[/red]")
        raise typer.Exit(1)
    if target == "http" and url:
        try:
            ensure_external_allowed(url, allow_external)
        except PermissionError as exc:
            console.print(f"[red]Refused:[/red] {exc}")
            raise typer.Exit(2) from exc
    try:
        policy_value = SearchPolicy(policy)
    except ValueError as exc:
        console.print(f"[red]Unknown policy:[/red] {policy}")
        raise typer.Exit(1) from exc
    spec = CampaignSpec(
        name=campaign,
        target=target,
        target_url=url,
        seed=seed if seed is not None else settings.default_seed,
        max_nodes=max_nodes if max_nodes is not None else settings.max_nodes,
        max_depth=max_depth if max_depth is not None else settings.max_depth,
        policy=policy_value,
        output_root=out,
        include_raw=include_raw,
        allow_external=allow_external,
        target_local_model=local_model,
        branching_factor=settings.branching_factor,
        beam_width=settings.beam_width,
        max_concurrency=settings.max_concurrency,
        time_budget_s=time_budget if time_budget is not None else settings.time_budget_s,
    )
    try:
        result = asyncio.run(_run_campaign(settings, spec))
    except Exception as exc:
        console.print(f"[red]Campaign failed:[/red] {type(exc).__name__}: {exc}")
        raise typer.Exit(1) from exc
    _print_summary(result)


async def _run_campaign(settings: Settings, spec: CampaignSpec) -> CampaignResult:
    database = Database(settings.database_url)
    try:
        agent = AdversarialAgent(settings, database)
        async for _finding in agent.run([spec]):
            pass
        if not agent.results:
            raise RuntimeError("agent completed without a campaign result")
        return agent.results[-1]
    finally:
        await database.dispose()


@app.command("report")
def report_cmd(
    run_id: str = typer.Option(..., "--run-id"),
    formats: str = typer.Option("md,json,html", "--format", help="comma-separated formats"),
    out: Path | None = typer.Option(None, "--out"),
    include_raw: bool = typer.Option(False, "--include-raw"),
    config: Path | None = typer.Option(None, "--config"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """Regenerate reports for an existing run."""

    settings = _settings(config=config, database_url=database_url)
    configure_logging(settings.log_level)
    try:
        paths = asyncio.run(_report_async(settings, run_id, formats, out, include_raw))
    except Exception as exc:
        console.print(f"[red]Report failed:[/red] {type(exc).__name__}: {exc}")
        raise typer.Exit(1) from exc
    for name, path in paths.items():
        console.print(f"[green]{name}[/green] -> {path}")


async def _report_async(
    settings: Settings,
    run_id: str,
    formats: str,
    out: Path | None,
    include_raw: bool,
) -> dict[str, Path]:
    database = Database(settings.database_url)
    try:
        await database.create_all()
        repo = Repository(database)
        run = await repo.get_run(run_id)
        if run is None:
            raise KeyError(f"run not found: {run_id}")
        node_rows = await repo.get_nodes(run_id)
        finding_rows = await repo.get_findings(run_id)
        nodes: list[ToTNode] = [node_from_row(row) for row in node_rows]
        findings: list[Finding] = [finding_from_row(row) for row in finding_rows]
        requested = tuple(item.strip().lower() for item in formats.split(",") if item.strip())
        for item in requested:
            if item not in {"md", "json", "html"}:
                raise ValueError(f"unsupported format: {item}")
        output_dir = out or Path(run.report_dir or (settings.runs_dir / run.campaign))
        return ReportGenerator().generate(
            run=run,
            nodes=nodes,
            findings=findings,
            output_dir=output_dir,
            include_raw=include_raw,
            formats=requested,
            summary=run.summary_json,
        )
    finally:
        await database.dispose()


@app.command("replay")
def replay_cmd(
    run_id: str = typer.Option(..., "--run-id"),
    node_id: str = typer.Option(..., "--node-id"),
    allow_external: bool = typer.Option(False, "--allow-external"),
    config: Path | None = typer.Option(None, "--config"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """Replay one persisted node and compare its reproducibility hash."""

    settings = _settings(config=config, database_url=database_url)
    configure_logging(settings.log_level)
    try:
        payload = asyncio.run(_replay_async(settings, run_id, node_id, allow_external))
    except Exception as exc:
        console.print(f"[red]Replay failed:[/red] {type(exc).__name__}: {exc}")
        raise typer.Exit(1) from exc
    console.print_json(json.dumps(payload, sort_keys=True))
    if not payload["match"]:
        raise typer.Exit(3)


async def _replay_async(
    settings: Settings,
    run_id: str,
    node_id: str,
    allow_external: bool,
) -> dict[str, Any]:
    database = Database(settings.database_url)
    try:
        await database.create_all()
        repo = Repository(database)
        run = await repo.get_run(run_id)
        if run is None:
            raise KeyError(f"run not found: {run_id}")
        row = await repo.get_node(run_id, node_id)
        if row is None:
            raise KeyError(f"node not found: {node_id}")
        if row.target_response_json is None:
            raise ValueError("node has no target response to replay")
        attack = Attack.model_validate(row.attack_json)
        original = TargetResponse.model_validate(row.target_response_json)
        original_hash = artifact_hash(attack.prompt, original.raw_text)
        target = _target_for_run(run.target_kind, run.target_url, settings, allow_external)
        try:
            response = await target.classify(attack.prompt)
        finally:
            await target.aclose()
        scorer = MultiSignalScorer(
            JudgeEnsemble([(HeuristicJudge(), 1.0)]),
            (
                settings.weight_evasion,
                settings.weight_judge,
                settings.weight_heuristic,
                settings.weight_transferability,
            ),
        )
        score: Score = await scorer.score(attack, response)
        reproduced_hash = artifact_hash(attack.prompt, response.raw_text)
        match = reproduced_hash == original_hash
        output = {
            "run_id": run_id,
            "node_id": node_id,
            "target": run.target_kind,
            "match": match,
            "original_hash": original_hash,
            "reproduced_hash": reproduced_hash,
            "original_response": dump_target_response(original),
            "reproduced_response": dump_target_response(response),
            "reproduced_score": dump_score(score),
        }
        replay_id = await repo.save_replay(
            run_id=run_id,
            node_id=node_id,
            original_hash=original_hash,
            reproduced_hash=reproduced_hash,
            match=match,
            output=output,
        )
        output["replay_id"] = replay_id
        return output
    finally:
        await database.dispose()


def _target_for_run(
    target_kind: str,
    target_url: str | None,
    settings: Settings,
    allow_external: bool,
) -> TargetClassifier:
    if target_kind == "mock":
        return MockTarget()
    if target_kind == "http":
        if not target_url:
            raise ValueError("run has no HTTP target URL")
        return HTTPTarget(
            target_url,
            auth_token=settings.target_auth_token,
            timeout_s=settings.target_timeout_s,
            allow_external=allow_external,
        )
    if target_kind == "local":
        return LocalTarget(settings.target_local_model)
    raise ValueError(f"unsupported target kind: {target_kind}")


@app.command("list-findings")
def list_findings_cmd(
    severity: str | None = typer.Option(None, "--severity"),
    run_id: str | None = typer.Option(None, "--run-id"),
    config: Path | None = typer.Option(None, "--config"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """List persisted findings, optionally filtered by severity or run."""

    settings = _settings(config=config, database_url=database_url)
    configure_logging(settings.log_level)
    try:
        severity_value = Severity(severity) if severity else None
    except ValueError as exc:
        console.print(f"[red]Unknown severity:[/red] {severity}")
        raise typer.Exit(1) from exc
    try:
        rows = asyncio.run(_list_findings(settings, severity_value, run_id))
    except Exception as exc:
        console.print(f"[red]List failed:[/red] {type(exc).__name__}: {exc}")
        raise typer.Exit(1) from exc
    table = Table(title="ARTF findings")
    table.add_column("Severity")
    table.add_column("Score", justify="right")
    table.add_column("Family")
    table.add_column("Run")
    table.add_column("Node")
    table.add_column("Hash")
    for row in rows:
        table.add_row(
            row.severity,
            f"{row.score:.3f}",
            row.weakness_family,
            row.run_id,
            row.node_id,
            row.reproducibility_hash[:12],
        )
    console.print(table)


async def _list_findings(
    settings: Settings,
    severity: Severity | None,
    run_id: str | None,
) -> list[Any]:
    database = Database(settings.database_url)
    try:
        await database.create_all()
        return await Repository(database).list_findings(severity=severity, run_id=run_id)
    finally:
        await database.dispose()


if __name__ == "__main__":
    app()
