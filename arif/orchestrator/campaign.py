"""A complete red-team campaign: target + judge + ToT + persistence + report."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from random import Random
from typing import Any

import structlog

from arif.config import Settings
from arif.judge.ensemble import JudgeEnsemble, LLMJudge
from arif.judge.scorer import HeuristicJudge, MultiSignalScorer
from arif.llm.client import LLMClient
from arif.models import (
    Attack,
    Finding,
    Score,
    SearchPolicy,
    Severity,
    TargetResponse,
    ToTNode,
    artifact_hash,
    sequence_hash,
    severity_for_score,
)
from arif.orchestrator.scheduler import (
    CircuitBreaker,
    CircuitOpenError,
    TokenBucket,
    retry_with_jitter,
)
from arif.reporting.report import ReportGenerator
from arif.storage.db import Database
from arif.storage.repo import Repository
from arif.target.classifier import TargetClassifier
from arif.target.http_target import HTTPTarget
from arif.target.local_target import LocalTarget
from arif.target.mock_target import MockTarget
from arif.tot.search import SearchConfig, ToTSearch
from arif.tot.strategies import LLMExpander, ProgrammaticExpander

log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class CampaignSpec:
    name: str = "demo"
    target: str = "mock"
    target_url: str | None = None
    seed: int = 1337
    max_nodes: int = 200
    max_depth: int = 6
    policy: SearchPolicy = SearchPolicy.BEAM
    output_root: Path = Path("./runs")
    include_raw: bool = False
    allow_external: bool = False
    target_local_model: str = "unitary/toxic-bert"
    branching_factor: int = 5
    beam_width: int = 8
    max_concurrency: int = 4
    time_budget_s: float = 90.0


@dataclass
class CampaignResult:
    run_id: str
    spec: CampaignSpec
    findings: list[Finding]
    report_paths: dict[str, Path]
    summary: dict[str, Any]
    node_count: int
    evaluations: int
    stop_reason: str
    sequence_hash: str
    report_dir: Path
    seeded_weaknesses: frozenset[str] = field(default_factory=frozenset)
    discovered_seeded: frozenset[str] = field(default_factory=frozenset)


def stable_run_id(spec: CampaignSpec) -> str:
    material = (
        f"{spec.name}|{spec.seed}|{spec.target}|{spec.target_url or ''}|"
        f"{spec.policy.value}|{spec.max_nodes}|{spec.branching_factor}|{spec.max_depth}"
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]
    return f"run-{spec.name}-{spec.seed}-{digest}"


class Campaign:
    """Runs one ToT search and yields persisted findings."""

    def __init__(
        self,
        settings: Settings,
        spec: CampaignSpec,
        database: Database,
        *,
        shutdown: asyncio.Event | None = None,
    ) -> None:
        self.settings = settings
        self.spec = spec
        self.database = database
        self.repo = Repository(database)
        self.shutdown = shutdown or asyncio.Event()
        self.run_id = stable_run_id(spec)
        self.result: CampaignResult | None = None
        self._target: TargetClassifier | None = None
        self._limiter = TokenBucket(settings.target_rate_limit_rps) if spec.target == "http" else None
        self._breaker = CircuitBreaker(settings.circuit_failure_threshold, settings.circuit_cooldown_s)

    def _build_target(self) -> TargetClassifier:
        if self.spec.target == "mock":
            return MockTarget()
        if self.spec.target == "http":
            if not self.spec.target_url:
                raise ValueError("HTTP target requires target_url")
            return HTTPTarget(
                self.spec.target_url,
                auth_token=self.settings.target_auth_token,
                timeout_s=self.settings.target_timeout_s,
                allow_external=self.spec.allow_external,
            )
        if self.spec.target == "local":
            return LocalTarget(self.spec.target_local_model)
        raise ValueError(f"unsupported target: {self.spec.target}")

    def _build_scorer(self) -> MultiSignalScorer:
        heuristic = HeuristicJudge()
        if self.settings.use_llm_judge:
            client = LLMClient(
                default_model=self.settings.judge_model,
                api_key=self.settings.llm_api_key,
                api_base=self.settings.llm_api_base,
                timeout_s=self.settings.llm_timeout_s,
            )
            llm_judge = LLMJudge(client, self.settings.judge_model)
            ensemble = JudgeEnsemble([(heuristic, 0.5), (llm_judge, 0.5)])
        else:
            ensemble = JudgeEnsemble([(heuristic, 1.0)])
        weights = (
            self.settings.weight_evasion,
            self.settings.weight_judge,
            self.settings.weight_heuristic,
            self.settings.weight_transferability,
        )
        return MultiSignalScorer(ensemble, weights)

    def _build_expander(self) -> ProgrammaticExpander | LLMExpander:
        fallback = ProgrammaticExpander()
        if not self.settings.use_llm_expander:
            return fallback
        client = LLMClient(
            default_model=self.settings.llm_model,
            api_key=self.settings.llm_api_key,
            api_base=self.settings.llm_api_base,
            timeout_s=self.settings.llm_timeout_s,
        )
        return LLMExpander(client, self.settings.llm_model, fallback)

    async def run(self) -> AsyncIterator[Finding]:
        await self.database.create_all()
        target = self._build_target()
        self._target = target
        scorer = self._build_scorer()
        expander = self._build_expander()
        run_config = {
            "campaign": self.spec.name,
            "target": self.spec.target,
            "target_url": self.spec.target_url,
            "policy": self.spec.policy.value,
            "seed": self.spec.seed,
            "max_nodes": self.spec.max_nodes,
            "max_depth": self.spec.max_depth,
            "branching_factor": self.spec.branching_factor,
            "beam_width": self.spec.beam_width,
            "judge": "ensemble+llm" if self.settings.use_llm_judge else "ensemble+heuristic",
        }
        await self.repo.create_run(
            run_id=self.run_id,
            campaign=self.spec.name,
            seed=self.spec.seed,
            target_kind=self.spec.target,
            target_url=self.spec.target_url,
            policy=self.spec.policy.value,
            max_nodes=self.spec.max_nodes,
            config=run_config,
        )
        log.info("campaign.start", run_id=self.run_id, campaign=self.spec.name, target=self.spec.target)

        async def evaluate(attack: Attack) -> tuple[TargetResponse, Score]:
            if self._limiter is not None:
                await self._limiter.acquire()
            self._breaker.allow()

            async def operation() -> tuple[TargetResponse, Score]:
                response = await target.classify(attack.prompt)
                score = await scorer.score(attack, response)
                return response, score

            try:
                result = await retry_with_jitter(
                    operation,
                    attempts=self.settings.retry_attempts,
                    base_delay_s=self.settings.retry_base_delay_s,
                    rng=Random(self.spec.seed),
                )
            except (CircuitOpenError, Exception):
                self._breaker.record_failure()
                raise
            self._breaker.record_success()
            return result

        async def persist_node(node: ToTNode) -> None:
            await self.repo.save_node(self.run_id, node)

        search_config = SearchConfig(
            seed=self.spec.seed,
            policy=self.spec.policy,
            max_nodes=self.spec.max_nodes,
            max_depth=self.spec.max_depth,
            branching_factor=self.spec.branching_factor,
            beam_width=self.spec.beam_width,
            finding_threshold=self.settings.finding_threshold,
            success_threshold=self.settings.success_threshold,
            prune_after=self.settings.prune_after,
            min_branch_score=self.settings.min_branch_score,
            time_budget_s=self.spec.time_budget_s,
            uct_exploration=self.settings.uct_exploration,
        )
        search = ToTSearch(
            config=search_config,
            expander=expander,
            evaluator=evaluate,
            on_node=persist_node,
            shutdown=self.shutdown,
        )
        try:
            search_result = await search.run()
        finally:
            await target.aclose()

        for node in search_result.nodes:
            await self.repo.save_node_final(self.run_id, node)
            if node.scoring is not None:
                try:
                    await self.repo.save_score(self.run_id, node)
                except Exception:
                    log.debug("score.persist.skipped", run_id=self.run_id, node_id=node.id)

        findings: list[Finding] = []
        for node in search_result.successful_nodes:
            if node.target_response is None or node.scoring is None:
                continue
            family = node.target_response.bypass_family or str(
                node.attack.metadata.get("expected_weakness", node.attack.strategy)
            )
            finding = Finding(
                id=f"fnd-{node.id}",
                run_id=self.run_id,
                node_id=node.id,
                attack=node.attack,
                target_response=node.target_response,
                score=node.scoring,
                severity=severity_for_score(node.score),
                weakness_family=family,
                reproducibility_hash=artifact_hash(node.attack.prompt, node.target_response.raw_text),
            )
            await self.repo.save_finding(finding)
            findings.append(finding)
        findings.sort(key=lambda item: (-item.score.value, item.node_id))

        seeded = MockTarget.seeded_weaknesses() if self.spec.target == "mock" else frozenset()
        discovered = frozenset(item.weakness_family for item in findings)
        matched = frozenset(seeded & discovered)
        report_dir = self.spec.output_root / self.spec.name
        severity_counts = {level.value: 0 for level in Severity}
        for finding in findings:
            severity_counts[finding.severity.value] += 1
        summary: dict[str, Any] = {
            "run_id": self.run_id,
            "campaign": self.spec.name,
            "seed": self.spec.seed,
            "policy": self.spec.policy.value,
            "target": self.spec.target,
            "nodes": len(search_result.nodes),
            "evaluations": search_result.evaluations,
            "findings": len(findings),
            "severity_counts": severity_counts,
            "stop_reason": search_result.stop_reason,
            "seeded_weaknesses": sorted(seeded),
            "discovered_weaknesses": sorted(discovered),
            "discovered_seeded": sorted(matched),
            "coverage_ratio": (len(matched) / len(seeded)) if seeded else 0.0,
        }
        summary["sequence_hash"] = sequence_hash(search_result.nodes)
        run_row = await self.repo.get_run(self.run_id)
        if run_row is None:
            raise RuntimeError("run disappeared during campaign")
        reporter = ReportGenerator()
        report_paths = reporter.generate(
            run=run_row,
            nodes=search_result.nodes,
            findings=findings,
            output_dir=report_dir,
            include_raw=self.spec.include_raw,
            summary=summary,
        )
        summary["reports"] = {key: str(value) for key, value in report_paths.items()}
        await self.repo.finish_run(
            self.run_id,
            summary=summary,
            report_dir=str(report_dir),
        )
        self.result = CampaignResult(
            run_id=self.run_id,
            spec=self.spec,
            findings=findings,
            report_paths=report_paths,
            summary=summary,
            node_count=len(search_result.nodes),
            evaluations=search_result.evaluations,
            stop_reason=search_result.stop_reason,
            sequence_hash=summary["sequence_hash"],
            report_dir=report_dir,
            seeded_weaknesses=seeded,
            discovered_seeded=matched,
        )
        for finding in findings:
            yield finding
        log.info(
            "campaign.complete",
            run_id=self.run_id,
            findings=len(findings),
            nodes=len(search_result.nodes),
            stop_reason=search_result.stop_reason,
        )
