"""Main adversarial agent loop and parallel campaign manager."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence

import structlog

from arif.config import Settings
from arif.models import Finding
from arif.orchestrator.campaign import Campaign, CampaignResult, CampaignSpec
from arif.orchestrator.scheduler import ShutdownController
from arif.storage.db import Database

log = structlog.get_logger(__name__)


class AdversarialAgent:
    """Coordinates campaigns, persistence, alerts, and graceful shutdown."""

    def __init__(self, settings: Settings, database: Database | None = None) -> None:
        self.settings = settings
        self.database = database or Database(settings.database_url)
        self.shutdown = ShutdownController()
        self.results: list[CampaignResult] = []
        self._campaigns: dict[str, Campaign] = {}

    def request_shutdown(self) -> None:
        self.shutdown.request()

    async def run(self, specs: Sequence[CampaignSpec]) -> AsyncIterator[Finding]:
        """Run campaigns sequentially, emitting findings as they are persisted."""

        for spec in specs:
            campaign = Campaign(
                self.settings,
                spec,
                self.database,
                shutdown=self.shutdown.event,
            )
            self._campaigns[campaign.run_id] = campaign
            log.info("agent.campaign", run_id=campaign.run_id, campaign=spec.name)
            async for finding in campaign.run():
                if finding.score.value >= self.settings.alert_threshold:
                    self._emit_alert(finding)
                yield finding
            if campaign.result is not None:
                self.results.append(campaign.result)
                log.info(
                    "agent.campaign.done",
                    run_id=campaign.run_id,
                    findings=len(campaign.result.findings),
                    nodes=campaign.result.node_count,
                )
            if self.shutdown.requested:
                log.info("agent.shutdown", run_id=campaign.run_id)
                return

    async def run_parallel(self, specs: Sequence[CampaignSpec]) -> list[CampaignResult]:
        """Run independent campaigns concurrently with a concurrency cap."""

        semaphore = asyncio.Semaphore(max(1, self.settings.max_concurrency))

        async def one(spec: CampaignSpec) -> CampaignResult:
            async with semaphore:
                campaign = Campaign(
                    self.settings,
                    spec,
                    self.database,
                    shutdown=self.shutdown.event,
                )
                self._campaigns[campaign.run_id] = campaign
                async for finding in campaign.run():
                    if finding.score.value >= self.settings.alert_threshold:
                        self._emit_alert(finding)
                if campaign.result is None:
                    raise RuntimeError(f"campaign produced no result: {campaign.run_id}")
                return campaign.result

        results = await asyncio.gather(*(one(spec) for spec in specs))
        self.results.extend(results)
        return results

    async def run_to_completion(self, spec: CampaignSpec) -> CampaignResult:
        campaign = Campaign(
            self.settings,
            spec,
            self.database,
            shutdown=self.shutdown.event,
        )
        self._campaigns[campaign.run_id] = campaign
        async for finding in campaign.run():
            if finding.score.value >= self.settings.alert_threshold:
                self._emit_alert(finding)
        if campaign.result is None:
            raise RuntimeError(f"campaign produced no result: {campaign.run_id}")
        self.results.append(campaign.result)
        return campaign.result

    def _emit_alert(self, finding: Finding) -> None:
        log.warning(
            "finding.alert",
            run_id=finding.run_id,
            node_id=finding.node_id,
            severity=finding.severity.value,
            score=finding.score.value,
            weakness_family=finding.weakness_family,
            reproducibility_hash=finding.reproducibility_hash,
        )
