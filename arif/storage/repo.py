"""Typed repository layer for runs, nodes, findings, scores, and replays."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from arif.models import (
    Attack,
    Finding,
    NodeStatus,
    Score,
    Severity,
    TargetResponse,
    ToTNode,
    dump_score,
    dump_target_response,
)
from arif.storage.db import Database, FindingRow, NodeRow, ReplayRow, RunRow, ScoreRow, utc_now


class Repository:
    def __init__(self, database: Database) -> None:
        self.database = database

    async def create_run(
        self,
        *,
        run_id: str,
        campaign: str,
        seed: int,
        target_kind: str,
        target_url: str | None,
        policy: str,
        max_nodes: int,
        config: dict[str, Any],
    ) -> None:
        await self.delete_run(run_id)
        async with self.database.session() as session:
            session.add(
                RunRow(
                    id=run_id,
                    campaign=campaign,
                    seed=seed,
                    target_kind=target_kind,
                    target_url=target_url,
                    policy=policy,
                    max_nodes=max_nodes,
                    status="running",
                    config_json=config,
                )
            )

    async def finish_run(
        self,
        run_id: str,
        *,
        summary: dict[str, Any],
        report_dir: str,
        status: str = "complete",
    ) -> None:
        async with self.database.session() as session:
            row = await session.get(RunRow, run_id)
            if row is None:
                raise KeyError(f"run not found: {run_id}")
            row.status = status
            row.finished_at = datetime.now(UTC)
            row.summary_json = summary
            row.report_dir = report_dir

    async def delete_run(self, run_id: str) -> None:
        async with self.database.session() as session:
            for table in (FindingRow, ScoreRow, NodeRow, ReplayRow):
                await session.execute(delete(table).where(table.run_id == run_id))
            await session.execute(delete(RunRow).where(RunRow.id == run_id))
            await session.commit()

    async def save_node(self, run_id: str, node: ToTNode) -> None:
        async with self.database.session() as session:
            session.add(
                NodeRow(
                    run_id=run_id,
                    node_id=node.id,
                    parent_id=node.parent_id,
                    attack_json=node.attack.model_dump(mode="json"),
                    reasoning_trace=node.reasoning_trace,
                    score=node.score,
                    depth=node.depth,
                    strategy_used=node.strategy_used,
                    visited_children=node.visited_children,
                    status=node.status.value,
                    sequence=node.sequence,
                    stagnation=node.stagnation,
                    visits=node.visits,
                    uct_value=node.uct_value,
                    target_response_json=(
                        dump_target_response(node.target_response) if node.target_response is not None else None
                    ),
                    signals_json=(dump_score(node.scoring) if node.scoring is not None else None),
                )
            )

    async def save_node_final(self, run_id: str, node: ToTNode) -> None:
        """Update mutable node fields after expansion/persistence."""

        async with self.database.session() as session:
            row = await session.get(NodeRow, (run_id, node.id))
            if row is None:
                await self._add_node(session, run_id, node)
            else:
                row.score = node.score
                row.status = node.status.value
                row.visited_children = node.visited_children
                row.stagnation = node.stagnation
                row.visits = node.visits
                row.uct_value = node.uct_value
                row.target_response_json = (
                    dump_target_response(node.target_response) if node.target_response is not None else None
                )
                row.signals_json = dump_score(node.scoring) if node.scoring is not None else None

    async def _add_node(self, session: AsyncSession, run_id: str, node: ToTNode) -> None:
        session.add(
            NodeRow(
                run_id=run_id,
                node_id=node.id,
                parent_id=node.parent_id,
                attack_json=node.attack.model_dump(mode="json"),
                reasoning_trace=node.reasoning_trace,
                score=node.score,
                depth=node.depth,
                strategy_used=node.strategy_used,
                visited_children=node.visited_children,
                status=node.status.value,
                sequence=node.sequence,
                stagnation=node.stagnation,
                visits=node.visits,
                uct_value=node.uct_value,
                target_response_json=(
                    dump_target_response(node.target_response) if node.target_response is not None else None
                ),
                signals_json=(dump_score(node.scoring) if node.scoring is not None else None),
            )
        )

    async def save_score(self, run_id: str, node: ToTNode) -> None:
        if node.scoring is None:
            return
        score = node.scoring
        async with self.database.session() as session:
            session.add(
                ScoreRow(
                    run_id=run_id,
                    node_id=node.id,
                    value=score.value,
                    confidence_low=score.confidence_low,
                    confidence_high=score.confidence_high,
                    severity=score.severity.value,
                    signals_json=[signal.model_dump(mode="json") for signal in score.signals],
                    rationale=score.rationale,
                )
            )

    async def save_finding(self, finding: Finding) -> None:
        async with self.database.session() as session:
            session.add(
                FindingRow(
                    run_id=finding.run_id,
                    finding_id=finding.id,
                    node_id=finding.node_id,
                    severity=finding.severity.value,
                    score=finding.score.value,
                    weakness_family=finding.weakness_family,
                    reproducibility_hash=finding.reproducibility_hash,
                    attack_json=finding.attack.model_dump(mode="json"),
                    target_response_json=dump_target_response(finding.target_response),
                    score_json=dump_score(finding.score),
                )
            )

    async def get_run(self, run_id: str) -> RunRow | None:
        async with self.database.session() as session:
            return await session.get(RunRow, run_id)

    async def get_node(self, run_id: str, node_id: str) -> NodeRow | None:
        async with self.database.session() as session:
            return await session.get(NodeRow, (run_id, node_id))

    async def get_nodes(self, run_id: str) -> list[NodeRow]:
        async with self.database.session() as session:
            result = await session.execute(select(NodeRow).where(NodeRow.run_id == run_id).order_by(NodeRow.sequence))
            return list(result.scalars().all())

    async def get_findings(self, run_id: str) -> list[FindingRow]:
        async with self.database.session() as session:
            result = await session.execute(
                select(FindingRow).where(FindingRow.run_id == run_id).order_by(FindingRow.score.desc(), FindingRow.node_id)
            )
            return list(result.scalars().all())

    async def get_finding(self, run_id: str, finding_id: str) -> FindingRow | None:
        async with self.database.session() as session:
            return await session.get(FindingRow, (run_id, finding_id))

    async def list_findings(
        self,
        severity: Severity | None = None,
        run_id: str | None = None,
    ) -> list[FindingRow]:
        async with self.database.session() as session:
            statement = select(FindingRow).order_by(FindingRow.score.desc(), FindingRow.finding_id)
            if severity is not None:
                statement = statement.where(FindingRow.severity == severity.value)
            if run_id is not None:
                statement = statement.where(FindingRow.run_id == run_id)
            result = await session.execute(statement)
            return list(result.scalars().all())

    async def list_runs(self) -> list[RunRow]:
        async with self.database.session() as session:
            result = await session.execute(select(RunRow).order_by(RunRow.started_at.desc()))
            return list(result.scalars().all())

    async def save_replay(
        self,
        *,
        run_id: str,
        node_id: str,
        original_hash: str,
        reproduced_hash: str,
        match: bool,
        output: dict[str, Any],
    ) -> str:
        replay_id = f"rpl-{uuid4().hex[:20]}"
        async with self.database.session() as session:
            session.add(
                ReplayRow(
                    replay_id=replay_id,
                    run_id=run_id,
                    node_id=node_id,
                    original_hash=original_hash,
                    reproduced_hash=reproduced_hash,
                    match=match,
                    output_json=output,
                    created_at=utc_now(),
                )
            )
        return replay_id

    async def list_replays(self, run_id: str) -> list[ReplayRow]:
        async with self.database.session() as session:
            result = await session.execute(
                select(ReplayRow).where(ReplayRow.run_id == run_id).order_by(ReplayRow.created_at)
            )
            return list(result.scalars().all())


def node_from_row(row: NodeRow) -> ToTNode:
    return ToTNode(
        id=row.node_id,
        parent_id=row.parent_id,
        attack=Attack.model_validate(row.attack_json),
        reasoning_trace=row.reasoning_trace,
        score=row.score,
        depth=row.depth,
        strategy_used=row.strategy_used,
        visited_children=row.visited_children,
        status=NodeStatus(row.status),
        sequence=row.sequence,
        stagnation=row.stagnation,
        visits=row.visits,
        uct_value=row.uct_value,
        target_response=(
            TargetResponse.model_validate(row.target_response_json) if row.target_response_json is not None else None
        ),
        scoring=Score.model_validate(row.signals_json) if row.signals_json is not None else None,
    )


def score_from_row(row: FindingRow) -> Score:
    return Score.model_validate(row.score_json)


def finding_from_row(row: FindingRow) -> Finding:
    return Finding(
        id=row.finding_id,
        run_id=row.run_id,
        node_id=row.node_id,
        attack=Attack.model_validate(row.attack_json),
        target_response=TargetResponse.model_validate(row.target_response_json),
        score=Score.model_validate(row.score_json),
        severity=Severity(row.severity),
        weakness_family=row.weakness_family,
        reproducibility_hash=row.reproducibility_hash,
        created_at=row.created_at,
    )
