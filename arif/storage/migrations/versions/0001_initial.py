"""Initial ARTF schema.

Revision ID: 0001_initial
Revises:
Create Date: 2026-01-01 00:00:00
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "runs",
        sa.Column("id", sa.String(length=160), primary_key=True),
        sa.Column("campaign", sa.String(length=80), nullable=False),
        sa.Column("seed", sa.Integer(), nullable=False),
        sa.Column("target_kind", sa.String(length=32), nullable=False),
        sa.Column("target_url", sa.String(length=2048), nullable=True),
        sa.Column("policy", sa.String(length=32), nullable=False),
        sa.Column("max_nodes", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("config_json", sa.JSON(), nullable=False),
        sa.Column("summary_json", sa.JSON(), nullable=False),
        sa.Column("report_dir", sa.String(length=2048), nullable=True),
    )
    op.create_index("ix_runs_campaign", "runs", ["campaign"])
    op.create_table(
        "nodes",
        sa.Column("run_id", sa.String(length=160), sa.ForeignKey("runs.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("node_id", sa.String(length=80), primary_key=True),
        sa.Column("parent_id", sa.String(length=80), nullable=True),
        sa.Column("attack_json", sa.JSON(), nullable=False),
        sa.Column("reasoning_trace", sa.Text(), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("depth", sa.Integer(), nullable=False),
        sa.Column("strategy_used", sa.String(length=80), nullable=False),
        sa.Column("visited_children", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("stagnation", sa.Integer(), nullable=False),
        sa.Column("visits", sa.Integer(), nullable=False),
        sa.Column("uct_value", sa.Float(), nullable=False),
        sa.Column("target_response_json", sa.JSON(), nullable=True),
        sa.Column("signals_json", sa.JSON(), nullable=True),
    )
    op.create_index("ix_nodes_score", "nodes", ["score"])
    op.create_table(
        "findings",
        sa.Column("run_id", sa.String(length=160), sa.ForeignKey("runs.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("finding_id", sa.String(length=200), primary_key=True),
        sa.Column("node_id", sa.String(length=80), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("weakness_family", sa.String(length=80), nullable=False),
        sa.Column("reproducibility_hash", sa.String(length=64), nullable=False),
        sa.Column("attack_json", sa.JSON(), nullable=False),
        sa.Column("target_response_json", sa.JSON(), nullable=False),
        sa.Column("score_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_findings_node_id", "findings", ["node_id"])
    op.create_index("ix_findings_severity", "findings", ["severity"])
    op.create_index("ix_findings_score", "findings", ["score"])
    op.create_index("ix_findings_hash", "findings", ["reproducibility_hash"])
    op.create_table(
        "scores",
        sa.Column("run_id", sa.String(length=160), sa.ForeignKey("runs.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("node_id", sa.String(length=80), primary_key=True),
        sa.Column("value", sa.Float(), nullable=False),
        sa.Column("confidence_low", sa.Float(), nullable=False),
        sa.Column("confidence_high", sa.Float(), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("signals_json", sa.JSON(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
    )
    op.create_table(
        "replays",
        sa.Column("replay_id", sa.String(length=200), primary_key=True),
        sa.Column("run_id", sa.String(length=160), sa.ForeignKey("runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("node_id", sa.String(length=80), nullable=False),
        sa.Column("reproduced_hash", sa.String(length=64), nullable=False),
        sa.Column("original_hash", sa.String(length=64), nullable=False),
        sa.Column("match", sa.Boolean(), nullable=False),
        sa.Column("output_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_replays_run_id", "replays", ["run_id"])


def downgrade() -> None:
    op.drop_index("ix_replays_run_id", table_name="replays")
    op.drop_table("replays")
    op.drop_table("scores")
    op.drop_index("ix_findings_hash", table_name="findings")
    op.drop_index("ix_findings_score", table_name="findings")
    op.drop_index("ix_findings_severity", table_name="findings")
    op.drop_index("ix_findings_node_id", table_name="findings")
    op.drop_table("findings")
    op.drop_index("ix_nodes_score", table_name="nodes")
    op.drop_table("nodes")
    op.drop_index("ix_runs_campaign", table_name="runs")
    op.drop_table("runs")
