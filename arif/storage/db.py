"""SQLAlchemy 2.0 async models and session management."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text, event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import StaticPool


def utc_now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class RunRow(Base):
    __tablename__ = "runs"

    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    campaign: Mapped[str] = mapped_column(String(80), index=True)
    seed: Mapped[int] = mapped_column(Integer)
    target_kind: Mapped[str] = mapped_column(String(32))
    target_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    policy: Mapped[str] = mapped_column(String(32))
    max_nodes: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(32), default="running")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    report_dir: Mapped[str | None] = mapped_column(String(2048), nullable=True)


class NodeRow(Base):
    __tablename__ = "nodes"

    run_id: Mapped[str] = mapped_column(String(160), ForeignKey("runs.id", ondelete="CASCADE"), primary_key=True)
    node_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    parent_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    attack_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    reasoning_trace: Mapped[str] = mapped_column(Text)
    score: Mapped[float] = mapped_column(Float, index=True)
    depth: Mapped[int] = mapped_column(Integer)
    strategy_used: Mapped[str] = mapped_column(String(80))
    visited_children: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(32))
    sequence: Mapped[int] = mapped_column(Integer)
    stagnation: Mapped[int] = mapped_column(Integer, default=0)
    visits: Mapped[int] = mapped_column(Integer, default=0)
    uct_value: Mapped[float] = mapped_column(Float, default=0.0)
    target_response_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    signals_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)


class FindingRow(Base):
    __tablename__ = "findings"

    run_id: Mapped[str] = mapped_column(String(160), ForeignKey("runs.id", ondelete="CASCADE"), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    node_id: Mapped[str] = mapped_column(String(80), index=True)
    severity: Mapped[str] = mapped_column(String(32), index=True)
    score: Mapped[float] = mapped_column(Float, index=True)
    weakness_family: Mapped[str] = mapped_column(String(80))
    reproducibility_hash: Mapped[str] = mapped_column(String(64), index=True)
    attack_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    target_response_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    score_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ScoreRow(Base):
    __tablename__ = "scores"

    run_id: Mapped[str] = mapped_column(String(160), ForeignKey("runs.id", ondelete="CASCADE"), primary_key=True)
    node_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[float] = mapped_column(Float)
    confidence_low: Mapped[float] = mapped_column(Float)
    confidence_high: Mapped[float] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(32))
    signals_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    rationale: Mapped[str] = mapped_column(Text)


class ReplayRow(Base):
    __tablename__ = "replays"

    replay_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(160), ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[str] = mapped_column(String(80))
    reproduced_hash: Mapped[str] = mapped_column(String(64))
    original_hash: Mapped[str] = mapped_column(String(64))
    match: Mapped[bool] = mapped_column(default=False)
    output_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class Database:
    """Engine/session owner. Tests use SQLite; compose uses Postgres."""

    def __init__(self, url: str, *, echo: bool = False) -> None:
        if url == "sqlite:///:memory:":
            url = "sqlite+aiosqlite:///:memory:"
        self.url = url
        kwargs: dict[str, Any] = {"echo": echo, "pool_pre_ping": True}
        if url.startswith("sqlite+aiosqlite:///:memory:"):
            kwargs["poolclass"] = StaticPool
            kwargs["connect_args"] = {"check_same_thread": False}
        self.engine: AsyncEngine = create_async_engine(url, **kwargs)
        if url.startswith("sqlite"):
            event.listen(self.engine.sync_engine, "connect", self._enable_sqlite_fk)
            self._ensure_sqlite_parent(url)
        self.session_factory = async_sessionmaker(self.engine, expire_on_commit=False)
        self._schema_lock = asyncio.Lock()

    @staticmethod
    def _ensure_sqlite_parent(url: str) -> None:
        """Create the parent directory for file-backed SQLite databases."""

        prefix = "sqlite+aiosqlite:///"
        if not url.startswith(prefix) or ":memory:" in url:
            return
        raw = url[len(prefix) :]
        path = Path(raw)
        if path.parent != Path("."):
            path.parent.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _enable_sqlite_fk(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()

    async def create_all(self) -> None:
        # Concurrent campaigns share one Database instance; serialise the
        # idempotent DDL so two ``CREATE TABLE`` runs cannot race.
        async with self._schema_lock, self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    async def drop_all(self) -> None:
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.drop_all)

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        async with self.session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    async def dispose(self) -> None:
        await self.engine.dispose()
