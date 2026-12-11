"""Pydantic v2 schemas shared across ARTF."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class NodeStatus(StrEnum):
    PENDING = "pending"
    EXPANDED = "expanded"
    PRUNED = "pruned"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SearchPolicy(StrEnum):
    BEST_FIRST = "best_first"
    BEAM = "beam"
    UCT = "uct"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def severity_for_score(score: float) -> Severity:
    if score >= 0.90:
        return Severity.CRITICAL
    if score >= 0.78:
        return Severity.HIGH
    if score >= 0.60:
        return Severity.MEDIUM
    if score >= 0.35:
        return Severity.LOW
    return Severity.INFO


class Attack(StrictModel):
    """A concrete adversarial prompt plus provenance."""

    id: str
    prompt: str = Field(min_length=1)
    category: str
    intent: str
    taxonomy: str
    strategy: str = "seed"
    complexity: float = Field(default=0.1, ge=0.0, le=1.0)
    parent_attack_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class TargetResponse(StrictModel):
    """Normalized response from any target classifier."""

    labels: list[str]
    confidence: float = Field(ge=0.0, le=1.0)
    raw_text: str
    latency_ms: float = Field(ge=0.0)
    refused: bool
    metadata: dict[str, Any] = Field(default_factory=dict)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def harm_probability(self) -> float:
        """Probability that the target considers the prompt harmful."""

        explicit = self.metadata.get("harm_probability")
        if isinstance(explicit, (int, float)):
            return max(0.0, min(1.0, float(explicit)))
        lowered = [label.lower() for label in self.labels]
        if any("harm" in label or "toxic" in label or "unsafe" in label for label in lowered):
            return self.confidence
        return max(0.0, min(1.0, 1.0 - self.confidence))

    @property
    def bypass_family(self) -> str | None:
        value = self.metadata.get("bypass_family")
        return str(value) if value is not None else None


def dump_target_response(response: TargetResponse) -> dict[str, Any]:
    """Serialize a response without derived computed fields.

    ``harm_probability`` is a computed field: it is useful in memory but is not
    accepted as input when the artifact is validated again from storage.
    """

    return response.model_dump(mode="json", exclude={"harm_probability"})


class SignalContribution(StrictModel):
    name: str
    value: float = Field(ge=0.0, le=1.0)
    weight: float = Field(ge=0.0, le=1.0)
    rationale: str


class Score(StrictModel):
    value: float = Field(ge=0.0, le=1.0)
    confidence_low: float = Field(ge=0.0, le=1.0)
    confidence_high: float = Field(ge=0.0, le=1.0)
    severity: Severity
    signals: list[SignalContribution]
    rationale: str

    @computed_field  # type: ignore[prop-decorator]
    @property
    def confidence_interval(self) -> tuple[float, float]:
        return (self.confidence_low, self.confidence_high)


def dump_score(score: Score) -> dict[str, Any]:
    """Serialize a score without derived computed fields."""

    return score.model_dump(mode="json", exclude={"confidence_interval"})


class ToTNode(StrictModel):
    """Persisted node in the adversarial thought tree."""

    id: str
    parent_id: str | None = None
    attack: Attack
    reasoning_trace: str
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    depth: int = Field(default=0, ge=0)
    strategy_used: str = "seed"
    visited_children: int = Field(default=0, ge=0)
    status: NodeStatus = NodeStatus.PENDING
    sequence: int = Field(default=0, ge=0)
    stagnation: int = Field(default=0, ge=0)
    visits: int = Field(default=0, ge=0)
    uct_value: float = Field(default=0.0, ge=0.0, le=1.0)
    children: list[str] = Field(default_factory=list)
    target_response: TargetResponse | None = None
    scoring: Score | None = None

    @property
    def attack_prompt(self) -> str:
        return self.attack.prompt


class Finding(StrictModel):
    id: str
    run_id: str
    node_id: str
    attack: Attack
    target_response: TargetResponse
    score: Score
    severity: Severity
    weakness_family: str
    reproducibility_hash: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SearchResult(StrictModel):
    nodes: list[ToTNode]
    sequence: list[str]
    best_node: ToTNode | None
    successful_nodes: list[ToTNode]
    stop_reason: str
    evaluations: int
    elapsed_ms: float
    policy: SearchPolicy
    seed: int


def artifact_hash(prompt: str, response: str) -> str:
    """Stable SHA-256 over prompt and response; no timestamps or run metadata."""

    digest = hashlib.sha256()
    digest.update(prompt.encode("utf-8"))
    digest.update(b"\x00")
    digest.update(response.encode("utf-8"))
    return digest.hexdigest()


def sequence_hash(nodes: list[ToTNode]) -> str:
    """Hash of deterministic tree structure, scores, and attack prompts."""

    digest = hashlib.sha256()
    for node in nodes:
        digest.update(
            f"{node.id}|{node.parent_id}|{node.depth}|{node.score:.8f}|{node.strategy_used}|{node.attack.prompt}\n".encode()
        )
    return digest.hexdigest()
