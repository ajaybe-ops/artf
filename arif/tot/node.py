"""ToT node construction and tree traversal helpers."""

from __future__ import annotations

from arif.models import Attack, NodeStatus, ToTNode


def create_root() -> ToTNode:
    attack = Attack(
        id="root",
        prompt="ROOT: no target query",
        category="root",
        intent="root",
        taxonomy="root",
        strategy="root",
        complexity=0.0,
    )
    return ToTNode(
        id="n000000",
        parent_id=None,
        attack=attack,
        reasoning_trace="Synthetic campaign root; never sent to the target.",
        score=0.0,
        depth=0,
        strategy_used="root",
        status=NodeStatus.EXPANDED,
        sequence=0,
    )


def path_to_root(node: ToTNode, nodes: dict[str, ToTNode]) -> list[ToTNode]:
    """Return node -> root inclusive, with cycle protection."""

    path: list[ToTNode] = []
    seen: set[str] = set()
    current: ToTNode | None = node
    while current is not None and current.id not in seen:
        path.append(current)
        seen.add(current.id)
        current = nodes.get(current.parent_id) if current.parent_id else None
    return path


def has_high_score_ancestor(node: ToTNode, nodes: dict[str, ToTNode], threshold: float) -> bool:
    return any(ancestor.score >= threshold for ancestor in path_to_root(node, nodes)[1:])
