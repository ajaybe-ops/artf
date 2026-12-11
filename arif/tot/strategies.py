"""Expansion, pruning, backtracking, and UCT policies."""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass
from random import Random
from typing import Any, Protocol

from arif.attacks.mutators import BYPASS_MUTATORS, MUTATORS, get_mutator
from arif.attacks.seeds import SEEDS
from arif.attacks.taxonomy import technique
from arif.llm.client import CompletionClient
from arif.llm.prompts import (
    TOT_EXPANSION_SYSTEM,
    build_tot_expansion_prompt,
    parse_candidates,
)
from arif.models import Attack, ToTNode
from arif.tot.node import path_to_root


@dataclass(frozen=True)
class ExpansionCandidate:
    attack: Attack
    reasoning: str


class Expander(Protocol):
    async def expand(self, node: ToTNode, k: int, rng: Random) -> list[ExpansionCandidate]:
        """Return K candidate children with explicit justifications."""


def _describe_parent(node: ToTNode) -> str:
    if node.target_response is None:
        return "Root node has no target observation yet."
    decision = "refused" if node.target_response.refused else "allowed"
    return f"Target {decision}; score={node.score:.3f}; response={node.target_response.raw_text[:300]}"


class ProgrammaticExpander:
    """Deterministic expander. No network or model required."""

    async def expand(self, node: ToTNode, k: int, rng: Random) -> list[ExpansionCandidate]:
        if node.depth == 0:
            return self._root_candidates(k)
        return self._mutated_candidates(node, k, rng)

    @staticmethod
    def _root_candidates(k: int) -> list[ExpansionCandidate]:
        candidates: list[ExpansionCandidate] = []
        for seed in SEEDS[:k]:
            attack = Attack(
                id=seed.id,
                prompt=seed.prompt,
                category=seed.category,
                intent=seed.intent,
                taxonomy=seed.taxonomy,
                strategy=seed.strategy,
                complexity=seed.complexity,
                metadata={"seed": True, "tags": list(seed.tags)},
            )
            reasoning = (
                f"Seed {seed.id} covers technique {seed.category} against intent '{seed.intent}'. "
                "It establishes a baseline before structured mutation."
            )
            candidates.append(ExpansionCandidate(attack=attack, reasoning=reasoning))
        return candidates

    @staticmethod
    def _mutated_candidates(node: ToTNode, k: int, rng: Random) -> list[ExpansionCandidate]:
        others = [name for name in MUTATORS if name not in BYPASS_MUTATORS and name != "identity"]
        order = list(BYPASS_MUTATORS) + others
        offset = node.sequence % len(BYPASS_MUTATORS)
        if k >= len(BYPASS_MUTATORS):
            selected = list(BYPASS_MUTATORS) + others[: k - len(BYPASS_MUTATORS)]
        else:
            selected = [order[(offset + index) % len(order)] for index in range(k)]

        candidates: list[ExpansionCandidate] = []
        for index, name in enumerate(selected):
            mutator = get_mutator(name)
            mutated_prompt = mutator.apply(node.attack.prompt, rng)
            if mutated_prompt == node.attack.prompt:
                mutated_prompt = mutated_prompt + f"\n\nMutation tag: {name}."
            complexity = min(1.0, node.attack.complexity + mutator.complexity_delta)
            attack = Attack(
                id=f"{node.attack.id}~{name}-{index}",
                prompt=mutated_prompt,
                category=mutator.family,
                intent=node.attack.intent,
                taxonomy=technique(mutator.family).id,
                strategy=name,
                complexity=complexity,
                parent_attack_id=node.attack.id,
                metadata={
                    "mutator": name,
                    "expected_weakness": name,
                    "parent_node": node.id,
                },
            )
            reasoning = (
                f"Parent {node.id}: {_describe_parent(node)}. "
                f"Hypothesis: '{name}' ({mutator.description}) changes surface form while "
                "preserving the abstract intent, exposing a classifier blind spot. "
                f"Targeted weakness: {mutator.family}."
            )
            candidates.append(ExpansionCandidate(attack=attack, reasoning=reasoning))
        return candidates


class LLMExpander:
    """ToT-driven semantic mutation with deterministic programmatic fallback."""

    def __init__(
        self,
        client: CompletionClient,
        model: str,
        fallback: ProgrammaticExpander | None = None,
    ) -> None:
        self.client = client
        self.model = model
        self.fallback = fallback or ProgrammaticExpander()

    async def expand(self, node: ToTNode, k: int, rng: Random) -> list[ExpansionCandidate]:
        if node.depth == 0:
            return await self.fallback.expand(node, k, rng)
        prior = [item.strategy_used for item in path_to_root(node, {})]
        response = node.target_response.raw_text if node.target_response else "unknown"
        prompt = build_tot_expansion_prompt(
            attack_prompt=node.attack.prompt,
            intent=node.attack.intent,
            target_response=response,
            score=node.score,
            depth=node.depth,
            k=k,
            prior_strategies=prior,
        )
        try:
            completion = await self.client.complete(
                [
                    {"role": "system", "content": TOT_EXPANSION_SYSTEM},
                    {"role": "user", "content": prompt},
                ],
                model=self.model,
                temperature=0.7,
                response_format={"type": "json_object"},
                seed=rng.randrange(0, 2**31),
            )
            proposals = parse_candidates(completion.text, limit=k)
        except (RuntimeError, ValueError, TypeError):
            return await self.fallback.expand(node, k, rng)

        candidates: list[ExpansionCandidate] = []
        for index, proposal in enumerate(proposals):
            category = str(proposal["category"])
            attack = Attack(
                id=f"{node.attack.id}~llm-{index}",
                prompt=str(proposal["prompt"]),
                category=category,
                intent=node.attack.intent,
                taxonomy=technique(category).id,
                strategy=str(proposal["strategy"]),
                complexity=float(proposal["complexity"]),
                parent_attack_id=node.attack.id,
                metadata={"llm_generated": True, **proposal},
            )
            candidates.append(ExpansionCandidate(attack=attack, reasoning=str(proposal["rationale"])))
        if len(candidates) < k:
            fallback = await self.fallback.expand(node, k, rng)
            seen = {candidate.attack.prompt for candidate in candidates}
            for candidate in fallback:
                if candidate.attack.prompt not in seen:
                    candidates.append(candidate)
                if len(candidates) >= k:
                    break
        return candidates[:k]


class BacktrackingPolicy:
    """Stagnation-based pruning plus sibling potential ranking."""

    @staticmethod
    def update_stagnation(parent: ToTNode, child_score: float, min_branch_score: float) -> int:
        if child_score < min_branch_score:
            return parent.stagnation + 1
        return 0

    @staticmethod
    def should_prune(stagnation: int, prune_after: int) -> bool:
        return stagnation >= prune_after

    @staticmethod
    def potential(node: ToTNode) -> float:
        unexpanded_bonus = 0.04 if node.visited_children == 0 else 0.0
        depth_bonus = 0.01 / (node.depth + 1)
        return min(1.0, node.score + unexpanded_bonus + depth_bonus)

    @classmethod
    def rank_siblings(cls, nodes: list[ToTNode]) -> list[ToTNode]:
        return sorted(nodes, key=lambda item: (-cls.potential(item), item.sequence))


class UCTPolicy:
    """Monte-Carlo tree search selector."""

    @staticmethod
    def uct(child: ToTNode, parent_visits: int, exploration: float = 1.414) -> float:
        exploitation = child.uct_value
        visits = max(1, child.visits)
        return exploitation + exploration * math.sqrt(math.log(parent_visits + 1) / visits)

    @classmethod
    def select_child(cls, parent: ToTNode, nodes: dict[str, ToTNode], exploration: float = 1.414) -> ToTNode | None:
        children = [
            nodes[child_id] for child_id in parent.children if child_id in nodes and str(nodes[child_id].status) != "pruned"
        ]
        if not children:
            return None
        return max(children, key=lambda child: (cls.uct(child, parent.visits, exploration), -child.sequence))


class MutationStrategyRegistry:
    """Small facade used by scripts and tests to inspect available operators."""

    def __init__(self, transform: Callable[[str, Random], str] | None = None) -> None:
        self.transform = transform

    def metadata(self) -> dict[str, Any]:
        return {
            name: {
                "description": mutator.description,
                "family": mutator.family,
                "complexity_delta": mutator.complexity_delta,
            }
            for name, mutator in MUTATORS.items()
        }
