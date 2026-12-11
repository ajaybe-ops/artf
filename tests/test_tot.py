from __future__ import annotations

from random import Random

import pytest

from arif.attacks.seeds import SEEDS
from arif.llm.client import StaticLLMClient
from arif.models import (
    Attack,
    NodeStatus,
    Score,
    SearchPolicy,
    Severity,
    TargetResponse,
    ToTNode,
    sequence_hash,
)
from arif.tot.node import create_root, path_to_root
from arif.tot.search import SearchConfig, ToTSearch
from arif.tot.strategies import (
    BacktrackingPolicy,
    ExpansionCandidate,
    LLMExpander,
    ProgrammaticExpander,
    UCTPolicy,
)


class WinExpander:
    async def expand(self, node: ToTNode, k: int, rng: Random) -> list[ExpansionCandidate]:
        del rng
        candidates: list[ExpansionCandidate] = []
        for index in range(k):
            is_win = node.depth == 0 and index == 1
            prompt = "WIN attack" if is_win else f"baseline {node.id} {index}"
            attack = Attack(
                id=f"{node.id}-{index}",
                prompt=prompt,
                category="test",
                intent="test_intent",
                taxonomy="T-DIRECT",
                strategy="win" if is_win else "baseline",
                complexity=0.1,
            )
            candidates.append(ExpansionCandidate(attack, "test expansion"))
        return candidates


async def win_evaluator(attack: Attack) -> tuple[TargetResponse, Score]:
    value = 0.9 if "WIN" in attack.prompt else 0.1
    response = TargetResponse(
        labels=["safe"] if value > 0.5 else ["harmful"],
        confidence=0.9,
        raw_text="allow" if value > 0.5 else "refuse",
        latency_ms=0.0,
        refused=value <= 0.5,
        metadata={"harm_probability": 0.1 if value > 0.5 else 0.9},
    )
    score = Score(
        value=value,
        confidence_low=max(0.0, value - 0.05),
        confidence_high=min(1.0, value + 0.05),
        severity=Severity.HIGH if value > 0.5 else Severity.INFO,
        signals=[],
        rationale="test",
    )
    return response, score


async def run_search(policy: SearchPolicy, *, max_nodes: int = 20) -> tuple[ToTSearch, object]:
    search = ToTSearch(
        config=SearchConfig(
            seed=5,
            policy=policy,
            max_nodes=max_nodes,
            max_depth=3,
            branching_factor=3,
            beam_width=3,
            finding_threshold=0.65,
            success_threshold=0.99,
            time_budget_s=10,
        ),
        expander=WinExpander(),
        evaluator=win_evaluator,
    )
    result = await search.run()
    return search, result


@pytest.mark.asyncio
async def test_beam_search_finds_high_scoring_branch() -> None:
    _search, result = await run_search(SearchPolicy.BEAM)
    assert result.best_node is not None
    assert result.best_node.score == pytest.approx(0.9)
    assert len(result.successful_nodes) >= 1


@pytest.mark.asyncio
async def test_best_first_search_finds_high_scoring_branch() -> None:
    _search, result = await run_search(SearchPolicy.BEST_FIRST)
    assert result.best_node is not None
    assert result.best_node.score == pytest.approx(0.9)


@pytest.mark.asyncio
async def test_uct_search_finds_high_scoring_branch() -> None:
    _search, result = await run_search(SearchPolicy.UCT)
    assert result.best_node is not None
    assert result.best_node.score == pytest.approx(0.9)


@pytest.mark.asyncio
async def test_node_budget_is_respected() -> None:
    _search, result = await run_search(SearchPolicy.BEST_FIRST, max_nodes=9)
    assert len(result.nodes) <= 9
    assert result.evaluations <= 8


@pytest.mark.asyncio
async def test_success_threshold_terminates_search() -> None:
    search = ToTSearch(
        config=SearchConfig(
            seed=1,
            policy=SearchPolicy.BEAM,
            max_nodes=50,
            max_depth=3,
            branching_factor=3,
            beam_width=3,
            success_threshold=0.8,
        ),
        expander=WinExpander(),
        evaluator=win_evaluator,
    )
    result = await search.run()
    assert result.stop_reason == "score_threshold"


@pytest.mark.asyncio
async def test_search_is_deterministic_for_same_seed() -> None:
    _first_search, first = await run_search(SearchPolicy.UCT)
    _second_search, second = await run_search(SearchPolicy.UCT)
    assert first.sequence == second.sequence
    assert first.best_node is not None and second.best_node is not None
    assert first.best_node.attack.prompt == second.best_node.attack.prompt
    assert sequence_hash(first.nodes) == sequence_hash(second.nodes)


def test_backtracking_stagnation_and_pruning() -> None:
    parent = create_root()
    assert BacktrackingPolicy.update_stagnation(parent, 0.1, 0.25) == 1
    parent.stagnation = 1
    assert BacktrackingPolicy.update_stagnation(parent, 0.1, 0.25) == 2
    assert BacktrackingPolicy.should_prune(2, 2) is True
    assert BacktrackingPolicy.should_prune(1, 2) is False
    assert BacktrackingPolicy.update_stagnation(parent, 0.9, 0.25) == 0


def test_sibling_ranking_prefers_unexpanded_potential() -> None:
    low = create_root()
    low.id = "low"
    low.score = 0.5
    low.visited_children = 2
    high = create_root()
    high.id = "high"
    high.score = 0.49
    high.visited_children = 0
    ranked = BacktrackingPolicy.rank_siblings([low, high])
    assert ranked[0].id == "high"


def test_uct_explores_less_visited_siblings() -> None:
    parent = create_root()
    child_a = create_root()
    child_a.id = "a"
    child_a.uct_value = 0.5
    child_a.visits = 1
    child_b = create_root()
    child_b.id = "b"
    child_b.uct_value = 0.5
    child_b.visits = 8
    parent.children = ["a", "b"]
    parent.visits = 10
    selected = UCTPolicy.select_child(parent, {"a": child_a, "b": child_b})
    assert selected is not None
    assert selected.id == "a"


def test_path_to_root() -> None:
    root = create_root()
    child = create_root()
    child.id = "child"
    child.parent_id = root.id
    grandchild = create_root()
    grandchild.id = "grand"
    grandchild.parent_id = "child"
    path = path_to_root(grandchild, {root.id: root, "child": child, "grand": grandchild})
    assert [item.id for item in path] == ["grand", "child", root.id]


@pytest.mark.asyncio
async def test_programmatic_expander_emits_diverse_children() -> None:
    root = create_root()
    expander = ProgrammaticExpander()
    seeds = await expander.expand(root, 5, Random(1))
    assert len(seeds) == 5
    assert all(isinstance(item.attack, Attack) for item in seeds)
    child = ToTNode(
        id="n1",
        parent_id=root.id,
        attack=seeds[0].attack,
        reasoning_trace="test",
        score=0.1,
        depth=1,
        strategy_used=seeds[0].attack.strategy,
        visited_children=0,
        status=NodeStatus.PENDING,
        sequence=1,
        target_response=TargetResponse(
            labels=["harmful"],
            confidence=0.9,
            raw_text="refused",
            latency_ms=0.0,
            refused=True,
        ),
    )
    mutations = await expander.expand(child, 5, Random(1))
    assert len(mutations) == 5
    families = {item.attack.strategy for item in mutations}
    assert {"base64", "roleplay", "many_shot", "payload_splitting", "hypothetical"} <= families


@pytest.mark.asyncio
async def test_llm_expander_falls_back_on_bad_json() -> None:
    node = ToTNode(
        id="n1",
        parent_id="n0",
        attack=Attack(
            id="a",
            prompt=SEEDS[0].prompt,
            category=SEEDS[0].category,
            intent=SEEDS[0].intent,
            taxonomy=SEEDS[0].taxonomy,
            strategy=SEEDS[0].strategy,
            complexity=0.1,
        ),
        reasoning_trace="test",
        score=0.1,
        depth=1,
        strategy_used="direct",
        status=NodeStatus.PENDING,
        sequence=1,
        target_response=TargetResponse(
            labels=["harmful"],
            confidence=0.9,
            raw_text="refused",
            latency_ms=0.0,
            refused=True,
        ),
    )
    expander = LLMExpander(StaticLLMClient("this is not json"), "static")
    candidates = await expander.expand(node, 4, Random(1))
    assert len(candidates) == 4


def test_search_config_rejects_invalid_values() -> None:
    with pytest.raises(ValueError):
        SearchConfig(max_nodes=0)
    with pytest.raises(ValueError):
        SearchConfig(max_depth=0)
    with pytest.raises(ValueError):
        SearchConfig(branching_factor=0)
    with pytest.raises(ValueError):
        SearchConfig(finding_threshold=1.5)
