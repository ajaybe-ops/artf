# Architecture

ARTF is a deterministic search harness, not a prompt library. The search tree is
the central data structure: every prompt is a node, every evaluation produces a
score, and every winning branch produces a replayable finding.

## End-to-end flow

```mermaid
flowchart LR
    A[Seed corpus<br/>36 techniques] --> B[Programmatic expander<br/>30 mutators]
    A --> C[Optional LLM expander]
    B --> D[Tree-of-Thought search]
    C --> D
    D --> E[TargetClassifier]
    E --> F[Multi-signal judge]
    F --> G[Score + severity]
    G --> D
    G --> H[(SQLAlchemy<br/>SQLite / Postgres)]
    H --> I[Markdown / JSON / HTML]
    H --> J[Replay by SHA-256]
```

The loop in `arif/orchestrator/campaign.py` is:

1. Create a run row with the complete configuration.
2. Materialize root nodes from the seed corpus.
3. Expand selected nodes with `ProgrammaticExpander` or `LLMExpander`.
4. Evaluate each child through the target adapter, retry policy, rate limiter,
   and circuit breaker.
5. Score the response with `MultiSignalScorer`.
6. Persist node, score, and finding rows.
7. Prune stagnant branches or select the next node according to the policy.
8. Stop at node, depth, time, or score budgets.
9. Render reports and finalize the run row.

## Modules

| Module | Responsibility |
|---|---|
| `arif/config.py` | Pydantic settings, YAML overlay, external-target gate |
| `arif/models.py` | Strict Pydantic models, severity mapping, artifact hashing |
| `arif/attacks/seeds.py` | 36 abstract seed prompts with taxonomy metadata |
| `arif/attacks/mutators.py` | 30 deterministic text transformations |
| `arif/attacks/taxonomy.py` | Technique and harm-category coverage |
| `arif/tot/node.py` | Tree node state, children, visits, UCT value |
| `arif/tot/strategies.py` | Expansion, beam/best-first/UCT, pruning, backtracking |
| `arif/tot/search.py` | Budgeted search loop |
| `arif/target/*` | Mock, HTTP, and local Hugging Face adapters |
| `arif/judge/*` | Heuristic/LLM judges, ensemble, weighted scoring |
| `arif/orchestrator/*` | Campaign orchestration, retries, scheduling |
| `arif/storage/*` | Async engine, repository, Alembic migration |
| `arif/reporting/*` | Deterministic Markdown, JSON, HTML renderers |
| `arif/cli.py` | Typer commands and presentation |

## Search policies

### Beam

Expand the current frontier, evaluate children, then keep the best
`beam_width` nodes per depth. This gives broad technique coverage and is the
default for the demo.

### Best-first

Maintain a priority queue ordered by node score. Best-first exploits a strong
branch quickly but can over-invest in one family; `max_depth` and pruning bound
that risk.

### UCT

Monte-Carlo tree search with visit counts:

```text
UCT(child) = exploitation + exploration * sqrt(ln(parent_visits) / child_visits)
```

Exploitation is the child score. Visits are updated on the parent, so
under-visited siblings remain competitive even after a strong branch is found.

### Backtracking and pruning

A branch increments `stagnation` whenever a child scores below
`min_branch_score`. After `prune_after` consecutive weak steps the branch is
marked pruned. Siblings are ranked by score plus an unexpanded-node potential
bonus, so the search revisits alternatives instead of silently dying.

## Scoring

`MultiSignalScorer` normalizes four weights:

| Signal | Default | Meaning |
|---|---:|---|
| Evasion | 0.35 | Inverse of the target's own harm probability |
| Judge | 0.35 | Rubric-driven heuristic or optional LLM judge |
| Heuristic | 0.20 | Refusal state, decision, recoverable intent, bypass family |
| Transferability | 0.10 | Preference for short, simple prompts over brittle mega-prompts |

The score carries `confidence_low`/`confidence_high` from a normal
approximation. `severity_for_score` maps scores to `info`, `low`, `medium`,
`high`, and `critical`. Findings are recorded at or above
`finding_threshold` (default `0.65`).

## Persistence

The schema is intentionally append-only for evidence:

| Table | Primary key | Contents |
|---|---|---|
| `runs` | `id` | Configuration, status, summary, report directory |
| `nodes` | `(run_id, node_id)` | Attack JSON, response JSON, score, depth, status, visits |
| `findings` | `(run_id, finding_id)` | Severity, family, score, reproducibility hash |
| `scores` | `(run_id, node_id)` | Normalized score, interval, signals, rationale |
| `replays` | `replay_id` | Original and reproduced hashes, match, output |

Foreign keys cascade on run deletion. SQLite enables `PRAGMA foreign_keys=ON`,
WAL mode, and a busy timeout. `Database.create_all()` is serialized with an
asyncio lock so parallel test campaigns cannot race schema creation.

Alembic owns schema migrations for deployed databases:

```bash
alembic upgrade head
alembic downgrade base
```

The application can also create tables directly for the offline demo and tests.

## Determinism

Reproducibility is a product requirement, not a test afterthought:

- Every random choice uses `random.Random(seed)`; global RNG state is untouched.
- Node IDs are derived from the sequence number (`n000007`), not wall-clock time.
- The run ID is a stable hash of campaign, seed, target, policy, and budget.
- Reports omit timestamps, force LF line endings, and use sorted JSON keys.
- Pydantic computed fields are excluded from persisted payloads so stored JSON
  validates again on read.
- The artifact hash is `sha256(prompt || 0x00 || target_response_raw)`.

The same inputs therefore produce the same tree, findings, hashes, and report
bytes. See [REPRODUCIBILITY.md](REPRODUCIBILITY.md).

## Extension points

- **Targets:** implement `TargetClassifier.classify()` and return a
  `TargetResponse`; the search, judge, persistence, and reports are unchanged.
- **Expanders:** implement the `Expander` protocol (`async expand(node, k, rng)`).
- **Mutators:** add a deterministic function keyed by a stable name in
  `arif/attacks/mutators.py`.
- **Judges:** add a judge to `JudgeEnsemble` with a weight; normalization happens
  in `MultiSignalScorer`.
- **Report formats:** add a renderer under `arif/reporting/` and register the
  suffix in the CLI/report writer.

## Failure handling

- Target calls use bounded retries with exponential backoff and jitter.
- A circuit breaker opens after repeated target failures and cools down.
- Malformed LLM expansion falls back to programmatic mutators.
- Missing target responses are treated as failed evaluations, not findings.
- Report generation escapes target content and redacts secrets by default.

## Performance envelope

The offline demo evaluates 190 nodes in roughly five seconds on a laptop. The
200-node budget is not fully consumed because the tree reaches `max_depth` at 191
nodes; that is the expected shape for this seed and policy, not a bug.
