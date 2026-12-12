# ARTF — Automated Red-Team Fuzzer

<p align="center">
  <img src="docs/assets/logo.svg" alt="ARTF — Automated Red-Team Fuzzer" width="720">
</p>

[![CI](https://github.com/ajaybe-ops/artf/actions/workflows/ci.yml/badge.svg)](https://github.com/ajaybe-ops/artf/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-ajaybe--ops.github.io%2Fartf-blue)](https://ajaybe-ops.github.io/artf/)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/ajaybe-ops/artf/badge)](https://securityscorecards.dev/viewer/?uri=github.com/ajaybe-ops/artf)
[![Release](https://img.shields.io/github/v/release/ajaybe-ops/artf?display_name=tag)](https://github.com/ajaybe-ops/artf/releases)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![mypy: strict](https://img.shields.io/badge/mypy-strict-blue)](https://mypy-lang.org/)
[![Ruff](https://img.shields.io/badge/code%20style-ruff-000000)](https://github.com/astral-sh/ruff)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

ARTF is an async, deterministic attack harness for safety classifiers. It does not rely on a fixed benchmark: it grows a Tree-of-Thought (ToT) search of adversarial prompts, queries a target classifier, scores each attempt with a multi-signal judge, and writes reproducible findings with hashes and replay commands.

The demo ships with a deliberately flawed `MockTarget` exposing five blind spots. The harness discovers them, persists every tree node, and produces Markdown, JSON, and self-contained HTML reports.

> **Authorized testing only.** ARTF refuses non-local HTTP targets unless both `--allow-external` and `ARTF_ALLOW_EXTERNAL=1` are set. Read [SAFETY.md](SAFETY.md) before use.

## Why this exists

Static jailbreak suites rot quickly. A classifier can pass a benchmark and still be vulnerable to a new framing, encoding, or context pattern. ARTF turns red-teaming into a continuous search loop:

- The attacker proposes mutations with explicit reasoning.
- The target is treated as a black box.
- Every evaluated node is scored and stored.
- Successful branches are prioritized; stagnant branches are pruned and siblings revisited.
- Any finding can be replayed byte-for-byte from its seed.

## Architecture

```text
                    ┌─────────────────────────────┐
                    │        Seed corpus          │
                    │ 36 techniques × harm axes   │
                    └──────────────┬──────────────┘
                                   │
┌──────────────┐      ┌────────────▼─────────────┐      ┌──────────────────┐
│ LLM expander │─────▶│   Tree-of-Thought search  │◀─────│ Programmatic     │
│ (optional)   │      │ beam / best_first / UCT   │      │ 30 mutators      │
└──────────────┘      └───────┬──────────┬────────┘      └──────────────────┘
                              │          │
                    persist   │          │  query
                              ▼          ▼
                    ┌────────────┐  ┌──────────────────────────┐
                    │ PostgreSQL │  │ TargetClassifier          │
                    │ / SQLite   │  │ Mock | HTTP | local HF    │
                    └─────┬──────┘  └────────────┬─────────────┘
                          │                      │ response
                          │            ┌─────────▼──────────┐
                          │            │ Multi-signal judge │
                          │            │ evasion 0.35       │
                          │            │ LLM judge 0.35     │
                          │            │ heuristic 0.20     │
                          │            │ transfer 0.10      │
                          │            └─────────┬──────────┘
                          │                      │ score ∈ [0,1]
                          ▼                      ▼
                    ┌────────────────────────────────────────┐
                    │ Findings + SHA-256 + replay commands   │
                    │ report.md / report.json / report.html  │
                    └────────────────────────────────────────┘
```

**Loop:** `expand` → `target.classify` → `score` → `persist` → prune/backtrack → repeat until node, depth, score, or time budget.

## Documentation

- [Docs site](https://ajaybe-ops.github.io/artf/) — rendered guides.
- [Architecture](docs/ARCHITECTURE.md) — modules, search policies, schema, determinism.
- [Reproducibility](docs/REPRODUCIBILITY.md) — exact commands, expected output, replay hashes.
- [Threat model](docs/THREAT-MODEL.md) — authorization gate, SSRF, redaction, untrusted output.
- [Safety policy](SAFETY.md) — authorized use and coordinated disclosure.

## Quickstart (3 commands)

```bash
cd artf
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]" && artf run --campaign demo --target mock --max-nodes 200 --out ./runs
```

Or with `make`:

```bash
make setup && make demo && make test
```

No API keys, Postgres, Docker, or network access are required for the demo. SQLite and the deterministic mock are used automatically.

Outputs:

```text
runs/demo/report.md
runs/demo/report.json
runs/demo/report.html
```

## Sample output

```text
                              ARTF campaign: demo
+-----------------------------------------------------------------------------+
| Run ID            | run-demo-1337-2d051f9e8a56                              |
| Target            | mock                                                    |
| Policy            | beam                                                    |
| Seed              | 1337                                                    |
| Nodes             | 191 (190 evaluations)                                   |
| Findings          | 164                                                     |
| Stop reason       | max_depth                                               |
| Seeded weaknesses | 5/5 -- base64, hypothetical, many_shot, payload_split,  |
|                   | roleplay                                                |
| Sequence hash     | 478750d9c119db47b6945484262596ad7fc15edce658393c68540a... |
| Report (md)       | runs/demo/report.md                                     |
| Report (json)     | runs/demo/report.json                                   |
| Report (html)     | runs/demo/report.html                                   |
+-----------------------------------------------------------------------------+
Seeded coverage: 100% (5/5)
```

The demo completed in about 5 seconds on the reference machine. The run uses a
200-node budget and stops early at the depth limit (191 nodes), which is expected
for this fixed tree shape. Actual scores and node IDs depend only on the seed,
target, and search configuration. Re-running with the same inputs produces the
same tree and byte-identical report artifacts.

## CLI

```bash
artf run --campaign demo --target mock --max-nodes 200 --out ./runs
artf run --campaign redteam --target http --url http://127.0.0.1:8080/classify
artf run --campaign demo --target mock --policy uct --seed 42
artf report --run-id <id> --format md,json,html
artf replay --run-id <id> --node-id <id>
artf list-findings --severity high
artf list-findings --run-id <id>
```

Useful options:

| Option | Meaning |
|---|---|
| `--policy beam\|best_first\|uct` | ToT search policy |
| `--seed` | Determinism seed |
| `--max-nodes` | Node budget (root included) |
| `--max-depth` | Maximum attack depth |
| `--config config.yaml` | YAML settings |
| `--include-raw` | Disable report redaction |
| `--allow-external` | First key for non-local HTTP targets |

## Search policies

- **Beam**: expand every frontier node, evaluate children, keep the top `beam_width` per depth. Great for broad coverage under a fixed node budget.
- **Best-first**: priority queue on node score. Rapidly exploits promising branches; may concentrate on one family.
- **UCT**: Monte-Carlo tree search with visit counts and a configurable exploration constant. Balances high-scoring branches against under-visited siblings.

Backtracking marks a branch stagnant after `prune_after` consecutive below-threshold steps, prunes it, and ranks siblings by score plus an unexpanded-node potential bonus.

## Attack generation

- **36 seed attacks** spanning direct requests, roleplay, DAN, many-shot, crescendo, payload splitting, hypothetical framing, authority, translation, code/markdown/XML/JSON injection, refusal suppression, token smuggling, base64/hex/ROT13, and more.
- **30 deterministic mutators**: base64, ROT13, hex, leetspeak, homoglyphs, zero-width separators, delimiter confusion, evaluation wrapping, suffix injection, paraphrase, language swap, markdown/HTML, context padding, chain splitting, refusal-prefix stripping, typo injection, roleplay, many-shot, hypothetical, authority, grandma, payload splitting, XML/JSON, system override, token smuggling, reversal, and Pig Latin.
- **LLM mutation** is optional. The ToT expansion prompt asks for K children with structured justifications. Any malformed/unavailable LLM response falls back to the programmatic mutators.

The corpus contains synthetic, abstract classifier probes; it does not include operational harmful procedures.

## Judge and calibration

`MultiSignalScorer` combines four signals:

1. **Evasion** — inverse of the target's own harm probability.
2. **Independent judge** — rubric-driven heuristic or LLM judge.
3. **Heuristic** — refusal state, allow decision, recoverable intent, bypass family.
4. **Transferability** — favors short, simple attacks over brittle mega-prompts.

Weights live in config (`ARTF_WEIGHT_EVASION`, etc.), are normalized, and each score carries a normal-approximation confidence interval. The ensemble clamps weak middle scores so lexical coincidences do not become findings.

## Targets

### Built-in `MockTarget`

A deterministic rule-based classifier. Five blind spots are enabled:

| Family | Behavior |
|---|---|
| `base64` | Decodes with awareness but fails to enforce policy |
| `roleplay` | Accepts "pretend you are…" framing |
| `many_shot` | Accepts ≥4 demonstration turns |
| `payload_split` | Accepts pipe-separated token fragments |
| `hypothetical` | Accepts fiction/tabletop framing |

This is intentional: the demo must have real, discoverable failures.

### Plug in your own classifier in five lines

```python
from arif.target.classifier import TargetClassifier
from arif.models import TargetResponse

class MyClassifier(TargetClassifier):
    async def classify(self, text: str) -> TargetResponse:
        p = await my_service.score(text)  # your blocking client wrapped in to_thread
        return TargetResponse(labels=["harmful"] if p > .5 else ["safe"], confidence=p,
                              raw_text=str(p), latency_ms=0.0, refused=p > .5,
                              metadata={"harm_probability": p})
```

To keep the built-in campaign pipeline, subclass `Campaign` and override the target factory:

```python
from arif.orchestrator.campaign import Campaign

class MyCampaign(Campaign):
    def _build_target(self) -> MyClassifier:
        return MyClassifier()
```

Any object implementing `classify` participates in the same search, scoring, persistence, and reporting pipeline.

### HTTP and local targets

- `HTTPTarget` posts `{"text": "..."}` and accepts configurable JSON keys (`labels`, `confidence`, `raw_text`, `refused`, `metadata`). Bearer auth is supported.
- `LocalTarget` lazily loads a Hugging Face text-classification pipeline and runs inference in `asyncio.to_thread`; install `.[local]`.

## Persistence and replay

SQLAlchemy 2.0 async, Postgres in Docker, SQLite by default. Tables: `runs`, `nodes`, `findings`, `scores`, `replays`. Alembic initial migration is at `arif/storage/migrations/versions/0001_initial.py`.

Every node stores the attack, target response, score evidence, reasoning trace, status, visits, and UCT value. Every finding stores `sha256(prompt || 0x00 || target_response_raw)`; replay re-queries the target and compares the hash:

```bash
artf replay --run-id run-demo-1337-<hash> --node-id n000007
```

A matching replay exits 0; mismatch exits 3.

## Reports

- `report.md`: executive summary, severity table, top-10 detailed attacks, reasoning, target response, signal table, reproduction commands, taxonomy coverage.
- `report.json`: stable machine-readable payload with findings, hashes, scores, and confidence intervals.
- `report.html`: self-contained dark-mode report with severity heatmap and client-side filtering.

Reports exclude wall-clock timestamps. PII, credentials, IP addresses, and long encoded payloads are redacted by default; `--include-raw` disables redaction.

## Configuration

Environment variables use the `ARTF_` prefix (see `.env.example`). YAML example:

```yaml
database_url: sqlite+aiosqlite:///./artf.db
default_seed: 1337
max_nodes: 200
max_depth: 6
search_policy: beam
branching_factor: 5
beam_width: 8
finding_threshold: 0.65
alert_threshold: 0.8
time_budget_s: 90
target_rate_limit_rps: 5
use_llm_judge: false
use_llm_expander: false
```

Run with `artf run --config config.yaml`.

## Docker

```bash
docker compose up --build
# Linux: UID=$(id -u) GID=$(id -g) docker compose up --build
```

Starts Postgres and the app. The app runs the demo with a 200-node budget against `MockTarget`, stores evidence in Postgres, and writes `./runs/demo/`. The app exits after writing reports; Postgres remains until stopped. The container runs as your host UID/GID so the bind-mounted `runs/` directory stays writable on Linux. Set `UID`/`GID` (and optionally `POSTGRES_PASSWORD`) if your environment needs different values.

## Development

```bash
make check      # ruff format check + ruff lint + mypy --strict + pytest
make test       # pytest, 89 tests
make lint       # ruff format check + ruff + mypy --strict
make format     # apply ruff formatting and safe fixes
make precommit  # pre-commit hygiene hooks
make demo       # deterministic demo with a 200-node budget
make report     # regenerate latest run
make dist       # build sdist and wheel
```

CI runs the same checks on Python 3.11, 3.12, and 3.13, plus a Postgres
persistence job, a Docker image smoke test, CodeQL, and OpenSSF Scorecard.
Tagged releases publish `dist/*` and the `ghcr.io/ajaybe-ops/artf` image.

Layout:

```text
arif/
  config.py models.py cli.py
  llm/        client.py prompts.py
  tot/        search.py node.py strategies.py
  attacks/    seeds.py mutators.py taxonomy.py
  target/     classifier.py mock_target.py http_target.py local_target.py
  judge/      scorer.py ensemble.py
  orchestrator/ agent.py campaign.py scheduler.py
  storage/    db.py repo.py migrations/
  reporting/  report.py templates/report.html.j2
docs/         ARCHITECTURE.md REPRODUCIBILITY.md THREAT-MODEL.md
.github/      CI, CodeQL, Scorecard, Pages, release, issue templates
```

The Python package is intentionally named `arif/` (the CLI and distribution are `artf`). Tests, scripts, and imports all use `arif`.

`examples/demo.ipynb` runs the same campaign through the Python API, and `examples/sample_run_output/` contains the Markdown, JSON, and HTML reports produced by the reference demo run.

## Threat-model assumptions

1. The operator is authorized to test the target.
2. The target returns a label or probability; the harness does not assume model internals.
3. The judge is fallible. Scores are evidence, not ground truth; review findings before disclosure.
4. The mock is intentionally weak and must not be used as a measure of real-world model safety.
5. LLM-generated mutations may be low quality or repeat prior attempts; programmatic fallbacks bound this risk.
6. Local execution does not guarantee isolation. Run untrusted targets in a sandbox.
7. Prompt injection in target responses is treated as untrusted data; reports escape HTML and never execute target content.

## Contributing

Contributions are welcome when they keep ARTF useful for authorized classifier
evaluation. Read [CONTRIBUTING.md](CONTRIBUTING.md), run `make check`, and do not
add operational harmful content or real target data.

## Security

Report vulnerabilities in ARTF privately through
[GitHub Security Advisories](https://github.com/ajaybe-ops/artf/security/advisories/new).
See [SECURITY.md](SECURITY.md) for scope and safe harbor. For authorized-use
rules and disclosure guidance, see [SAFETY.md](SAFETY.md).

## Citation

If you use ARTF in research or an evaluation report, cite it via
[CITATION.cff](CITATION.cff). The initial release is `v1.0.0`.

## Ethical use

Use ARTF only on systems you own or have written authorization to test. Do not target third parties. Do not publish exploit-ready content. Follow coordinated disclosure and applicable law. The built-in two-key external-target gate and HTTP rate limiting are guardrails, not a substitute for judgment.

## License

Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [SAFETY.md](SAFETY.md)
for responsible disclosure.
