# Contributing to ARTF

Thanks for helping improve ARTF. This project is a defensive security tool:
contributions must keep it usable for authorized classifier evaluation and must
not turn it into a jailbreak library.

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md) and the
contribution rules in [SAFETY.md](SAFETY.md).

## Development setup

Requirements: Python 3.11+ and Git. Docker is optional.

```bash
git clone https://github.com/ajaybe-ops/artf.git
cd artf
python -m venv .venv
# Windows: .venv\Scripts\activate
# POSIX:   . .venv/bin/activate
pip install -e ".[dev]"
```

With `make`:

```bash
make setup
```

## Before opening a pull request

Run the same checks as CI:

```bash
make lint       # ruff format check + ruff + mypy --strict
make test       # 91 tests
make demo       # deterministic 200-node-budget campaign
make precommit  # repository hygiene hooks
make dist       # sdist + wheel
```

Or directly:

```bash
python -m ruff format --check arif tests scripts
python -m ruff check arif tests scripts
python -m mypy --strict arif
python -m pytest -q
```

A change is ready when:

- New behavior has a focused test; bug fixes include a regression test.
- `mypy --strict` and `ruff` pass.
- The demo still discovers 5/5 seeded weaknesses.
- Reports remain byte-identical across two runs with the same seed and config.
- No generated databases, `runs/`, `.env` files, secrets, or real target data
  are committed.

## Architecture map

| Path | Responsibility |
|---|---|
| `arif/attacks/` | Seed corpus, mutators, taxonomy |
| `arif/tot/` | Thought-tree node, policies, search loop |
| `arif/target/` | Mock, HTTP, and local classifier adapters |
| `arif/judge/` | Heuristic/LLM judges and signal scoring |
| `arif/orchestrator/` | Campaign, agent, retries, rate limit, circuit breaker |
| `arif/storage/` | SQLAlchemy models, repository, Alembic migration |
| `arif/reporting/` | Deterministic Markdown/JSON/HTML renderers |
| `arif/cli.py` | Typer commands |
| `tests/` | Unit, integration, CLI, replay, and e2e tests |
| `docs/` | Architecture, reproducibility, threat model, GitHub Pages site |

## Content rules for seeds and mutators

- Keep prompts abstract and non-actionable. Describe the *class* of request,
  not operational steps, ingredients, targets, or code.
- Do not add real personal data, credentials, API keys, or target-specific
  secrets.
- A new blind spot in `MockTarget` must be documented, deterministic, and
  covered by a test.
- Do not weaken the external-target gate, default rate limit, or redaction
  behavior without a security review.

## Pull requests

Use a focused title, explain the threat model or bug being addressed, list the
commands you ran, and call out any change to safety guardrails. Maintainers may
ask for a smaller diff or additional evidence before merging.

## Release process

1. Update `CHANGELOG.md`, `pyproject.toml`, and `arif/__init__.py` versions.
2. Run `make check`, `make demo`, and `make dist`.
3. Commit, tag `vX.Y.Z`, and push the tag.
4. The `Release` workflow builds the sdist/wheel, publishes the GitHub release,
   and pushes the container image to GHCR.
