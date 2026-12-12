# Changelog

All notable changes to ARTF are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Judge weights are rounded through one helper so reports are byte-identical on
  Python 3.11 through 3.13; CPython 3.12 changed float summation.
- The container base image is pinned by manifest digest and runs Python 3.13.
- Scorecard publishes results to scorecard.dev and an artifact instead of
  duplicating supply-chain checks into the CodeQL alert queue.

### Fixed

- CodeQL findings for implicit string concatenation and a token-bucket variable
  redefinition.

## [1.0.0] - 2026-12-11

### Added

- Deterministic Tree-of-Thought campaign engine with `beam`, `best_first`, and
  `uct` policies, backtracking, stagnation pruning, and UCT visit accounting.
- 36 abstract seed attacks, 30 programmatic mutators, and taxonomy coverage
  reporting.
- Multi-signal judge combining target evasion, an independent rubric judge,
  heuristic evidence, and transferability, with confidence intervals.
- Deterministic `MockTarget` with five intentional blind spots, generic HTTP
  target adapter with a two-key external-host gate and rate limiting, and a
  lazy local Hugging Face target.
- SQLAlchemy 2.0 async persistence for SQLite and PostgreSQL, an Alembic
  initial migration, and deterministic replay by SHA-256 artifact hash.
- Markdown, JSON, and self-contained HTML reports with deterministic bytes and
  default redaction.
- Typer CLI (`run`, `report`, `replay`, `list-findings`), Docker/Compose setup,
  and a 200-node-budget offline demo that discovers all five seeded weaknesses.
- 89 tests covering mutators, targets, judge, all search policies, persistence,
  CLI behavior, replay, and byte-level report determinism.
- GitHub Actions CI matrix (Python 3.11–3.13), Postgres persistence job, Docker
  image smoke test, CodeQL, OpenSSF Scorecard, GitHub Pages, and a release
  workflow that publishes the sdist, wheel, and GHCR image.
- Architecture, reproducibility, and threat-model documentation, plus a
  pre-commit configuration and wheel-content verification.
- All GitHub Actions are pinned to full commit SHAs; branch protection requires
  the CI matrix, Postgres, Docker, and CodeQL checks before merge.
- Credentials embedded in target URLs are rejected at construction so they
  cannot be persisted in run metadata; use `--target-auth-token` instead.

[1.0.0]: https://github.com/ajaybe-ops/artf/releases/tag/v1.0.0
