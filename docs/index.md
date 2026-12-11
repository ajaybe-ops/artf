# ARTF documentation

ARTF is an async, deterministic red-team harness for safety classifiers. It
grows a Tree-of-Thought search of adversarial prompts, queries a target, scores
each attempt with a multi-signal judge, persists every node, and writes
reproducible reports.

- [Architecture](ARCHITECTURE.md) — modules, data flow, search policies, schema.
- [Reproducibility](REPRODUCIBILITY.md) — exact commands, expected output, hashes.
- [Threat model](THREAT-MODEL.md) — authorization gates, SSRF, redaction, untrusted output.
- [Safety policy](https://github.com/ajaybe-ops/artf/blob/main/SAFETY.md) — authorized use and disclosure.
- [Contributing](https://github.com/ajaybe-ops/artf/blob/main/CONTRIBUTING.md) — development and review rules.
- [README](https://github.com/ajaybe-ops/artf#readme) — quickstart, CLI, configuration, and sample output.

## Quickstart

```bash
python -m venv .venv
. .venv/bin/activate           # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
artf run --campaign demo --target mock --max-nodes 200 --out ./runs
```

The offline demo uses SQLite and `MockTarget`; no API key, network access, or
database service is required. It discovers all five intentionally seeded
weaknesses and writes `runs/demo/report.md`, `report.json`, and `report.html`.

> **Authorized testing only.** Non-local HTTP targets require both
> `--allow-external` and `ARTF_ALLOW_EXTERNAL=1`. Read
> [SAFETY.md](https://github.com/ajaybe-ops/artf/blob/main/SAFETY.md) before
> pointing ARTF at anything you do not own.
