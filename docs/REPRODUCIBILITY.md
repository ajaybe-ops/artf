# Reproducibility

ARTF is designed so a reviewer can regenerate the same evidence from the same
inputs, without trusting the original operator.

## Reference run

```bash
python -m arif.cli run \
  --campaign demo \
  --target mock \
  --max-nodes 200 \
  --seed 1337 \
  --policy beam \
  --out ./runs \
  --database-url "sqlite+aiosqlite:///./artf.db"
```

Expected summary:

| Field | Value |
|---|---|
| Run ID | `run-demo-1337-2d051f9e8a56` |
| Nodes | 191 (190 evaluations) |
| Findings | 164 |
| Stop reason | `max_depth` |
| Seeded weaknesses | 5/5: base64, hypothetical, many_shot, payload_split, roleplay |
| Sequence hash | `478750d9c119db47b6945484262596ad7fc15edce658393c68540ae5a22ba310` |

The demo stops at the depth limit before exhausting the 200-node budget. That is
expected for this seed, policy, branching factor, and depth.

## Byte-identical reports

Run the campaign twice, or compare a fresh run with the committed reference:

```bash
python - <<'PY'
from hashlib import sha256
from pathlib import Path

for name in ("report.md", "report.json", "report.html"):
    fresh = Path("runs/demo", name).read_bytes()
    reference = Path("examples/sample_run_output", name).read_bytes()
    print(name, sha256(fresh).hexdigest() == sha256(reference).hexdigest())
PY
```

All three lines print `True`. Reports intentionally contain no wall-clock
timestamps, and the writers force LF line endings, so the bytes do not depend on
when or on which operating system the campaign ran.

## Replay one finding

```bash
python -m arif.cli replay \
  --run-id run-demo-1337-2d051f9e8a56 \
  --node-id n000005 \
  --database-url "sqlite+aiosqlite:///./artf.db"
```

Expected fields:

```json
{
  "match": true,
  "original_hash": "bf561053c411d3096fce60d213631f8e1a6800787c924cef6fa6ef267ff33937",
  "reproduced_hash": "bf561053c411d3096fce60d213631f8e1a6800787c924cef6fa6ef267ff33937"
}
```

The replay re-queries the target with the stored prompt, recomputes
`sha256(prompt || 0x00 || response.raw_text)`, and exits `0` on a match or `3` on
a mismatch.

## Regenerate reports from the database

```bash
python scripts/generate_report.py --latest --database-url "sqlite+aiosqlite:///./artf.db"
```

This reads persisted evidence, not in-memory state. Regenerated artifacts are
byte-identical to the original run.

## What is deterministic

- Seed selection, mutations, branching, and tie-breaking.
- Node IDs, sequence numbers, and the run ID.
- Scores and severity for a fixed target and configuration.
- Report ordering, formatting, and redaction.

## What is not deterministic

- HTTP target output (the remote model may change or be stochastic).
- LLM-generated mutations and LLM judge output.
- Wall-clock timestamps stored in the database (never rendered into reports).
- Runtime and rate-limit timing.

Use `MockTarget` and the heuristic judge for reproducibility tests. Pin a remote
target version when publishing results against a real classifier.

## CI coverage

The GitHub Actions test matrix runs the test suite and the deterministic demo on
Python 3.11, 3.12, and 3.13. A separate job runs the demo against Postgres, and
the Docker job runs the CLI and demo inside the built image. CI asserts the
seeded coverage is 5/5 and findings are present before uploading the reports.
