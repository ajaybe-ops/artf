## Summary

<!-- What changed and why? -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Search / scoring behavior
- [ ] Target adapter
- [ ] Reporting / persistence
- [ ] Documentation / CI / packaging
- [ ] Safety guardrail

## Verification

<!-- Paste the commands you ran, not just "tests pass". -->

```bash
python -m ruff format --check arif tests scripts
python -m ruff check arif tests scripts
python -m mypy --strict arif
python -m pytest -q
python -m arif.cli run --campaign demo --target mock --max-nodes 200 --out ./runs
```

## Safety checklist

- [ ] No credentials, personal data, real target output, or generated databases.
- [ ] Seeds/mutators remain abstract and non-actionable.
- [ ] External-target gate, rate limit, and redaction defaults are preserved.
- [ ] New behavior has a test; replay/report determinism still holds.
