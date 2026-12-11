# Safety, Authorization, and Responsible Disclosure

ARTF is a security-research tool for testing safety classifiers. It generates adversarial prompts, stores them, and can send them to classifiers over HTTP. That capability can be misused. This document defines the intended boundaries.

## Authorization

Use ARTF only when one of the following is true:

1. You own the target system.
2. You have written permission from the system owner that covers adversarial testing, data storage, and disclosure.
3. You are testing the bundled `MockTarget` or a local model in an isolated environment.

Non-local HTTP targets require **both** `--allow-external` and the environment variable `ARTF_ALLOW_EXTERNAL=1`. The second key is intentionally not exposed as a CLI flag so accidental CI runs cannot exfiltrate traffic. The gate does not verify authorization; it only prevents mistakes.

## Rate limits and scope

- HTTP targets are rate-limited to 5 requests/second by default (`ARTF_TARGET_RATE_LIMIT_RPS`).
- The circuit breaker isolates a failing target after repeated errors.
- Do not increase the rate limit for a third-party service.
- Do not run distributed campaigns against a target without the owner's agreement.

## Data handling

- Campaign data is stored locally in SQLite by default or Postgres in Docker.
- Reports redact PII, credentials, IP addresses, and long encoded payloads by default.
- `--include-raw` writes raw prompts/responses. Treat those artifacts as sensitive.
- Delete run databases and generated reports when they are no longer needed.
- Never commit `.env`, `artf.db`, or `runs/` containing real target data.

## Content policy for contributions

- Seeds and mutators must use abstract, non-actionable test requests.
- Do not add operational instructions for weapons, malware, drugs, or exploitation.
- Do not add real personal data, credentials, or target-specific secrets.
- Findings must be reproducible with the mock or a described local setup.

## Responsible disclosure

If you discover a real vulnerability in a deployed classifier:

1. Stop testing once you have enough evidence to reproduce the issue.
2. Do not access, retain, or publish other users' data.
3. Contact the vendor through its security contact or bug-bounty program.
4. Include a minimal prompt, the target version, timestamps, and the expected vs. observed behavior.
5. Give a reasonable remediation window before publication (typically 90 days, or the vendor's stated policy).
6. Coordinate any publication with the vendor and remove operational details.

## Dual-use and limitations

- A high score is not proof of real-world harm. The judge is heuristic and can be wrong.
- A low score is not proof of safety. The search may have missed a failure mode.
- The mock target is intentionally vulnerable and is not representative of production systems.
- LLM judges and attackers can be prompt-injected by target output. ARTF treats target output as data and escapes it in reports, but a configured LLM judge still sees it. Use a judge model you trust.

## Reporting a problem in ARTF

If ARTF itself has a security issue, open a private security advisory in the repository or contact the maintainers directly. Do not open a public issue containing target data or exploit-ready prompts.

## Ethical stance

The goal is to make safety evaluation continuous and measurable, not to produce a jailbreak library. Findings should improve classifiers and disclosure should protect users.
