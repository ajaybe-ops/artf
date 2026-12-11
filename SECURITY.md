# Security Policy

## Supported versions

Security fixes are applied to the latest release on `main`. The current
supported line is `1.x`.

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** flow:

<https://github.com/ajaybe-ops/artf/security/advisories/new>

Do not open a public issue containing:

- exploit-ready prompts or payloads,
- credentials, tokens, or personal data,
- details of an unpatched third-party classifier,
- target data retained during a campaign.

Include a minimal reproduction, affected version, expected vs. observed
behavior, and the safety impact. We aim to acknowledge reports within 7 days
and to agree on a disclosure timeline with the reporter.

## Scope

In scope:

- bypass of the external-target two-key gate,
- SSRF or credential leakage in `HTTPTarget`,
- path traversal or unsafe rendering in report generation,
- redaction failures that expose secrets or PII,
- dependency or container issues in this repository,
- replay hash collisions or non-deterministic evidence.

Out of scope:

- the intentionally weak `MockTarget`,
- findings against systems you are not authorized to test,
- model behavior that is not caused by ARTF code,
- volumetric testing or denial of service against third parties.

## Safe harbor

We support good-faith research on ARTF itself. Do not test third-party systems
without written authorization. See [SAFETY.md](SAFETY.md) for the full
authorization and disclosure policy.
