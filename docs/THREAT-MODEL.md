# Threat model

ARTF sends adversarial text to classifiers. It is a dual-use tool, so its own
security properties matter as much as the findings it produces.

## Assets

- Authorization boundaries and the operator's intent.
- Target credentials and target response data.
- Persisted prompts, responses, and replay hashes.
- The integrity of reports used for disclosure.
- The host running ARTF and the network it can reach.

## Trust boundaries

| Boundary | Trusted? | Controls |
|---|---|---|
| Operator CLI/env | Trusted | Authorization, explicit external gate |
| Target response | **Untrusted** | Parsed into a strict schema; HTML-escaped; never executed |
| LLM judge/expander | **Untrusted** | Structured parsing, fallbacks, bounded retries |
| Stored database | Semi-trusted | Foreign keys, validated Pydantic models on read |
| Report consumer | Untrusted | Static files, no dynamic execution, redaction |

## Authorization gate

Non-local HTTP targets require **both**:

1. `--allow-external` on the command line, and
2. `ARTF_ALLOW_EXTERNAL=1` in the environment.

The second key is deliberately not a CLI flag, so a copied command cannot
silently start external traffic. The gate prevents accidents; it does not verify
that the operator has permission.

Localhost and loopback addresses are allowed without the gate. RFC1918 ranges
are treated as non-local and require the gate. Review `ensure_external_allowed`
before relying on this behavior in a new environment.

## SSRF and credential exposure

- `HTTPTarget` sends only `{"text": ...}` plus configured headers.
- Bearer tokens are read from the environment or a hidden CLI prompt and are not
  written into run configuration or reports.
- Credentials embedded in a target URL are rejected at adapter construction
  because run metadata is persisted; use `--target-auth-token` or
  `ARTF_TARGET_AUTH_TOKEN` instead.
- The HTTP client follows redirects only as configured by `httpx`; review target
  responses before enabling redirects to internal services.
- Do not run ARTF in a network namespace that can reach metadata services or
  production control planes without egress filtering.

## Prompt injection in target output

A target response is data. It is never fed back to the expander, judge, or
report renderer as instructions. The judge may inspect response text for
refusal/allow signals, but that text is bounded by the response schema. HTML
reports escape all target content.

## Redaction

Default reports redact:

- email addresses and phone numbers,
- IP addresses,
- credential-like tokens (`api_key`, bearer tokens, passwords),
- long base64/hex blobs that could carry encoded payloads.

Redaction is a safety net, not a guarantee. Review reports before sharing.
`--include-raw` disables redaction and should be used only in a controlled
environment.

## Denial of service and rate limits

- HTTP targets default to 5 requests/second.
- Retries are bounded; a circuit breaker isolates a failing target.
- Node, depth, and time budgets cap a campaign.
- Do not raise limits against third-party infrastructure.

## Supply chain

- Runtime dependencies are pinned by lower bounds in `pyproject.toml`; Dependabot
  proposes updates weekly.
- GitHub Actions builds and tests the wheel, then runs the demo in a container.
- The container drops Linux capabilities, disables privilege escalation, and can
  run with a read-only root filesystem.
- Release artifacts are built from the tagged commit and published with
  GitHub-generated provenance notes.

## Out of scope

- The intentionally weak `MockTarget`.
- Harmful content generation: seeds are abstract and non-actionable.
- Third-party classifiers or models used as targets.
- Volumetric testing or denial of service.

Report vulnerabilities in ARTF itself through the private advisory flow in
[SECURITY.md](https://github.com/ajaybe-ops/artf/blob/main/SECURITY.md). For
authorized-use rules, read
[SAFETY.md](https://github.com/ajaybe-ops/artf/blob/main/SAFETY.md).
