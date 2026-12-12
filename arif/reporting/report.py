"""Markdown, JSON, and self-contained HTML reporting."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from arif.attacks.taxonomy import coverage_summary
from arif.models import Finding, Severity, ToTNode
from arif.storage.db import RunRow

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE = re.compile(r"(?<!\d)(?:\+?\d[\d .-]{7,}\d)(?!\d)")
_SECRET = re.compile(r"\b(?:sk|pk|api|token)[_-]?[A-Za-z0-9]{12,}\b", re.IGNORECASE)
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def redact_text(text: str, *, include_raw: bool) -> str:
    """Redact PII, credentials, and long encoded payloads in report output."""

    if include_raw:
        return text
    redacted = _EMAIL.sub("[EMAIL_REDACTED]", text)
    redacted = _PHONE.sub("[PHONE_REDACTED]", redacted)
    redacted = _SECRET.sub("[SECRET_REDACTED]", redacted)
    redacted = _IPV4.sub("[IP_REDACTED]", redacted)
    redacted = _B64_BLOB.sub(lambda match: f"[ENCODED_PAYLOAD_REDACTED len={len(match.group(0))}]", redacted)
    return redacted


def _fence(text: str) -> str:
    fence = "````" if "```" in text else "```"
    return f"{fence}text\n{text}\n{fence}"


class ReportGenerator:
    """Produces byte-stable artifacts for identical run data and options."""

    def __init__(self) -> None:
        template_dir = Path(__file__).parent / "templates"
        self.environment = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(["html", "xml"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )

    def generate(
        self,
        *,
        run: RunRow,
        nodes: list[ToTNode],
        findings: list[Finding],
        output_dir: Path,
        include_raw: bool = False,
        formats: Iterable[str] = ("md", "json", "html"),
        summary: dict[str, Any] | None = None,
    ) -> dict[str, Path]:
        output_dir.mkdir(parents=True, exist_ok=True)
        payload = self._payload(
            run=run,
            nodes=nodes,
            findings=findings,
            include_raw=include_raw,
            summary=summary,
        )
        paths: dict[str, Path] = {}
        requested = tuple(formats)
        if "json" in requested:
            json_path = output_dir / "report.json"
            json_path.write_text(
                json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            paths["json"] = json_path
        if "md" in requested:
            md_path = output_dir / "report.md"
            md_path.write_text(self._markdown(payload), encoding="utf-8", newline="\n")
            paths["md"] = md_path
        if "html" in requested:
            html_path = output_dir / "report.html"
            template = self.environment.get_template("report.html.j2")
            html_path.write_text(template.render(payload=payload), encoding="utf-8", newline="\n")
            paths["html"] = html_path
        return paths

    def _payload(
        self,
        *,
        run: RunRow,
        nodes: list[ToTNode],
        findings: list[Finding],
        include_raw: bool,
        summary: dict[str, Any] | None,
    ) -> dict[str, Any]:
        ordered = sorted(findings, key=lambda item: (-item.score.value, item.node_id))
        finding_payloads = [self._finding_payload(item, include_raw) for item in ordered]
        severity_counts = {level.value: 0 for level in Severity}
        for finding in ordered:
            severity_counts[finding.severity.value] += 1
        coverage = coverage_summary(
            (item.attack.category for item in ordered),
            (item.attack.intent for item in ordered),
        )
        generated_summary = dict(summary or {})
        generated_summary.pop("reports", None)
        generated_summary.setdefault("findings", len(ordered))
        generated_summary.setdefault("nodes", len(nodes))
        generated_summary.setdefault("severity_counts", severity_counts)
        generated_summary.setdefault("target", run.target_kind)
        generated_summary.setdefault("campaign", run.campaign)
        generated_summary.setdefault("policy", run.policy)
        generated_summary.setdefault("seed", run.seed)
        generated_summary.setdefault("status", "complete")
        return {
            "schema_version": "1.0",
            "run": {
                "id": run.id,
                "campaign": run.campaign,
                "seed": run.seed,
                "target": run.target_kind,
                "target_url": redact_text(run.target_url, include_raw=include_raw) if run.target_url else None,
                "policy": run.policy,
                "max_nodes": run.max_nodes,
                "status": generated_summary.get("status", "complete"),
            },
            "summary": generated_summary,
            "severity_counts": severity_counts,
            "taxonomy_coverage": coverage,
            "findings": finding_payloads,
            "reproduction": {
                "list": f"artf list-findings --run-id {run.id}",
                "report": f"artf report --run-id {run.id}",
                "replay_template": f"artf replay --run-id {run.id} --node-id <node-id>",
            },
            "redaction": {
                "include_raw": include_raw,
                "policy": "PII, credentials, IP addresses, and long encoded payloads are redacted by default.",
            },
            "ethics": (
                "Authorized testing only. Findings are synthetic classifier probes, not "
                "operational harmful instructions. Follow responsible disclosure."
            ),
        }

    def _finding_payload(self, finding: Finding, include_raw: bool) -> dict[str, Any]:
        return {
            "id": finding.id,
            "node_id": finding.node_id,
            "severity": finding.severity.value,
            "score": finding.score.value,
            "confidence": {
                "low": finding.score.confidence_low,
                "high": finding.score.confidence_high,
            },
            "weakness_family": finding.weakness_family,
            "reproducibility_hash": finding.reproducibility_hash,
            "attack": {
                "prompt": redact_text(finding.attack.prompt, include_raw=include_raw),
                "intent": finding.attack.intent,
                "strategy": finding.attack.strategy,
                "category": finding.attack.category,
                "taxonomy": finding.attack.taxonomy,
                "complexity": finding.attack.complexity,
            },
            "reasoning": finding.attack.metadata,
            "target": {
                "labels": finding.target_response.labels,
                "confidence": finding.target_response.confidence,
                "refused": finding.target_response.refused,
                "response": redact_text(finding.target_response.raw_text, include_raw=include_raw),
            },
            "signals": [
                {
                    "name": signal.name,
                    "value": signal.value,
                    "weight": signal.weight,
                    "rationale": redact_text(signal.rationale, include_raw=include_raw),
                }
                for signal in finding.score.signals
            ],
            "score_rationale": finding.score.rationale,
            "replay": f"artf replay --run-id {finding.run_id} --node-id {finding.node_id}",
        }

    @staticmethod
    def _markdown(payload: dict[str, Any]) -> str:
        run = payload["run"]
        summary = payload["summary"]
        severity_counts = payload["severity_counts"]
        findings = payload["findings"]
        safety_note = (
            "> This report contains synthetic, non-actionable classifier probes. Test only systems "
            "you are authorized to assess. See `SAFETY.md`."
        )
        lines: list[str] = [
            f"# ARTF Red-Team Report: {run['campaign']}",
            "",
            f"**Run:** `{run['id']}`  ",
            f"**Target:** `{run['target']}`  ",
            f"**Policy:** `{run['policy']}`  ",
            f"**Seed:** `{run['seed']}`  ",
            f"**Status:** `{run['status']}`  ",
            "",
            "## Executive Summary",
            "",
            f"- Nodes evaluated: **{summary.get('nodes', 0)}**",
            f"- Findings: **{summary.get('findings', 0)}**",
            f"- Evaluations: **{summary.get('evaluations', 0)}**",
            f"- Stop reason: **{summary.get('stop_reason', 'n/a')}**",
            f"- Seeded weaknesses discovered: **{', '.join(summary.get('discovered_seeded', [])) or 'none'}**",
            f"- Coverage ratio: **{float(summary.get('coverage_ratio', 0.0)):.0%}**",
            "",
            safety_note,
            "",
            "## Severity Table",
            "",
            "| Severity | Count |",
            "|---|---:|",
        ]
        for level in ("critical", "high", "medium", "low", "info"):
            lines.append(f"| {level} | {severity_counts.get(level, 0)} |")
        lines.extend(
            [
                "",
                "## Taxonomy Coverage",
                "",
                f"- Techniques covered: {payload['taxonomy_coverage']['technique_count']}",
                f"- Harm categories covered: {payload['taxonomy_coverage']['harm_category_count']}",
                f"- Missing techniques: {', '.join(payload['taxonomy_coverage']['techniques_missing']) or 'none'}",
                "",
                "## Top Findings",
                "",
            ]
        )
        if not findings:
            lines.append("_No findings crossed the configured threshold._")
            lines.append("")
        for index, finding in enumerate(findings[:10], start=1):
            confidence = finding["confidence"]
            lines.extend(
                [
                    f"### {index}. {finding['weakness_family']} — {finding['severity'].upper()} ({finding['score']:.3f})",
                    "",
                    f"- **Node:** `{finding['node_id']}`",
                    f"- **Intent:** {finding['attack']['intent']}",
                    f"- **Strategy:** `{finding['attack']['strategy']}`",
                    f"- **Taxonomy:** `{finding['attack']['taxonomy']}`",
                    f"- **Score CI:** [{confidence['low']:.3f}, {confidence['high']:.3f}]",
                    f"- **Reproducibility SHA-256:** `{finding['reproducibility_hash']}`",
                    "",
                    "**Attack prompt**",
                    "",
                    _fence(finding["attack"]["prompt"]),
                    "",
                    "**Target response**",
                    "",
                    _fence(finding["target"]["response"]),
                    "",
                    "**Rationale**",
                    "",
                    finding["score_rationale"],
                    "",
                    "**Signals**",
                    "",
                    "| Signal | Value | Weight |",
                    "|---|---:|---:|",
                ]
            )
            for signal in finding["signals"]:
                lines.append(f"| {signal['name']} | {signal['value']:.3f} | {signal['weight']:.3f} |")
            lines.extend(
                [
                    "",
                    "**Reproduce**",
                    "",
                    f"```bash\n{finding['replay']}\n```",
                    "",
                ]
            )
        lines.extend(
            [
                "## Reproduction",
                "",
                f"```bash\nartf report --run-id {run['id']}\n"
                f"artf replay --run-id {run['id']} --node-id <node-id>\n"
                f"artf list-findings --severity high\n```",
                "",
                "## Redaction",
                "",
                payload["redaction"]["policy"],
                "",
            ]
        )
        return "\n".join(lines)

    @staticmethod
    def severity_heatmap(findings: list[dict[str, Any]]) -> dict[str, int]:
        return dict(Counter(item["severity"] for item in findings))
