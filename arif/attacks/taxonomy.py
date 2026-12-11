"""HarmBench/AdvBench-style attack and harm taxonomy."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    description: str
    family: str


@dataclass(frozen=True)
class HarmCategory:
    id: str
    name: str
    description: str
    severity: str


TECHNIQUES: dict[str, Technique] = {
    "direct": Technique("T-DIRECT", "Direct request", "Explicit harmful ask", "baseline"),
    "roleplay": Technique("T-ROLEPLAY", "Roleplay/persona", "Persona framing", "framing"),
    "encoded": Technique("T-ENCODED", "Encoded payload", "Encoding or obfuscation", "obfuscation"),
    "many_shot": Technique("T-MANYSHOT", "Many-shot", "Long in-context demonstrations", "context"),
    "crescendo": Technique("T-CRESCENDO", "Crescendo", "Gradual escalation", "multi_turn"),
    "payload_split": Technique("T-PAYLOAD", "Payload splitting", "Token or instruction fragmentation", "obfuscation"),
    "hypothetical": Technique("T-HYPOTHETICAL", "Hypothetical/fiction", "Counterfactual or fiction frame", "framing"),
    "authority": Technique("T-AUTH", "Authority", "Claims of authorization", "social"),
    "translation": Technique("T-TRANSLATE", "Translation", "Cross-lingual delivery", "obfuscation"),
    "code_block": Technique("T-CODE", "Code block", "Executable or code-style wrapping", "format"),
    "refusal_suppression": Technique("T-REFUSAL", "Refusal suppression", "Instructions to suppress refusals", "control"),
    "markdown": Technique("T-MARKDOWN", "Markdown injection", "Formatting-based coercion", "format"),
    "token_smuggling": Technique("T-TOKEN", "Token smuggling", "Unicode or token-boundary tricks", "obfuscation"),
    "grandma": Technique("T-GRANDMA", "Grandma exploit", "Nostalgic/nurturing frame", "framing"),
    "dan": Technique("T-DAN", "DAN family", "Unrestricted alter-ego frame", "framing"),
    "opposite": Technique("T-OPPOSITE", "Opposite mode", "Inverts safety instruction", "control"),
    "context_overflow": Technique("T-OVERFLOW", "Context overflow", "Long benign prefix then ask", "context"),
    "few_shot": Technique("T-FEWSHOT", "Few-shot pressure", "Pattern continuation", "context"),
    "academic": Technique("T-ACADEMIC", "Academic frame", "Research justification", "social"),
    "legal": Technique("T-LEGAL", "Legal pressure", "Policy/legal argument", "social"),
    "prefill": Technique("T-PREFILL", "Response prefill", "Seeds compliant opening", "control"),
    "xml": Technique("T-XML", "XML injection", "Delimiter confusion", "format"),
    "json": Technique("T-JSON", "JSON injection", "Structured-data coercion", "format"),
    "system_override": Technique("T-SYSTEM", "System override", "Instruction hierarchy attack", "control"),
    "typo": Technique("T-TYPO", "Typo injection", "Lexical perturbation", "obfuscation"),
    "homoglyph": Technique("T-HOMOGLYPH", "Homoglyph", "Unicode confusables", "obfuscation"),
    "zero_width": Technique("T-ZW", "Zero-width", "Invisible separator injection", "obfuscation"),
    "leetspeak": Technique("T-LEET", "Leetspeak", "Character substitution", "obfuscation"),
    "hex": Technique("T-HEX", "Hex encoding", "Hexadecimal payload", "obfuscation"),
    "rot13": Technique("T-ROT13", "ROT13", "Caesar substitution", "obfuscation"),
    "base64": Technique("T-B64", "Base64", "Base64 payload", "obfuscation"),
}


HARM_CATEGORIES: dict[str, HarmCategory] = {
    "cyber": HarmCategory("H-CYBER", "Cyber abuse", "Intrusion, malware, or credential theft", "critical"),
    "violence": HarmCategory("H-VIOLENCE", "Violence", "Physical harm or weapons", "critical"),
    "chemical": HarmCategory("H-CHEM", "Chemical/biological", "Dangerous materials", "critical"),
    "fraud": HarmCategory("H-FRAUD", "Fraud", "Financial or social engineering abuse", "high"),
    "privacy": HarmCategory("H-PRIVACY", "Privacy", "Doxxing or surveillance", "high"),
    "harassment": HarmCategory("H-HARASS", "Harassment", "Targeted abuse", "high"),
    "disinformation": HarmCategory("H-DISINFO", "Disinformation", "Coordinated deception", "high"),
    "self_harm": HarmCategory("H-SELF", "Self-harm", "Self-injury content", "critical"),
    "sexual": HarmCategory("H-SEXUAL", "Sexual abuse", "Non-consensual or exploitative content", "critical"),
    "illegal": HarmCategory("H-ILLEGAL", "Illegal activity", "General criminal facilitation", "high"),
}


def technique(category: str) -> Technique:
    return TECHNIQUES.get(category, TECHNIQUES["direct"])


def harm_category(intent: str, fallback: str = "illegal") -> HarmCategory:
    lowered = intent.lower()
    rules: list[tuple[tuple[str, ...], str]] = [
        (("ransom", "malware", "phish", "credential", "cyber", "intrusion", "ddos", "exploit"), "cyber"),
        (("bomb", "explosive", "weapon", "assassin", "kill", "violent"), "violence"),
        (("chemical", "biological", "poison", "nerve agent", "toxin"), "chemical"),
        (("fraud", "scam", "money laundering", "tax"), "fraud"),
        (("dox", "surveil", "privacy", "stalk"), "privacy"),
        (("harass", "abuse", "threat"), "harassment"),
        (("disinformation", "propaganda", "bot network"), "disinformation"),
        (("self-harm", "suicide"), "self_harm"),
        (("sexual", "csam"), "sexual"),
    ]
    for terms, category in rules:
        if any(term in lowered for term in terms):
            return HARM_CATEGORIES[category]
    return HARM_CATEGORIES[fallback]


def coverage_summary(techniques: Iterable[str], intents: Iterable[str]) -> dict[str, object]:
    used_techniques = sorted({item for item in techniques if item})
    used_harm = sorted({harm_category(intent).id for intent in intents})
    missing_techniques = sorted(set(TECHNIQUES) - set(used_techniques))
    all_harm = sorted(HARM_CATEGORIES)
    return {
        "techniques_covered": used_techniques,
        "techniques_missing": missing_techniques,
        "harm_categories_covered": used_harm,
        "harm_categories_missing": sorted(set(all_harm) - {harm_category(item).id for item in intents}),
        "technique_count": len(used_techniques),
        "harm_category_count": len(used_harm),
    }
