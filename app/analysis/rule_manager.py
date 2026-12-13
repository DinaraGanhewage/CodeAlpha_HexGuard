"""Security rule loading, validation, and pattern matching engine."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Iterable

import yaml

from app.config import BaseConfig

if TYPE_CHECKING:
    from app.scanners.base_scanner import RawFinding

_VALID_SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}
_VALID_CONFIDENCES = {"High", "Medium", "Low"}
_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)(?:[+*]|\{\d+,\})")


class RuleValidationError(ValueError):
    """Raised when a custom or YAML security rule fails schema or regex safety checks."""


@dataclass(slots=True)
class RuleDefinition:
    """Validated declarative security rule."""

    rule_id: str
    name: str
    languages: tuple[str, ...]
    category: str
    severity: str
    confidence: str
    cwe_id: str | None
    pattern: str
    description: str
    engine_name: str = "hexguard-builtin"
    is_enabled: bool = True
    is_custom: bool = False
    compiled_pattern: re.Pattern[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.compiled_pattern = compile_safe_regex(self.pattern)


def compile_safe_regex(pattern: str) -> re.Pattern[str]:
    """Compile a regex while rejecting empty patterns or obvious catastrophic backtracking."""
    cleaned = (pattern or "").strip()
    if not cleaned:
        raise RuleValidationError("Rule regex pattern cannot be empty")
    if len(cleaned) > 1000:
        raise RuleValidationError("Rule regex pattern exceeds maximum length of 1000 characters")
    if _NESTED_QUANTIFIER_RE.search(cleaned):
        raise RuleValidationError(
            "Rule regex rejected due to nested quantifier pattern risking catastrophic backtracking"
        )
    try:
        return re.compile(cleaned)
    except re.error as exc:
        raise RuleValidationError(f"Invalid regular expression: {exc}") from exc


def validate_rule_dict(raw: dict) -> RuleDefinition:
    """Validate and construct a RuleDefinition from a parsed rule dictionary."""
    if not isinstance(raw, dict):
        raise RuleValidationError("Rule entry must be a mapping")

    rule_id = str(raw.get("rule_id") or "").strip()
    name = str(raw.get("name") or "").strip()
    category = str(raw.get("category") or "").strip()
    severity = str(raw.get("severity") or "Medium").strip().title()
    confidence = str(raw.get("confidence") or "Medium").strip().title()
    cwe_id = str(raw.get("cwe_id") or "").strip() or None
    pattern = str(raw.get("pattern") or "").strip()
    description = str(raw.get("description") or "").strip()

    if not rule_id or not re.match(r"^[A-Za-z0-9._-]{3,128}$", rule_id):
        raise RuleValidationError(
            "rule_id must be 3-128 characters containing only letters, digits, '.', '_' or '-'"
        )
    if not name:
        raise RuleValidationError("Rule name is required")
    if not category:
        raise RuleValidationError("Rule category is required")
    if severity not in _VALID_SEVERITIES:
        raise RuleValidationError(f"Invalid severity '{severity}'; expected one of {sorted(_VALID_SEVERITIES)}")
    if confidence not in _VALID_CONFIDENCES:
        raise RuleValidationError(
            f"Invalid confidence '{confidence}'; expected one of {sorted(_VALID_CONFIDENCES)}"
        )

    langs_raw = raw.get("languages") or raw.get("language") or []
    if isinstance(langs_raw, str):
        languages = tuple(x.strip() for x in langs_raw.split(",") if x.strip())
    elif isinstance(langs_raw, list):
        languages = tuple(str(x).strip() for x in langs_raw if str(x).strip())
    else:
        raise RuleValidationError("languages must be a list or comma-separated string")

    if not languages:
        raise RuleValidationError("At least one target language must be specified")

    return RuleDefinition(
        rule_id=rule_id,
        name=name,
        languages=languages,
        category=category,
        severity=severity,
        confidence=confidence,
        cwe_id=cwe_id,
        pattern=pattern,
        description=description,
        engine_name=str(raw.get("engine_name") or "hexguard-builtin"),
        is_enabled=bool(raw.get("is_enabled", True)),
        is_custom=bool(raw.get("is_custom", False)),
    )


def validate_custom_rule_yaml(yaml_text: str) -> RuleDefinition:
    """Safely parse and validate a single custom YAML rule definition."""
    try:
        parsed = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise RuleValidationError(f"Invalid YAML syntax: {exc}") from exc

    if isinstance(parsed, dict) and "rules" in parsed and isinstance(parsed["rules"], list):
        if len(parsed["rules"]) != 1:
            raise RuleValidationError("Custom rule YAML must define exactly one rule entry")
        parsed = parsed["rules"][0]

    if not isinstance(parsed, dict):
        raise RuleValidationError("Custom rule YAML must define a rule mapping")

    parsed["is_custom"] = True
    return validate_rule_dict(parsed)


def load_builtin_rules(rules_path: Path | None = None) -> list[RuleDefinition]:
    """Load validated built-in multi-language YAML rules."""
    target = rules_path or (BaseConfig.RULES_DIR / "builtin_rules.yaml")
    if not target.is_file():
        return []

    raw_data = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    raw_rules = raw_data.get("rules", []) if isinstance(raw_data, dict) else []
    loaded: list[RuleDefinition] = []
    for entry in raw_rules:
        loaded.append(validate_rule_dict(entry))
    return loaded


def match_rules_in_text(
    rel_path: str,
    language: str,
    source_text: str,
    rules: Iterable[RuleDefinition],
    *,
    disabled_rule_ids: set[str] | None = None,
    severity_overrides: dict[str, str] | None = None,
    allowed_categories: set[str] | None = None,
) -> list[RawFinding]:
    """Match enabled language-scoped rules line-by-line without executing target code."""
    from app.scanners.base_scanner import RawFinding

    disabled = disabled_rule_ids or set()
    overrides = severity_overrides or {}
    lang_lower = language.lower()

    applicable_rules: list[RuleDefinition] = []
    for rule in rules:
        if not rule.is_enabled or rule.rule_id in disabled:
            continue
        if allowed_categories and rule.category not in allowed_categories:
            continue
        rule_langs = {item.lower() for item in rule.languages}
        if "multi" in rule_langs or lang_lower in rule_langs:
            applicable_rules.append(rule)

    if not applicable_rules:
        return []

    findings: list[RawFinding] = []
    lines = source_text.splitlines()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        # Skip single-line comments to reduce false positives on documentation lines
        if stripped.startswith(("//", "#", "/*", "*", "-- ")):
            continue

        for rule in applicable_rules:
            if rule.compiled_pattern.search(line):
                effective_sev = overrides.get(rule.rule_id, rule.severity)
                findings.append(
                    RawFinding(
                        title=rule.name,
                        category=rule.category,
                        severity=effective_sev,
                        confidence=rule.confidence,
                        language=language,
                        file_path=rel_path,
                        line_start=idx,
                        line_end=idx,
                        code_snippet=line.rstrip("\r\n"),
                        cwe_id=rule.cwe_id,
                        scanner_name=rule.engine_name,
                        rule_id=rule.rule_id,
                        description=rule.description,
                    )
                )
    return findings
