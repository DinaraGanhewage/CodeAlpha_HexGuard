"""Security rule catalog, custom rule validation, and override management service."""

from __future__ import annotations

import json

import yaml

from app.analysis.cwe_owasp_catalog import resolve_cwe_and_owasp
from app.analysis.remediation_engine import get_remediation_advice
from app.analysis.rule_manager import (
    RuleDefinition,
    RuleValidationError,
    load_builtin_rules,
    validate_custom_rule_yaml,
    validate_rule_dict,
)
from app.extensions import db
from app.models.scanner import ScannerEngine, ScannerRule
from app.services.audit_service import record_audit_log


def sync_rules_to_db() -> int:
    """Ensure built-in YAML rules exist in ScannerRule table without overwriting user toggles."""
    builtin_rules = load_builtin_rules()
    added = 0
    for rdef in builtin_rules:
        existing = ScannerRule.query.filter_by(rule_id=rdef.rule_id).first()
        cwe, owasp, refs = resolve_cwe_and_owasp(rdef.cwe_id, rdef.category)
        advice = get_remediation_advice(
            cwe_id=cwe,
            category=rdef.category,
            language=rdef.languages[0] if rdef.languages else "Multi",
        )
        lang_str = ", ".join(rdef.languages)
        if existing is None:
            db.session.add(
                ScannerRule(
                    rule_id=rdef.rule_id,
                    name=rdef.name,
                    engine_name=rdef.engine_name,
                    language=lang_str[:64],
                    category=rdef.category,
                    severity=rdef.severity,
                    cwe_id=cwe,
                    owasp_category=owasp,
                    description=rdef.description,
                    recommendation=advice.recommendation,
                    references_json=json.dumps(refs),
                    is_enabled=True,
                    is_custom=False,
                    is_supported=True,
                )
            )
            added += 1
        else:
            existing.cwe_id = cwe
            existing.owasp_category = owasp
            existing.references_json = json.dumps(refs)
    db.session.commit()
    return added


def list_rules(
    *,
    search: str | None = None,
    language: str | None = None,
    category: str | None = None,
    engine_name: str | None = None,
    enabled_only: bool = False,
) -> list[ScannerRule]:
    """List security rules filtered by search, language, category, or engine."""
    if ScannerRule.query.count() == 0:
        sync_rules_to_db()

    query = ScannerRule.query
    if enabled_only:
        query = query.filter(ScannerRule.is_enabled.is_(True))
    if category:
        query = query.filter(ScannerRule.category == category)
    if engine_name:
        query = query.filter(ScannerRule.engine_name == engine_name)
    if language:
        query = query.filter(ScannerRule.language.ilike(f"%{language}%"))
    if search:
        like_term = f"%{search.strip()}%"
        query = query.filter(
            db.or_(
                ScannerRule.rule_id.ilike(like_term),
                ScannerRule.name.ilike(like_term),
                ScannerRule.description.ilike(like_term),
                ScannerRule.cwe_id.ilike(like_term),
            )
        )
    return query.order_by(ScannerRule.is_custom.desc(), ScannerRule.rule_id.asc()).all()


def toggle_rule(rule_db_id: int, is_enabled: bool) -> ScannerRule | None:
    """Enable or disable a rule and record an audit entry."""
    rule = db.session.get(ScannerRule, rule_db_id)
    if rule is None:
        return None
    rule.is_enabled = bool(is_enabled)
    db.session.commit()
    record_audit_log(
        action="rule_toggled",
        entity_type="scanner_rule",
        entity_id=rule.rule_id,
        summary=f"{'Enabled' if rule.is_enabled else 'Disabled'} rule {rule.rule_id}",
    )
    return rule


def update_rule_severity(rule_db_id: int, severity: str) -> ScannerRule | None:
    """Update rule severity override."""
    cleaned = severity.strip().title()
    if cleaned not in {"Critical", "High", "Medium", "Low", "Informational"}:
        raise ValueError(f"Invalid severity '{severity}'")
    rule = db.session.get(ScannerRule, rule_db_id)
    if rule is None:
        return None
    rule.severity = cleaned
    db.session.commit()
    record_audit_log(
        action="rule_updated",
        entity_type="scanner_rule",
        entity_id=rule.rule_id,
        summary=f"Set severity for {rule.rule_id} to {cleaned}",
    )
    return rule


def create_custom_rule(yaml_text: str) -> ScannerRule:
    """Validate and save a custom YAML security rule."""
    rdef = validate_custom_rule_yaml(yaml_text)
    if ScannerRule.query.filter_by(rule_id=rdef.rule_id).first() is not None:
        raise RuleValidationError(f"Rule ID '{rdef.rule_id}' already exists.")

    cwe, owasp, refs = resolve_cwe_and_owasp(rdef.cwe_id, rdef.category)
    advice = get_remediation_advice(
        cwe_id=cwe,
        category=rdef.category,
        language=rdef.languages[0] if rdef.languages else "Multi",
    )

    row = ScannerRule(
        rule_id=rdef.rule_id,
        name=rdef.name,
        engine_name="hexguard-builtin",
        language=", ".join(rdef.languages)[:64],
        category=rdef.category,
        severity=rdef.severity,
        cwe_id=cwe,
        owasp_category=owasp,
        description=rdef.description,
        recommendation=advice.recommendation,
        references_json=json.dumps(refs),
        is_enabled=True,
        is_custom=True,
        is_supported=True,
        definition_yaml=yaml_text,
    )
    db.session.add(row)
    db.session.commit()

    record_audit_log(
        action="custom_rule_created",
        entity_type="scanner_rule",
        entity_id=row.rule_id,
        summary=f"Created custom security rule {row.rule_id}",
    )
    return row


def _parse_custom_rule_row(row: ScannerRule) -> RuleDefinition | None:
    if not (row.is_custom and row.is_enabled and row.definition_yaml):
        return None
    try:
        parsed = yaml.safe_load(row.definition_yaml)
    except yaml.YAMLError:
        return None
    if isinstance(parsed, dict) and isinstance(parsed.get("rules"), list) and parsed["rules"]:
        parsed = parsed["rules"][0]
    if not isinstance(parsed, dict):
        return None
    parsed["severity"] = row.severity
    parsed["is_custom"] = True
    try:
        return validate_rule_dict(parsed)
    except RuleValidationError:
        return None


def get_active_rule_overrides() -> tuple[set[str], dict[str, str], list[RuleDefinition]]:
    """Return (disabled_rule_ids, severity_overrides, custom_rule_definitions)."""
    if ScannerRule.query.count() == 0:
        sync_rules_to_db()

    disabled: set[str] = set()
    overrides: dict[str, str] = {}
    custom_defs: list[RuleDefinition] = []

    for row in ScannerRule.query.all():
        if not row.is_enabled:
            disabled.add(row.rule_id)
        overrides[row.rule_id] = row.severity
        custom_rule = _parse_custom_rule_row(row)
        if custom_rule is not None:
            custom_defs.append(custom_rule)

    return disabled, overrides, custom_defs


def list_engine_statuses() -> list[ScannerEngine]:
    """Return registered scanner engines ordered built-in first."""
    return ScannerEngine.query.order_by(
        ScannerEngine.is_builtin.desc(), ScannerEngine.name.asc()
    ).all()
