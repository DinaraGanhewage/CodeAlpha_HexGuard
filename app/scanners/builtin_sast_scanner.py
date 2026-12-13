"""Built-in HexGuard deterministic multi-language SAST scanner."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Sequence

from app.analysis.file_detector import DiscoveredFile
from app.analysis.language_detector import detect_file_language
from app.analysis.rule_manager import RuleDefinition, load_builtin_rules, match_rules_in_text
from app.scanners.base_scanner import BaseScanner, RawFinding, ScannerRunResult, ScannerStatus
from app.scanners.python_ast_analyzer import analyze_python_source


class HexGuardBuiltinScanner(BaseScanner):
    """Deterministic Python AST + YAML multi-language SAST analyzer."""

    name = "hexguard-builtin"
    display_name = "HexGuard Built-in SAST"
    engine_type = "builtin"
    is_builtin = True
    requires_network = False
    supported_languages = (
        "Python",
        "JavaScript",
        "TypeScript",
        "JSX",
        "TSX",
        "Java",
        "C",
        "C++",
        "C#",
        "Go",
        "Rust",
        "Ruby",
        "PHP",
        "Kotlin",
        "Scala",
        "Swift",
        "Dart",
        "SQL",
        "HTML",
        "Bash",
        "Shell",
        "PowerShell",
        "Lua",
        "Solidity",
    )

    def __init__(self, rules: Sequence[RuleDefinition] | None = None) -> None:
        self._rules: list[RuleDefinition] = list(rules) if rules is not None else load_builtin_rules()

    def check_availability(self) -> ScannerStatus:
        return ScannerStatus(
            name=self.name,
            display_name=self.display_name,
            engine_type=self.engine_type,
            is_builtin=True,
            is_available=True,
            version="0.1.0",
            executable_path="builtin://hexguard-sast",
            requires_network=False,
            supported_languages=list(self.supported_languages),
            status_message=f"Built-in Python AST + {len(self._rules)} multi-language rules ready.",
        )

    def scan(
        self,
        target_dir: Path,
        files: Sequence[DiscoveredFile],
        options: dict[str, Any] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ScannerRunResult:
        opts = options or {}
        disabled_rules: set[str] = set(opts.get("disabled_rule_ids") or ())
        severity_overrides: dict[str, str] = dict(opts.get("severity_overrides") or {})
        allowed_categories: set[str] | None = (
            set(opts["categories"]) if opts.get("categories") else None
        )
        selected_languages: set[str] | None = (
            {x.lower() for x in opts["languages"]} if opts.get("languages") else None
        )
        custom_rules: Sequence[RuleDefinition] = opts.get("custom_rules") or ()
        all_rules = [*self._rules, *custom_rules] if opts.get("enable_custom_rules", True) else self._rules

        findings: list[RawFinding] = []
        warnings: list[str] = []

        for file_info in files:
            if cancel_event is not None and cancel_event.is_set():
                warnings.append("Scan cancelled during built-in SAST execution.")
                break
            if file_info.is_binary or file_info.is_oversized or file_info.error:
                continue

            language, category, _group = detect_file_language(file_info)
            if category != "source":
                continue
            if selected_languages and language.lower() not in selected_languages:
                continue

            try:
                source_text = file_info.absolute_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                warnings.append(f"Could not read {file_info.relative_path}: {exc}")
                continue

            # Python gets full AST analysis in addition to YAML rules
            if language == "Python":
                ast_findings, syntax_warn = analyze_python_source(file_info.relative_path, source_text)
                if syntax_warn:
                    warnings.append(syntax_warn)
                for item in ast_findings:
                    if item.rule_id in disabled_rules:
                        continue
                    if allowed_categories and item.category not in allowed_categories:
                        continue
                    if item.rule_id in severity_overrides:
                        item.severity = severity_overrides[item.rule_id]
                    findings.append(item)

            matched = match_rules_in_text(
                file_info.relative_path,
                language,
                source_text,
                all_rules,
                disabled_rule_ids=disabled_rules,
                severity_overrides=severity_overrides,
                allowed_categories=allowed_categories,
            )
            findings.extend(matched)

        return ScannerRunResult(
            scanner_name=self.name,
            succeeded=True,
            findings=findings,
            warnings=warnings,
        )
