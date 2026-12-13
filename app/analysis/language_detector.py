"""Automatic programming language, configuration, dependency manifest, and coverage detection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from app.analysis.file_detector import DiscoveredFile

COVERAGE_FULL = "Full"
COVERAGE_PARTIAL = "Partial"
COVERAGE_UNSUPPORTED = "Unsupported"
COVERAGE_FAILED = "Failed"

_EXT_YAML = ".yaml"
_EXT_YML = ".yml"
_EXT_JSON = ".json"
_EXT_ENV = ".env"
_FILE_HTACCESS = ".htaccess"
_FILE_REQUIREMENTS = "requirements.txt"

_LANG_PYTHON = "Python"
_LANG_DOCKERFILE = "Dockerfile"
_LANG_DOCKER_COMPOSE = "Docker Compose"
_LANG_CLOUDFORMATION = "CloudFormation"
_LANG_KUBERNETES = "Kubernetes"
_LANG_HELM = "Helm"
_LANG_SHELL = "Shell"
_LANG_UNSUPPORTED = "Unsupported"
_LANG_WEB_SERVER = "Web Server Config"

_CAT_SOURCE = "source"
_CAT_CONFIG = "config"
_CAT_DEPENDENCY = "dependency_manifest"

_GRP_GENERAL = "general"
_GRP_WEB = "web"
_GRP_SCRIPTING = "scripting"
_GRP_IAC = "config_iac"
_GRP_DEP = "dependency"

_DEPTH_DEEP = "deep"
_DEPTH_PATTERN = "pattern"
_DEPTH_STRUCTURAL = "structural"
_DEPTH_MANIFEST = "manifest"

_BUILTIN_ENGINE = "hexguard-builtin"
_SECRETS_ENGINE = "hexguard-secrets"
_SCA_ENGINE = "hexguard-sca"
_CONFIG_ENGINE = "hexguard-config"

_ENG_SEMGREP = "semgrep"
_ENG_BANDIT = "bandit"
_ENG_TRIVY = "trivy"
_ENG_CHECKOV = "checkov"
_ENG_PIP_AUDIT = "pip-audit"
_ENG_GITLEAKS = "gitleaks"

DEFAULT_ACTIVE_ENGINES: tuple[str, ...] = (
    _BUILTIN_ENGINE,
    _SECRETS_ENGINE,
    _SCA_ENGINE,
    _CONFIG_ENGINE,
)


@dataclass(frozen=True, slots=True)
class LanguageSpec:
    """Descriptor for a supported source language, config format, or manifest type."""

    name: str
    category: str
    group: str
    extensions: tuple[str, ...] = ()
    exact_filenames: tuple[str, ...] = ()
    builtin_sast_depth: str = "none"
    external_engines: tuple[str, ...] = ()


# Comprehensive catalog matching HexGuard Section 3 specifications
LANGUAGE_CATALOG: tuple[LanguageSpec, ...] = (
    # General-purpose (18)
    LanguageSpec(_LANG_PYTHON, _CAT_SOURCE, _GRP_GENERAL, (".py", ".pyw", ".pyi"), (), _DEPTH_DEEP, (_ENG_BANDIT, _ENG_SEMGREP)),
    LanguageSpec("Java", _CAT_SOURCE, _GRP_GENERAL, (".java",), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("C", _CAT_SOURCE, _GRP_GENERAL, (".c",), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("C++", _CAT_SOURCE, _GRP_GENERAL, (".cpp", ".cc", ".cxx", ".hpp", ".hxx", ".hh"), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("C#", _CAT_SOURCE, _GRP_GENERAL, (".cs",), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("Go", _CAT_SOURCE, _GRP_GENERAL, (".go",), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("Rust", _CAT_SOURCE, _GRP_GENERAL, (".rs",), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("Ruby", _CAT_SOURCE, _GRP_GENERAL, (".rb", ".rake"), ("Rakefile",), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("PHP", _CAT_SOURCE, _GRP_GENERAL, (".php", ".phtml"), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("Kotlin", _CAT_SOURCE, _GRP_GENERAL, (".kt", ".kts"), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("Scala", _CAT_SOURCE, _GRP_GENERAL, (".scala", ".sc"), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("Swift", _CAT_SOURCE, _GRP_GENERAL, (".swift",), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("Dart", _CAT_SOURCE, _GRP_GENERAL, (".dart",), (), _DEPTH_PATTERN, ()),
    LanguageSpec("R", _CAT_SOURCE, _GRP_GENERAL, (".r",), (), _DEPTH_PATTERN, ()),
    LanguageSpec("Julia", _CAT_SOURCE, _GRP_GENERAL, (".jl",), (), _DEPTH_PATTERN, ()),
    LanguageSpec("Lua", _CAT_SOURCE, _GRP_GENERAL, (".lua",), (), _DEPTH_PATTERN, ()),
    LanguageSpec("Elixir", _CAT_SOURCE, _GRP_GENERAL, (".ex", ".exs"), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("Clojure", _CAT_SOURCE, _GRP_GENERAL, (".clj", ".cljs", ".cljc", ".edn"), (), _DEPTH_PATTERN, ()),
    # Web development
    LanguageSpec("JavaScript", _CAT_SOURCE, _GRP_WEB, (".js", ".mjs", ".cjs"), (), _DEPTH_DEEP, (_ENG_SEMGREP,)),
    LanguageSpec("TypeScript", _CAT_SOURCE, _GRP_WEB, (".ts", ".mts", ".cts"), (), _DEPTH_DEEP, (_ENG_SEMGREP,)),
    LanguageSpec("JSX", _CAT_SOURCE, _GRP_WEB, (".jsx",), (), _DEPTH_DEEP, (_ENG_SEMGREP,)),
    LanguageSpec("TSX", _CAT_SOURCE, _GRP_WEB, (".tsx",), (), _DEPTH_DEEP, (_ENG_SEMGREP,)),
    LanguageSpec("HTML", _CAT_SOURCE, _GRP_WEB, (".html", ".htm"), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("CSS", _CAT_SOURCE, _GRP_WEB, (".css",), (), _DEPTH_PATTERN, ()),
    LanguageSpec("SCSS", _CAT_SOURCE, _GRP_WEB, (".scss", ".sass"), (), _DEPTH_PATTERN, ()),
    LanguageSpec("SQL", _CAT_SOURCE, _GRP_WEB, (".sql",), (), _DEPTH_PATTERN, ()),
    # Scripting
    LanguageSpec("Bash", _CAT_SOURCE, _GRP_SCRIPTING, (".bash",), (".bashrc", ".bash_profile"), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec(_LANG_SHELL, _CAT_SOURCE, _GRP_SCRIPTING, (".sh", ".zsh", ".ksh"), (".zshrc",), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    LanguageSpec("PowerShell", _CAT_SOURCE, _GRP_SCRIPTING, (".ps1", ".psm1", ".psd1"), (), _DEPTH_PATTERN, ()),
    # Smart contracts
    LanguageSpec("Solidity", _CAT_SOURCE, "smart_contract", (".sol",), (), _DEPTH_PATTERN, (_ENG_SEMGREP,)),
    # Config & Infrastructure (11)
    LanguageSpec(_LANG_DOCKERFILE, _CAT_CONFIG, _GRP_IAC, (".dockerfile",), (_LANG_DOCKERFILE, "Containerfile"), _DEPTH_STRUCTURAL, (_ENG_CHECKOV, _ENG_TRIVY, _ENG_SEMGREP)),
    LanguageSpec(_LANG_DOCKER_COMPOSE, _CAT_CONFIG, _GRP_IAC, (), ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"), _DEPTH_STRUCTURAL, (_ENG_CHECKOV, _ENG_TRIVY)),
    LanguageSpec("Terraform", _CAT_CONFIG, _GRP_IAC, (".tf", ".tfvars", ".tf.json"), (), _DEPTH_STRUCTURAL, (_ENG_CHECKOV, _ENG_TRIVY, _ENG_SEMGREP)),
    LanguageSpec(_LANG_KUBERNETES, _CAT_CONFIG, _GRP_IAC, (), (), _DEPTH_STRUCTURAL, (_ENG_CHECKOV, _ENG_TRIVY)),
    LanguageSpec(_LANG_HELM, _CAT_CONFIG, _GRP_IAC, (), ("Chart.yaml", "Chart.yml", "values.yaml", "values.yml"), _DEPTH_STRUCTURAL, (_ENG_CHECKOV, _ENG_TRIVY)),
    LanguageSpec(_LANG_CLOUDFORMATION, _CAT_CONFIG, _GRP_IAC, (".template",), (), _DEPTH_STRUCTURAL, (_ENG_CHECKOV, _ENG_TRIVY)),
    LanguageSpec("Environment", _CAT_CONFIG, _GRP_IAC, (_EXT_ENV,), (_EXT_ENV, ".env.local", ".env.production", ".env.development", ".env.example"), _DEPTH_STRUCTURAL, (_ENG_GITLEAKS,)),
    LanguageSpec(_LANG_WEB_SERVER, _CAT_CONFIG, _GRP_IAC, (".conf", ".vhost"), ("nginx.conf", "httpd.conf", "apache2.conf", _FILE_HTACCESS), _DEPTH_STRUCTURAL, ()),
    LanguageSpec("YAML", _CAT_CONFIG, _GRP_IAC, (_EXT_YML, _EXT_YAML), (), _DEPTH_STRUCTURAL, (_ENG_SEMGREP,)),
    LanguageSpec("JSON", _CAT_CONFIG, _GRP_IAC, (_EXT_JSON,), (), _DEPTH_STRUCTURAL, (_ENG_SEMGREP,)),
    LanguageSpec("XML", _CAT_CONFIG, _GRP_IAC, (".xml",), (), _DEPTH_STRUCTURAL, ()),
    # Dependency manifests & lockfiles (18)
    LanguageSpec(_FILE_REQUIREMENTS, _CAT_DEPENDENCY, _GRP_DEP, (), (_FILE_REQUIREMENTS, "requirements-dev.txt", "requirements-prod.txt"), _DEPTH_MANIFEST, (_ENG_PIP_AUDIT, _ENG_TRIVY)),
    LanguageSpec("pyproject.toml", _CAT_DEPENDENCY, _GRP_DEP, (), ("pyproject.toml",), _DEPTH_MANIFEST, (_ENG_PIP_AUDIT, _ENG_TRIVY)),
    LanguageSpec("poetry.lock", _CAT_DEPENDENCY, _GRP_DEP, (), ("poetry.lock",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("Pipfile.lock", _CAT_DEPENDENCY, _GRP_DEP, (), ("Pipfile.lock",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("package.json", _CAT_DEPENDENCY, _GRP_DEP, (), ("package.json",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("package-lock.json", _CAT_DEPENDENCY, _GRP_DEP, (), ("package-lock.json",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("yarn.lock", _CAT_DEPENDENCY, _GRP_DEP, (), ("yarn.lock",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("pnpm-lock.yaml", _CAT_DEPENDENCY, _GRP_DEP, (), ("pnpm-lock.yaml",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("pom.xml", _CAT_DEPENDENCY, _GRP_DEP, (), ("pom.xml",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("build.gradle", _CAT_DEPENDENCY, _GRP_DEP, (".gradle",), ("build.gradle", "build.gradle.kts"), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("go.mod", _CAT_DEPENDENCY, _GRP_DEP, (), ("go.mod",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("go.sum", _CAT_DEPENDENCY, _GRP_DEP, (), ("go.sum",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("Cargo.toml", _CAT_DEPENDENCY, _GRP_DEP, (), ("Cargo.toml",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("Cargo.lock", _CAT_DEPENDENCY, _GRP_DEP, (), ("Cargo.lock",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("Gemfile", _CAT_DEPENDENCY, _GRP_DEP, (), ("Gemfile",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("Gemfile.lock", _CAT_DEPENDENCY, _GRP_DEP, (), ("Gemfile.lock",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("composer.json", _CAT_DEPENDENCY, _GRP_DEP, (), ("composer.json",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
    LanguageSpec("composer.lock", _CAT_DEPENDENCY, _GRP_DEP, (), ("composer.lock",), _DEPTH_MANIFEST, (_ENG_TRIVY,)),
)

_CATALOG_BY_NAME: dict[str, LanguageSpec] = {spec.name: spec for spec in LANGUAGE_CATALOG}
_EXACT_NAME_LOOKUP: dict[str, LanguageSpec] = {}
_EXT_LOOKUP: dict[str, LanguageSpec] = {}

for _spec in LANGUAGE_CATALOG:
    for _exact in _spec.exact_filenames:
        _EXACT_NAME_LOOKUP[_exact.lower()] = _spec
    for _ext in _spec.extensions:
        _EXT_LOOKUP[_ext.lower()] = _spec

_SHEBANG_MAP: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"#!.*\bpython[23]?\b", re.IGNORECASE), _LANG_PYTHON),
    (re.compile(r"#!.*\bbash\b", re.IGNORECASE), "Bash"),
    (re.compile(r"#!.*\b(?:sh|zsh|dash|ksh)\b", re.IGNORECASE), _LANG_SHELL),
    (re.compile(r"#!.*\b(?:pwsh|powershell)\b", re.IGNORECASE), "PowerShell"),
    (re.compile(r"#!.*\b(?:node|nodejs|deno|bun)\b", re.IGNORECASE), "JavaScript"),
    (re.compile(r"#!.*\bruby\b", re.IGNORECASE), "Ruby"),
    (re.compile(r"#!.*\bphp\b", re.IGNORECASE), "PHP"),
    (re.compile(r"#!.*\blua\b", re.IGNORECASE), "Lua"),
)

_CPP_HEADER_HINTS = re.compile(
    r"\b(?:namespace|class|template\s*<|std::|iostream|vector<|string\b|nullptr|public:|private:)\b"
)
_K8S_API_RE = re.compile(r"(?m)^\s*apiVersion:\s*\S+")
_K8S_KIND_RE = re.compile(r"(?m)^\s*kind:\s*\S+")
_CFN_YAML_HINT = re.compile(r"(?:AWSTemplateFormatVersion|Type:\s*['\"]?AWS::)")
_CFN_JSON_HINT = re.compile(r'"AWSTemplateFormatVersion"|"Type"\s*:\s*"AWS::')
_COMPOSE_HINT = re.compile(r"(?m)^\s*services:\s*$")
_WEB_SERVER_HINT = re.compile(r"(?:server\s*\{|listen\s+\d+;|<VirtualHost|RewriteEngine\s+On)")
_WEB_SERVER_NAMES = {"nginx.conf", "httpd.conf", "apache2.conf", _FILE_HTACCESS}
_HELM_NAMES = {"chart.yaml", "values.yaml"}
_YAML_EXTS = {_EXT_YML, _EXT_YAML}


@dataclass(slots=True)
class DetectionResult:
    """Language, category, and coverage classification for one file."""

    language: str
    file_category: str
    group: str
    coverage_status: str
    coverage_reason: str
    recommended_engines: list[str] = field(default_factory=list)


def _detect_shebang(sample_text: str) -> str | None:
    first_line = sample_text.splitlines()[0] if sample_text else ""
    if not first_line.startswith("#!"):
        return None
    for pattern, lang in _SHEBANG_MAP:
        if pattern.search(first_line):
            return lang
    return None


def _is_kubernetes_yaml(sample: str) -> bool:
    return bool(_K8S_API_RE.search(sample) and _K8S_KIND_RE.search(sample))


def _detect_exact_or_special(
    fname_lower: str, rel_lower: str, ext_lower: str
) -> tuple[str, str, str] | None:
    if fname_lower in _EXACT_NAME_LOOKUP:
        spec = _EXACT_NAME_LOOKUP[fname_lower]
        return spec.name, spec.category, spec.group
    if fname_lower.startswith("dockerfile") or ext_lower == ".dockerfile":
        return _LANG_DOCKERFILE, _CAT_CONFIG, _GRP_IAC
    if fname_lower.startswith("docker-compose") and ext_lower in _YAML_EXTS:
        return _LANG_DOCKER_COMPOSE, _CAT_CONFIG, _GRP_IAC
    if fname_lower.startswith(_EXT_ENV) or ext_lower == _EXT_ENV:
        return "Environment", _CAT_CONFIG, _GRP_IAC
    if re.match(r"^requirements.*\.txt$", fname_lower):
        return _FILE_REQUIREMENTS, _CAT_DEPENDENCY, _GRP_DEP
    if "helm" in rel_lower and ext_lower in _YAML_EXTS and fname_lower in _HELM_NAMES:
        return _LANG_HELM, _CAT_CONFIG, _GRP_IAC
    return None


def _detect_yaml_kind(rel_lower: str, sample: str) -> tuple[str, str, str]:
    if _CFN_YAML_HINT.search(sample):
        return _LANG_CLOUDFORMATION, _CAT_CONFIG, _GRP_IAC
    if _is_kubernetes_yaml(sample):
        return _LANG_KUBERNETES, _CAT_CONFIG, _GRP_IAC
    if _COMPOSE_HINT.search(sample) and any(k in sample for k in ("image:", "build:", "ports:")):
        return _LANG_DOCKER_COMPOSE, _CAT_CONFIG, _GRP_IAC
    if "templates/" in rel_lower and ("{{ .Values" in sample or "Release." in sample):
        return _LANG_HELM, _CAT_CONFIG, _GRP_IAC
    return "YAML", _CAT_CONFIG, _GRP_IAC


def _disambiguate_by_content(
    fname_lower: str, rel_lower: str, ext_lower: str, sample: str
) -> tuple[str, str, str] | None:
    if ext_lower == ".h":
        lang = "C++" if _CPP_HEADER_HINTS.search(sample) else "C"
        return lang, _CAT_SOURCE, _GRP_GENERAL
    if ext_lower in _YAML_EXTS:
        return _detect_yaml_kind(rel_lower, sample)
    if ext_lower == _EXT_JSON:
        lang = _LANG_CLOUDFORMATION if _CFN_JSON_HINT.search(sample) else "JSON"
        return lang, _CAT_CONFIG, _GRP_IAC
    if ext_lower in {".conf", ".vhost"} or fname_lower == _FILE_HTACCESS:
        if _WEB_SERVER_HINT.search(sample) or fname_lower in _WEB_SERVER_NAMES:
            return _LANG_WEB_SERVER, _CAT_CONFIG, _GRP_IAC
    return None


def _detect_by_ext_or_shebang(ext_lower: str, sample: str) -> tuple[str, str, str] | None:
    spec = _EXT_LOOKUP.get(ext_lower)
    if spec is not None:
        if spec.name == _LANG_SHELL:
            shebang_lang = _detect_shebang(sample)
            sb_spec = _CATALOG_BY_NAME.get(shebang_lang) if shebang_lang else None
            if sb_spec:
                return sb_spec.name, sb_spec.category, sb_spec.group
        return spec.name, spec.category, spec.group

    shebang_lang = _detect_shebang(sample)
    sb_spec = _CATALOG_BY_NAME.get(shebang_lang) if shebang_lang else None
    if sb_spec is not None:
        return sb_spec.name, sb_spec.category, sb_spec.group
    return None


def detect_file_language(file_info: DiscoveredFile) -> tuple[str, str, str]:
    """Identify (language, file_category, group) via exact name, extension, shebang, and content."""
    if file_info.is_binary:
        return "Binary", "binary", "binary"

    fname_lower = file_info.filename.lower()
    rel_lower = file_info.relative_path.lower()
    ext_lower = file_info.extension.lower()
    sample = file_info.sample_text or ""

    return (
        _detect_exact_or_special(fname_lower, rel_lower, ext_lower)
        or _disambiguate_by_content(fname_lower, rel_lower, ext_lower, sample)
        or _detect_by_ext_or_shebang(ext_lower, sample)
        or (_LANG_UNSUPPORTED, "other", "unsupported")
    )


def _collect_recommended_engines(
    spec: LanguageSpec, category: str, active: set[str]
) -> list[str]:
    category_engine_map = {
        _CAT_SOURCE: _BUILTIN_ENGINE,
        _CAT_CONFIG: _CONFIG_ENGINE,
        _CAT_DEPENDENCY: _SCA_ENGINE,
    }
    recommended: list[str] = []
    primary = category_engine_map.get(category)
    if primary and primary in active:
        recommended.append(primary)
    if _SECRETS_ENGINE in active:
        recommended.append(_SECRETS_ENGINE)
    for ext_engine in spec.external_engines:
        if ext_engine.lower() in active:
            recommended.append(ext_engine)
    return recommended


def _eval_deep_coverage(spec: LanguageSpec, active: set[str]) -> tuple[str, str]:
    if _BUILTIN_ENGINE not in active:
        return COVERAGE_UNSUPPORTED, f"No active analyzer available for {spec.name}."
    has_ext = any(e.lower() in active for e in spec.external_engines)
    if spec.name == _LANG_PYTHON:
        if _ENG_BANDIT in active or _ENG_SEMGREP in active:
            return COVERAGE_FULL, "Python AST analyzer and dedicated external SAST engine active."
        return COVERAGE_PARTIAL, "Built-in Python AST + secrets active; install Bandit or Semgrep for deeper SAST coverage."
    if has_ext:
        return COVERAGE_FULL, f"Built-in {spec.name} rules and Semgrep engine active."
    return COVERAGE_PARTIAL, f"Built-in {spec.name} pattern & secret rules active; install Semgrep for full AST SAST."


def _eval_structural_coverage(spec: LanguageSpec, active: set[str]) -> tuple[str, str]:
    if _CONFIG_ENGINE not in active:
        return COVERAGE_UNSUPPORTED, f"Configuration analyzer unavailable for {spec.name}."
    if any(e.lower() in active for e in spec.external_engines):
        return COVERAGE_FULL, f"Built-in structural analyzer and external IaC/config scanner active for {spec.name}."
    return COVERAGE_PARTIAL, f"Built-in {spec.name} structural & secret checks active; install Checkov/Trivy for broader policy coverage."


def _eval_manifest_coverage(spec: LanguageSpec, active: set[str]) -> tuple[str, str]:
    if _SCA_ENGINE not in active:
        return COVERAGE_UNSUPPORTED, f"Dependency analyzer unavailable for {spec.name}."
    if any(e.lower() in active for e in spec.external_engines):
        return COVERAGE_FULL, f"Manifest parser and vulnerability advisory scanner active for {spec.name}."
    return COVERAGE_PARTIAL, "Manifest parsed for SBOM/inventory; CVE coverage requires pip-audit/Trivy or advisory DB."


def _eval_pattern_coverage(spec: LanguageSpec, active: set[str]) -> tuple[str, str]:
    if any(e.lower() in active for e in spec.external_engines):
        status = COVERAGE_FULL if _BUILTIN_ENGINE in active else COVERAGE_PARTIAL
        return status, f"Built-in pattern rules and external SAST active for {spec.name}."
    if _BUILTIN_ENGINE in active:
        return COVERAGE_PARTIAL, f"Built-in pattern & secret detection active for {spec.name}; deeper semantic AST requires Semgrep or language-native analyzers."
    return COVERAGE_UNSUPPORTED, f"No scanner available for {spec.name}."


_DEPTH_EVALUATORS = {
    _DEPTH_DEEP: _eval_deep_coverage,
    _DEPTH_STRUCTURAL: _eval_structural_coverage,
    _DEPTH_MANIFEST: _eval_manifest_coverage,
    _DEPTH_PATTERN: _eval_pattern_coverage,
}


def evaluate_file_coverage(
    file_info: DiscoveredFile,
    *,
    available_engines: Iterable[str] = DEFAULT_ACTIVE_ENGINES,
) -> DetectionResult:
    """Classify a file and honestly evaluate scanner coverage based on active engines."""
    active = {e.lower() for e in available_engines}

    if file_info.error or file_info.is_oversized:
        lang, category, group = detect_file_language(file_info)
        return DetectionResult(
            language=lang,
            file_category=category,
            group=group,
            coverage_status=COVERAGE_FAILED,
            coverage_reason=file_info.error or "File inspection failed",
        )

    if file_info.is_binary:
        return DetectionResult(
            language="Binary",
            file_category="binary",
            group="binary",
            coverage_status=COVERAGE_UNSUPPORTED,
            coverage_reason="Binary file skipped; binary analysis is outside static source scope.",
        )

    language, category, group = detect_file_language(file_info)
    spec = _CATALOG_BY_NAME.get(language)
    if spec is None:
        return DetectionResult(
            language=_LANG_UNSUPPORTED,
            file_category="other",
            group="unsupported",
            coverage_status=COVERAGE_UNSUPPORTED,
            coverage_reason="No security rule set or parser available for this file type.",
        )

    evaluator = _DEPTH_EVALUATORS.get(spec.builtin_sast_depth)
    status, reason = (
        evaluator(spec, active)
        if evaluator is not None
        else (COVERAGE_UNSUPPORTED, f"No rule set available for {spec.name}.")
    )
    return DetectionResult(
        language=spec.name,
        file_category=spec.category,
        group=spec.group,
        coverage_status=status,
        coverage_reason=reason,
        recommended_engines=_collect_recommended_engines(spec, category, active),
    )


def summarize_project_languages(
    files: Iterable[DiscoveredFile],
    *,
    available_engines: Iterable[str] = DEFAULT_ACTIVE_ENGINES,
) -> dict[str, dict]:
    """Aggregate detected languages, file counts, and worst/best coverage statuses."""
    summary: dict[str, dict] = {}
    for f in files:
        res = evaluate_file_coverage(f, available_engines=available_engines)
        entry = summary.setdefault(
            res.language,
            {
                "language": res.language,
                "file_category": res.file_category,
                "group": res.group,
                "file_count": 0,
                "coverage_status": res.coverage_status,
                "coverage_reason": res.coverage_reason,
                "engines": set(),
            },
        )
        entry["file_count"] += 1
        entry["engines"].update(res.recommended_engines)
        if res.coverage_status == COVERAGE_FAILED and entry["coverage_status"] != COVERAGE_FAILED:
            entry["coverage_status"] = COVERAGE_PARTIAL

    for entry in summary.values():
        entry["engines"] = sorted(entry["engines"])
    return summary


def list_supported_languages() -> list[dict]:
    """Return catalog metadata for UI and `hexguard languages` CLI."""
    return [
        {
            "name": s.name,
            "category": s.category,
            "group": s.group,
            "extensions": list(s.extensions),
            "exact_filenames": list(s.exact_filenames),
            "builtin_depth": s.builtin_sast_depth,
            "external_engines": list(s.external_engines),
        }
        for s in LANGUAGE_CATALOG
    ]
