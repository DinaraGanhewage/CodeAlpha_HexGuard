"""Multi-ecosystem dependency manifest/lockfile parser, SCA analyzer, and SBOM builder."""

from __future__ import annotations

import json
import re
import threading
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from app.analysis.file_detector import DiscoveredFile
from app.analysis.language_detector import detect_file_language
from app.scanners.advisory_db import evaluate_local_package
from app.scanners.base_scanner import (
    BaseScanner,
    RawDependency,
    RawFinding,
    ScannerRunResult,
    ScannerStatus,
)

_ENGINE_NAME = "hexguard-sca"
_SCOPE_DIRECT = "direct"
_SCOPE_TRANSITIVE = "transitive"
_SCOPE_UNKNOWN = "unknown"
_VER_STRIP_CHARS = "^~>=< "

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9.*_+\-]+)?")
_PEP508_DEP_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(?:\[[^\]]+\])?\s*(?:[=<>!~]+\s*([A-Za-z0-9.*_+\-]+))?")
_GRADLE_DEP_RE = re.compile(r"['\"]([A-Za-z0-9._-]+:[A-Za-z0-9._-]+):([^:'\"]+)['\"]")
_GO_MOD_LINE_RE = re.compile(r"^\s*([^\s/]+/[^\s]+)\s+(v[^\s]+)(?:\s+//\s*(indirect))?")
_GEMFILE_RE = re.compile(r"^\s*gem\s+['\"]([^'\"]+)['\"](?:\s*,\s*['\"]([^'\"]+)['\"])?")


def _make_purl(ecosystem: str, name: str, version: str) -> str:
    clean_ver = version if version and version != "unspecified" else ""
    if clean_ver:
        return f"pkg:{ecosystem}/{name}@{clean_ver}"
    return f"pkg:{ecosystem}/{name}"


def _parse_requirements_txt(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        match = _REQ_LINE_RE.match(line)
        if not match:
            continue
        pkg = match.group(1)
        ver = (match.group(2) or "unspecified").strip()
        deps.append(
            RawDependency(
                manifest_path=rel_path,
                ecosystem="pypi",
                package_name=pkg,
                installed_version=ver,
                dependency_scope=_SCOPE_DIRECT,
                purl=_make_purl("pypi", pkg.lower(), ver),
            )
        )
    return deps


def _parse_pyproject_toml(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps

    proj_deps = (data.get("project") or {}).get("dependencies") or []
    for item in proj_deps:
        if isinstance(item, str):
            m = _PEP508_DEP_RE.match(item)
            if m:
                pkg, ver = m.group(1), m.group(2) or "unspecified"
                deps.append(
                    RawDependency(
                        manifest_path=rel_path,
                        ecosystem="pypi",
                        package_name=pkg,
                        installed_version=ver,
                        dependency_scope=_SCOPE_DIRECT,
                        purl=_make_purl("pypi", pkg.lower(), ver),
                    )
                )

    poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    if isinstance(poetry_deps, dict):
        for pkg, spec in poetry_deps.items():
            if pkg.lower() == "python":
                continue
            ver = spec if isinstance(spec, str) else (spec.get("version", "unspecified") if isinstance(spec, dict) else "unspecified")
            deps.append(
                RawDependency(
                    manifest_path=rel_path,
                    ecosystem="pypi",
                    package_name=str(pkg),
                    installed_version=str(ver).lstrip(_VER_STRIP_CHARS),
                    dependency_scope=_SCOPE_DIRECT,
                    purl=_make_purl("pypi", str(pkg).lower(), str(ver).lstrip(_VER_STRIP_CHARS)),
                )
            )
    return deps


def _parse_poetry_lock(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps
    for pkg in data.get("package") or []:
        if isinstance(pkg, dict) and pkg.get("name"):
            name = str(pkg["name"])
            ver = str(pkg.get("version") or "unspecified")
            deps.append(
                RawDependency(
                    manifest_path=rel_path,
                    ecosystem="pypi",
                    package_name=name,
                    installed_version=ver,
                    dependency_scope=_SCOPE_UNKNOWN,
                    purl=_make_purl("pypi", name.lower(), ver),
                )
            )
    return deps


def _parse_pipfile_lock(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return deps
    for section in ("default", "develop"):
        entries = data.get(section) or {}
        if not isinstance(entries, dict):
            continue
        for pkg, info in entries.items():
            ver = str((info or {}).get("version", "unspecified")).lstrip("=")
            deps.append(
                RawDependency(
                    manifest_path=rel_path,
                    ecosystem="pypi",
                    package_name=pkg,
                    installed_version=ver or "unspecified",
                    dependency_scope=_SCOPE_UNKNOWN,
                    purl=_make_purl("pypi", pkg.lower(), ver),
                )
            )
    return deps


def _parse_package_json(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return deps
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        entries = data.get(section) or {}
        if not isinstance(entries, dict):
            continue
        for pkg, ver in entries.items():
            cleaned_ver = str(ver).lstrip(_VER_STRIP_CHARS)
            deps.append(
                RawDependency(
                    manifest_path=rel_path,
                    ecosystem="npm",
                    package_name=pkg,
                    installed_version=cleaned_ver or "unspecified",
                    dependency_scope=_SCOPE_DIRECT,
                    purl=_make_purl("npm", pkg, cleaned_ver),
                )
            )
    return deps


def _parse_package_lock_json(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return deps

    packages = data.get("packages")
    if isinstance(packages, dict):
        root_meta = packages.get("") or {}
        root_direct = set((root_meta.get("dependencies") or {}).keys()) | set(
            (root_meta.get("devDependencies") or {}).keys()
        )
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            pkg_name = pkg_path.split("node_modules/")[-1]
            ver = str(meta.get("version") or "unspecified")
            scope = _SCOPE_DIRECT if pkg_name in root_direct else _SCOPE_TRANSITIVE
            deps.append(
                RawDependency(
                    manifest_path=rel_path,
                    ecosystem="npm",
                    package_name=pkg_name,
                    installed_version=ver,
                    dependency_scope=scope,
                    purl=_make_purl("npm", pkg_name, ver),
                )
            )
        return deps

    # Lockfile v1 fallback
    legacy_deps = data.get("dependencies") or {}
    if isinstance(legacy_deps, dict):
        for pkg_name, meta in legacy_deps.items():
            if isinstance(meta, dict):
                ver = str(meta.get("version") or "unspecified")
                deps.append(
                    RawDependency(
                        manifest_path=rel_path,
                        ecosystem="npm",
                        package_name=pkg_name,
                        installed_version=ver,
                        dependency_scope=_SCOPE_DIRECT,
                        purl=_make_purl("npm", pkg_name, ver),
                    )
                )
    return deps


def _parse_yarn_or_pnpm_lock(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    seen: set[tuple[str, str]] = set()
    if rel_path.lower().endswith("pnpm-lock.yaml"):
        for m in re.finditer(r"^\s*['\"]?/?(@?[^@:\s/][^@:\s]*)@([0-9][^:\s'\"]*)", text, re.MULTILINE):
            pkg, ver = m.group(1), m.group(2)
            if (pkg, ver) not in seen:
                seen.add((pkg, ver))
                deps.append(
                    RawDependency(
                        manifest_path=rel_path,
                        ecosystem="npm",
                        package_name=pkg,
                        installed_version=ver,
                        dependency_scope=_SCOPE_TRANSITIVE,
                        purl=_make_purl("npm", pkg, ver),
                    )
                )
    else:
        # yarn.lock entries
        current_pkgs: list[str] = []
        for line in text.splitlines():
            if line and not line.startswith((" ", "#")) and line.endswith(":"):
                header = line.rstrip(":").strip().strip('"').strip("'")
                pkg_part = header.split(",")[0].strip().strip('"').strip("'")
                at_idx = pkg_part.rfind("@")
                if at_idx > 0:
                    current_pkgs = [pkg_part[:at_idx]]
            elif current_pkgs and line.strip().startswith("version "):
                ver = line.strip().split("version", 1)[1].strip().strip('"').strip("'")
                pkg = current_pkgs[0]
                if (pkg, ver) not in seen:
                    seen.add((pkg, ver))
                    deps.append(
                        RawDependency(
                            manifest_path=rel_path,
                            ecosystem="npm",
                            package_name=pkg,
                            installed_version=ver,
                            dependency_scope=_SCOPE_TRANSITIVE,
                            purl=_make_purl("npm", pkg, ver),
                        )
                    )
                current_pkgs = []
    return deps


def _parse_pom_xml(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return deps
    for dep in root.iter():
        if dep.tag.endswith("dependency"):
            group_id = ""
            artifact_id = ""
            version = "unspecified"
            for child in dep:
                tag = child.tag.split("}")[-1]
                if tag == "groupId" and child.text:
                    group_id = child.text.strip()
                elif tag == "artifactId" and child.text:
                    artifact_id = child.text.strip()
                elif tag == "version" and child.text:
                    version = child.text.strip()
            if group_id and artifact_id:
                pkg = f"{group_id}:{artifact_id}"
                deps.append(
                    RawDependency(
                        manifest_path=rel_path,
                        ecosystem="maven",
                        package_name=pkg,
                        installed_version=version,
                        dependency_scope=_SCOPE_DIRECT,
                        purl=_make_purl("maven", f"{group_id}/{artifact_id}", version),
                    )
                )
    return deps


def _parse_gradle(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    for m in _GRADLE_DEP_RE.finditer(text):
        pkg, ver = m.group(1), m.group(2)
        deps.append(
            RawDependency(
                manifest_path=rel_path,
                ecosystem="maven",
                package_name=pkg,
                installed_version=ver,
                dependency_scope=_SCOPE_DIRECT,
                purl=_make_purl("maven", pkg.replace(":", "/"), ver),
            )
        )
    return deps


def _parse_go_mod_sum(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    seen: set[tuple[str, str]] = set()
    is_sum = rel_path.lower().endswith("go.sum")
    for line in text.splitlines():
        if is_sum:
            parts = line.split()
            if len(parts) >= 2:
                pkg, ver = parts[0], parts[1].split("/")[0].lstrip("v")
                if (pkg, ver) not in seen:
                    seen.add((pkg, ver))
                    deps.append(
                        RawDependency(
                            manifest_path=rel_path,
                            ecosystem="golang",
                            package_name=pkg,
                            installed_version=ver,
                            dependency_scope=_SCOPE_TRANSITIVE,
                            purl=_make_purl("golang", pkg, ver),
                        )
                    )
        else:
            m = _GO_MOD_LINE_RE.match(line)
            if m:
                pkg = m.group(1)
                ver = m.group(2).lstrip("v")
                scope = _SCOPE_TRANSITIVE if m.group(3) else _SCOPE_DIRECT
                deps.append(
                    RawDependency(
                        manifest_path=rel_path,
                        ecosystem="golang",
                        package_name=pkg,
                        installed_version=ver,
                        dependency_scope=scope,
                        purl=_make_purl("golang", pkg, ver),
                    )
                )
    return deps


def _parse_cargo(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps
    if rel_path.lower().endswith("cargo.lock"):
        for pkg in data.get("package") or []:
            if isinstance(pkg, dict) and pkg.get("name"):
                name = str(pkg["name"])
                ver = str(pkg.get("version") or "unspecified")
                deps.append(
                    RawDependency(
                        manifest_path=rel_path,
                        ecosystem="cargo",
                        package_name=name,
                        installed_version=ver,
                        dependency_scope=_SCOPE_UNKNOWN,
                        purl=_make_purl("cargo", name, ver),
                    )
                )
    else:
        for sec in ("dependencies", "dev-dependencies"):
            entries = data.get(sec) or {}
            if isinstance(entries, dict):
                for name, spec in entries.items():
                    ver = spec if isinstance(spec, str) else (spec.get("version", "unspecified") if isinstance(spec, dict) else "unspecified")
                    cleaned = str(ver).lstrip(_VER_STRIP_CHARS)
                    deps.append(
                        RawDependency(
                            manifest_path=rel_path,
                            ecosystem="cargo",
                            package_name=name,
                            installed_version=cleaned,
                            dependency_scope=_SCOPE_DIRECT,
                            purl=_make_purl("cargo", name, cleaned),
                        )
                    )
    return deps


def _parse_ruby_gems(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    if rel_path.lower().endswith("gemfile.lock"):
        in_specs = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped == "specs:":
                in_specs = True
                continue
            if in_specs and not line.startswith(" "):
                in_specs = False
            if in_specs:
                m = re.match(r"^\s{4}([A-Za-z0-9._-]+)\s+\(([^)]+)\)", line)
                if m:
                    pkg, ver = m.group(1), m.group(2)
                    deps.append(
                        RawDependency(
                            manifest_path=rel_path,
                            ecosystem="rubygems",
                            package_name=pkg,
                            installed_version=ver,
                            dependency_scope=_SCOPE_TRANSITIVE,
                            purl=_make_purl("gem", pkg, ver),
                        )
                    )
    else:
        for line in text.splitlines():
            m = _GEMFILE_RE.match(line)
            if m:
                pkg = m.group(1)
                ver = (m.group(2) or "unspecified").lstrip("~>=< ")
                deps.append(
                    RawDependency(
                        manifest_path=rel_path,
                        ecosystem="rubygems",
                        package_name=pkg,
                        installed_version=ver,
                        dependency_scope=_SCOPE_DIRECT,
                        purl=_make_purl("gem", pkg, ver),
                    )
                )
    return deps


def _parse_composer(rel_path: str, text: str) -> list[RawDependency]:
    deps: list[RawDependency] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return deps
    if rel_path.lower().endswith("composer.lock"):
        for sec in ("packages", "packages-dev"):
            for pkg in data.get(sec) or []:
                if isinstance(pkg, dict) and pkg.get("name"):
                    name = str(pkg["name"])
                    ver = str(pkg.get("version") or "unspecified").lstrip("v")
                    deps.append(
                        RawDependency(
                            manifest_path=rel_path,
                            ecosystem="composer",
                            package_name=name,
                            installed_version=ver,
                            dependency_scope=_SCOPE_TRANSITIVE,
                            license_name=(pkg.get("license") or [None])[0] if isinstance(pkg.get("license"), list) else None,
                            purl=_make_purl("composer", name, ver),
                        )
                    )
    else:
        for sec in ("require", "require-dev"):
            entries = data.get(sec) or {}
            if isinstance(entries, dict):
                for name, ver in entries.items():
                    if name == "php" or name.startswith("ext-"):
                        continue
                    cleaned = str(ver).lstrip("^~>=< v")
                    deps.append(
                        RawDependency(
                            manifest_path=rel_path,
                            ecosystem="composer",
                            package_name=name,
                            installed_version=cleaned or "unspecified",
                            dependency_scope=_SCOPE_DIRECT,
                            purl=_make_purl("composer", name, cleaned),
                        )
                    )
    return deps


_MANIFEST_PARSERS = {
    "requirements.txt": _parse_requirements_txt,
    "pyproject.toml": _parse_pyproject_toml,
    "poetry.lock": _parse_poetry_lock,
    "Pipfile.lock": _parse_pipfile_lock,
    "package.json": _parse_package_json,
    "package-lock.json": _parse_package_lock_json,
    "yarn.lock": _parse_yarn_or_pnpm_lock,
    "pnpm-lock.yaml": _parse_yarn_or_pnpm_lock,
    "pom.xml": _parse_pom_xml,
    "build.gradle": _parse_gradle,
    "go.mod": _parse_go_mod_sum,
    "go.sum": _parse_go_mod_sum,
    "Cargo.toml": _parse_cargo,
    "Cargo.lock": _parse_cargo,
    "Gemfile": _parse_ruby_gems,
    "Gemfile.lock": _parse_ruby_gems,
    "composer.json": _parse_composer,
    "composer.lock": _parse_composer,
}


def _query_osv_batch(deps: list[RawDependency]) -> tuple[dict[tuple[str, str], list[str]], str | None]:
    """Optional OSV.dev advisory lookup used only when user explicitly opts in."""
    osv_eco_map = {
        "pypi": "PyPI",
        "npm": "npm",
        "maven": "Maven",
        "golang": "Go",
        "cargo": "crates.io",
        "rubygems": "RubyGems",
        "composer": "Packagist",
    }
    queries = []
    index_map: list[tuple[str, str]] = []
    for dep in deps:
        if dep.installed_version in {"", "unspecified"} or dep.ecosystem not in osv_eco_map:
            continue
        queries.append(
            {
                "version": dep.installed_version,
                "package": {"name": dep.package_name, "ecosystem": osv_eco_map[dep.ecosystem]},
            }
        )
        index_map.append((dep.ecosystem, dep.package_name))

    if not queries:
        return {}, None

    payload = json.dumps({"queries": queries[:100]}).encode("utf-8")
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {}, f"Optional OSV advisory lookup unavailable: {exc}"

    vuln_map: dict[tuple[str, str], list[str]] = {}
    for idx, entry in enumerate(body.get("results") or []):
        vulns = entry.get("vulns") or []
        if vulns and idx < len(index_map):
            vuln_map[index_map[idx]] = [str(v.get("id")) for v in vulns if v.get("id")]
    return vuln_map, None


def generate_sbom(
    dependencies: Sequence[Any],
    project_name: str,
    sbom_format: str = "cyclonedx",
) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 or SPDX 2.3 JSON SBOM from dependency records."""
    timestamp = datetime.now(timezone.utc).isoformat()
    fmt = sbom_format.lower()

    if fmt == "spdx":
        packages = []
        for idx, dep in enumerate(dependencies, start=1):
            name = getattr(dep, "package_name", None) or dep.get("package_name")
            ver = getattr(dep, "installed_version", None) or dep.get("installed_version", "unspecified")
            purl = getattr(dep, "purl", None) or dep.get("purl")
            packages.append(
                {
                    "SPDXID": f"SPDXRef-Package-{idx}",
                    "name": name,
                    "versionInfo": ver,
                    "downloadLocation": "NOASSERTION",
                    "filesAnalyzed": False,
                    "externalRefs": (
                        [
                            {
                                "referenceCategory": "PACKAGE-MANAGER",
                                "referenceType": "purl",
                                "referenceLocator": purl,
                            }
                        ]
                        if purl
                        else []
                    ),
                }
            )
        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{project_name}-sbom",
            "documentNamespace": f"https://hexguard.local/spdx/{project_name}",
            "creationInfo": {"created": timestamp, "creators": ["Tool: HexGuard-0.1.0"]},
            "packages": packages,
        }

    components = []
    for dep in dependencies:
        name = getattr(dep, "package_name", None) or dep.get("package_name")
        ver = getattr(dep, "installed_version", None) or dep.get("installed_version", "unspecified")
        purl = getattr(dep, "purl", None) or dep.get("purl")
        scope = getattr(dep, "dependency_scope", None) or dep.get("dependency_scope", _SCOPE_DIRECT)
        components.append(
            {
                "type": "library",
                "name": name,
                "version": ver,
                "scope": "required" if scope == _SCOPE_DIRECT else "optional",
                **({"purl": purl} if purl else {}),
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": [{"vendor": "HexGuard", "name": "HexGuard SCA", "version": "0.1.0"}],
            "component": {"type": "application", "name": project_name},
        },
        "components": components,
    }


class HexGuardSCAScanner(BaseScanner):
    """Built-in multi-ecosystem manifest parser and dependency risk analyzer."""

    name = _ENGINE_NAME
    display_name = "HexGuard Manifest & SBOM Analyzer"
    engine_type = "dependency"
    is_builtin = True
    requires_network = False
    supported_languages = tuple(_MANIFEST_PARSERS.keys())

    def check_availability(self) -> ScannerStatus:
        return ScannerStatus(
            name=self.name,
            display_name=self.display_name,
            engine_type=self.engine_type,
            is_builtin=True,
            is_available=True,
            version="0.1.0",
            executable_path="builtin://hexguard-sca",
            requires_network=False,
            supported_languages=["Dependency Manifests & Lockfiles"],
            status_message=f"Built-in SCA parser covering {len(_MANIFEST_PARSERS)} manifest/lockfile formats.",
        )

    def scan(
        self,
        target_dir: Path,
        files: Sequence[DiscoveredFile],
        options: dict[str, Any] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ScannerRunResult:
        opts = options or {}
        all_deps: list[RawDependency] = []
        findings: list[RawFinding] = []
        warnings: list[str] = []

        for file_info in files:
            if cancel_event is not None and cancel_event.is_set():
                warnings.append("Dependency scan cancelled.")
                break
            if file_info.is_binary or file_info.is_oversized or file_info.error:
                continue

            lang, category, _grp = detect_file_language(file_info)
            if category != "dependency_manifest":
                continue

            parser = _MANIFEST_PARSERS.get(lang)
            if parser is None:
                continue

            try:
                text = file_info.absolute_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                warnings.append(f"Failed reading manifest {file_info.relative_path}: {exc}")
                continue

            parsed = parser(file_info.relative_path, text)
            all_deps.extend(parsed)

        # Evaluate local advisories and outdated markers
        for dep in all_deps:
            adv = evaluate_local_package(dep.ecosystem, dep.package_name, dep.installed_version)
            dep.is_vulnerable = adv["is_vulnerable"]
            dep.is_outdated = adv["is_outdated"]
            dep.fixed_version = adv["fixed_version"]
            dep.latest_version = adv["latest_version"]
            dep.severity = adv["severity"]
            dep.cve_ids = adv["cve_ids"]
            dep.advisory_summary = adv["advisory_summary"]

        # Optional OSV.dev network check only when explicitly authorized
        if opts.get("enable_network_advisory", False) and all_deps:
            osv_hits, osv_warn = _query_osv_batch(all_deps)
            if osv_warn:
                warnings.append(osv_warn)
            for dep in all_deps:
                key = (dep.ecosystem, dep.package_name)
                if key in osv_hits:
                    dep.is_vulnerable = True
                    dep.cve_ids = sorted(set(dep.cve_ids + osv_hits[key]))
                    if dep.severity == "Informational":
                        dep.severity = "High"

        # Emit unified security findings for vulnerable dependencies (outdated-only packages remain separate in Dependency table)
        for dep in all_deps:
            if dep.is_vulnerable:
                cve_str = ", ".join(dep.cve_ids) if dep.cve_ids else "Known Advisory"
                fix_hint = f" Upgrade to >= {dep.fixed_version}." if dep.fixed_version else ""
                findings.append(
                    RawFinding(
                        title=f"Vulnerable Dependency: {dep.package_name} ({dep.installed_version})",
                        category="Dependencies",
                        severity=dep.severity,
                        confidence="High",
                        language=dep.manifest_path.split("/")[-1],
                        file_path=dep.manifest_path,
                        line_start=1,
                        line_end=1,
                        code_snippet=f"{dep.package_name}=={dep.installed_version}",
                        cwe_id="CWE-1104",
                        scanner_name=self.name,
                        rule_id=f"HG-SCA-{dep.ecosystem.upper()}-001",
                        description=f"{dep.package_name} {dep.installed_version} is affected by {cve_str}. {dep.advisory_summary or ''}".strip(),
                        recommendation=f"Upgrade {dep.package_name} to a non-vulnerable release.{fix_hint}",
                    )
                )

        return ScannerRunResult(
            scanner_name=self.name,
            succeeded=True,
            findings=findings,
            dependencies=all_deps,
            warnings=warnings,
        )
