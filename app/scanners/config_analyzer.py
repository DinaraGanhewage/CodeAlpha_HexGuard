"""Built-in HexGuard Infrastructure-as-Code & configuration security analyzer."""

from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Any, Sequence

import yaml

from app.analysis.file_detector import DiscoveredFile
from app.analysis.language_detector import detect_file_language
from app.scanners.base_scanner import BaseScanner, RawFinding, ScannerRunResult, ScannerStatus

_ENGINE_NAME = "hexguard-config"
_CAT_CONFIG = "Configuration & IaC"
_LANG_DOCKER_COMPOSE = "Docker Compose"
_LANG_WEB_SERVER_CONFIG = "Web Server Config"


def _cfg_finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    language: str,
    file_path: str,
    line_no: int,
    snippet: str,
    cwe_id: str,
    description: str,
    recommendation: str,
) -> RawFinding:
    return RawFinding(
        title=title,
        category=_CAT_CONFIG,
        severity=severity,
        confidence="High",
        language=language,
        file_path=file_path,
        line_start=line_no,
        line_end=line_no,
        code_snippet=snippet,
        cwe_id=cwe_id,
        scanner_name=_ENGINE_NAME,
        rule_id=rule_id,
        is_config_issue=True,
        description=description,
        recommendation=recommendation,
    )


def _find_line(lines: list[str], needle: str) -> int:
    low_needle = needle.lower()
    for idx, line in enumerate(lines, start=1):
        if low_needle in line.lower():
            return idx
    return 1


def _analyze_dockerfile(rel_path: str, text: str) -> list[RawFinding]:
    findings: list[RawFinding] = []
    lines = text.splitlines()
    has_non_root_user = False

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()

        if upper.startswith("FROM ") and (":LATEST" in upper or ":" not in stripped.split()[1]):
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-DOCKER-001",
                    title="Dockerfile Base Image Uses Unpinned or :latest Tag",
                    severity="Low",
                    language="Dockerfile",
                    file_path=rel_path,
                    line_no=idx,
                    snippet=stripped,
                    cwe_id="CWE-1104",
                    description="Unpinned or :latest base images reduce build reproducibility and can pull unexpected changes.",
                    recommendation="Pin base images to an explicit version tag and SHA-256 digest.",
                )
            )
        elif re.match(r"^USER\s+(?!root\b|0\b)\S+", stripped, re.IGNORECASE):
            has_non_root_user = True
        elif re.match(r"^USER\s+(?:root|0)\b", stripped, re.IGNORECASE):
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-DOCKER-002",
                    title="Container Explicitly Configured to Run as Root",
                    severity="Medium",
                    language="Dockerfile",
                    file_path=rel_path,
                    line_no=idx,
                    snippet=stripped,
                    cwe_id="CWE-250",
                    description="Running container processes as root expands blast radius upon container breakout.",
                    recommendation="Create and switch to a dedicated non-privileged user via USER.",
                )
            )
        elif upper.startswith("ADD ") and ("HTTP://" in upper or "HTTPS://" in upper):
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-DOCKER-003",
                    title="Dockerfile Uses ADD with Remote URL",
                    severity="Medium",
                    language="Dockerfile",
                    file_path=rel_path,
                    line_no=idx,
                    snippet=stripped,
                    cwe_id="CWE-494",
                    description="ADD fetching remote URLs lacks integrity verification; prefer curl/wget with checksum verification and COPY.",
                    recommendation="Download artifacts via curl/wget, verify SHA-256 checksums, and extract safely.",
                )
            )
        elif "chmod 777" in stripped or "chmod a+rwx" in stripped:
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-DOCKER-004",
                    title="World-Writable Permissions (777) Set in Dockerfile",
                    severity="Medium",
                    language="Dockerfile",
                    file_path=rel_path,
                    line_no=idx,
                    snippet=stripped,
                    cwe_id="CWE-732",
                    description="chmod 777 grants write access to all users inside the container.",
                    recommendation="Apply least-privilege permissions such as 750 or 640.",
                )
            )

    if any(l.strip().upper().startswith("FROM ") for l in lines) and not has_non_root_user:
        findings.append(
            _cfg_finding(
                rule_id="HG-CFG-DOCKER-005",
                title="Dockerfile Missing Non-Root USER Instruction",
                severity="Medium",
                language="Dockerfile",
                file_path=rel_path,
                line_no=1,
                snippet=lines[0].strip() if lines else "FROM ...",
                cwe_id="CWE-250",
                description="Without a non-root USER instruction, containers default to UID 0 (root).",
                recommendation="Add `RUN useradd -r appuser && USER appuser` before ENTRYPOINT/CMD.",
            )
        )
    return findings


def _analyze_compose(rel_path: str, text: str) -> list[RawFinding]:
    findings: list[RawFinding] = []
    lines = text.splitlines()
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return findings
    if not isinstance(doc, dict):
        return findings

    services = doc.get("services") or {}
    if not isinstance(services, dict):
        return findings

    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        if svc.get("privileged") is True:
            ln = _find_line(lines, "privileged")
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-COMPOSE-001",
                    title=f"Privileged Container Enabled in Docker Compose ({svc_name})",
                    severity="Critical",
                    language=_LANG_DOCKER_COMPOSE,
                    file_path=rel_path,
                    line_no=ln,
                    snippet=lines[ln - 1].strip() if ln <= len(lines) else "privileged: true",
                    cwe_id="CWE-250",
                    description="Privileged containers share full host kernel capabilities and effectively grant host root access.",
                    recommendation="Remove `privileged: true` and grant only minimal Linux capabilities if required.",
                )
            )
        if svc.get("network_mode") == "host" or svc.get("pid") == "host":
            ln = _find_line(lines, "network_mode" if svc.get("network_mode") == "host" else "pid")
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-COMPOSE-002",
                    title=f"Host Namespace Sharing Enabled ({svc_name})",
                    severity="High",
                    language=_LANG_DOCKER_COMPOSE,
                    file_path=rel_path,
                    line_no=ln,
                    snippet=lines[ln - 1].strip() if ln <= len(lines) else "network_mode: host",
                    cwe_id="CWE-250",
                    description="Sharing host network or PID namespaces weakens container isolation.",
                    recommendation="Use isolated bridge networks and default PID namespaces.",
                )
            )
        volumes = svc.get("volumes") or []
        if any("/var/run/docker.sock" in str(v) for v in volumes):
            ln = _find_line(lines, "docker.sock")
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-COMPOSE-003",
                    title=f"Docker Socket Mounted into Container ({svc_name})",
                    severity="Critical",
                    language=_LANG_DOCKER_COMPOSE,
                    file_path=rel_path,
                    line_no=ln,
                    snippet=lines[ln - 1].strip() if ln <= len(lines) else "/var/run/docker.sock",
                    cwe_id="CWE-250",
                    description="Mounting the Docker daemon socket grants the container full control over the host Docker engine.",
                    recommendation="Avoid mounting /var/run/docker.sock or isolate behind a strictly scoped proxy.",
                )
            )
    return findings


def _analyze_k8s(rel_path: str, language: str, text: str) -> list[RawFinding]:
    findings: list[RawFinding] = []
    lines = text.splitlines()
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return findings

    for doc in docs:
        if not isinstance(doc, dict):
            continue
        kind = str(doc.get("kind") or "")
        spec = doc.get("spec") or {}
        if not isinstance(spec, dict):
            continue

        # Extract PodSpec from Deployment/StatefulSet/DaemonSet/Job or Pod
        pod_spec = (spec.get("template") or {}).get("spec") if "template" in spec else spec
        if isinstance(pod_spec, dict):
            if pod_spec.get("hostNetwork") is True or pod_spec.get("hostPID") is True:
                ln = _find_line(lines, "hostNetwork" if pod_spec.get("hostNetwork") else "hostPID")
                findings.append(
                    _cfg_finding(
                        rule_id="HG-CFG-K8S-001",
                        title=f"Kubernetes {kind} Uses Host Network/PID Namespace",
                        severity="High",
                        language=language,
                        file_path=rel_path,
                        line_no=ln,
                        snippet=lines[ln - 1].strip() if ln <= len(lines) else "hostNetwork: true",
                        cwe_id="CWE-250",
                        description="Pods sharing hostNetwork or hostPID bypass Kubernetes network/process isolation.",
                        recommendation="Set hostNetwork: false and hostPID: false.",
                    )
                )
            for vol in pod_spec.get("volumes") or []:
                if isinstance(vol, dict) and "hostPath" in vol:
                    ln = _find_line(lines, "hostPath")
                    findings.append(
                        _cfg_finding(
                            rule_id="HG-CFG-K8S-002",
                            title="Kubernetes Pod Mounts Host Filesystem via hostPath",
                            severity="High",
                            language=language,
                            file_path=rel_path,
                            line_no=ln,
                            snippet=lines[ln - 1].strip() if ln <= len(lines) else "hostPath:",
                            cwe_id="CWE-250",
                            description="hostPath mounts expose underlying node directories to containers.",
                            recommendation="Use PersistentVolumeClaims or ephemeral emptyDir volumes instead of hostPath.",
                        )
                    )
            containers = (pod_spec.get("containers") or []) + (pod_spec.get("initContainers") or [])
            for ctr in containers:
                if not isinstance(ctr, dict):
                    continue
                sec_ctx = ctr.get("securityContext") or {}
                if isinstance(sec_ctx, dict):
                    if sec_ctx.get("privileged") is True:
                        ln = _find_line(lines, "privileged")
                        findings.append(
                            _cfg_finding(
                                rule_id="HG-CFG-K8S-003",
                                title=f"Privileged Kubernetes Container ({ctr.get('name', 'container')})",
                                severity="Critical",
                                language=language,
                                file_path=rel_path,
                                line_no=ln,
                                snippet=lines[ln - 1].strip() if ln <= len(lines) else "privileged: true",
                                cwe_id="CWE-250",
                                description="Privileged Kubernetes containers disable Linux isolation boundaries.",
                                recommendation="Set securityContext.privileged: false and drop unnecessary capabilities.",
                            )
                        )
                    if sec_ctx.get("allowPrivilegeEscalation") is True:
                        ln = _find_line(lines, "allowPrivilegeEscalation")
                        findings.append(
                            _cfg_finding(
                                rule_id="HG-CFG-K8S-004",
                                title="Container Allows Privilege Escalation",
                                severity="High",
                                language=language,
                                file_path=rel_path,
                                line_no=ln,
                                snippet=lines[ln - 1].strip() if ln <= len(lines) else "allowPrivilegeEscalation: true",
                                cwe_id="CWE-250",
                                description="allowPrivilegeEscalation: true permits processes to gain more privileges than parent processes.",
                                recommendation="Explicitly configure `allowPrivilegeEscalation: false`.",
                            )
                        )
                    if sec_ctx.get("runAsNonRoot") is False or sec_ctx.get("runAsUser") == 0:
                        ln = _find_line(lines, "runAs")
                        findings.append(
                            _cfg_finding(
                                rule_id="HG-CFG-K8S-005",
                                title="Kubernetes Container Runs as Root User",
                                severity="Medium",
                                language=language,
                                file_path=rel_path,
                                line_no=ln,
                                snippet=lines[ln - 1].strip() if ln <= len(lines) else "runAsNonRoot: false",
                                cwe_id="CWE-250",
                                description="Running containers as UID 0 increases impact of application compromise.",
                                recommendation="Set `runAsNonRoot: true` and specify a non-zero `runAsUser`.",
                            )
                        )

        # RBAC wildcard checks
        if kind in {"Role", "ClusterRole"}:
            for rule in doc.get("rules") or []:
                if isinstance(rule, dict) and (
                    "*" in (rule.get("verbs") or []) or "*" in (rule.get("resources") or [])
                ):
                    ln = _find_line(lines, "*")
                    findings.append(
                        _cfg_finding(
                            rule_id="HG-CFG-K8S-006",
                            title=f"Excessive Wildcard Permissions in {kind}",
                            severity="High",
                            language=language,
                            file_path=rel_path,
                            line_no=ln,
                            snippet=lines[ln - 1].strip() if ln <= len(lines) else "verbs: ['*']",
                            cwe_id="CWE-284",
                            description="Granting wildcard (*) verbs or resources violates least privilege.",
                            recommendation="Enumerate only the specific Kubernetes resources and verbs required.",
                        )
                    )
    return findings


def _analyze_iac_text(rel_path: str, language: str, text: str) -> list[RawFinding]:
    findings: list[RawFinding] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "0.0.0.0/0" in stripped:
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-IAC-001",
                    title="Publicly Exposed Network CIDR (0.0.0.0/0)",
                    severity="High",
                    language=language,
                    file_path=rel_path,
                    line_no=idx,
                    snippet=stripped,
                    cwe_id="CWE-284",
                    description="Allowing ingress from 0.0.0.0/0 exposes cloud ports or services to the entire internet.",
                    recommendation="Restrict CIDR ranges to trusted corporate/bastion IP blocks.",
                )
            )
        elif re.search(r"acl\s*=\s*[\"']public-read(?:-write)?[\"']", stripped, re.IGNORECASE):
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-IAC-002",
                    title="Public Cloud Storage Bucket ACL",
                    severity="Critical",
                    language=language,
                    file_path=rel_path,
                    line_no=idx,
                    snippet=stripped,
                    cwe_id="CWE-284",
                    description="Public bucket ACLs expose stored objects to unauthenticated internet access.",
                    recommendation="Set ACL to `private` and enforce public access blocks.",
                )
            )
        elif re.search(r"(?:storage_encrypted|encrypted|StorageEncrypted)\s*[:=]\s*false", stripped, re.IGNORECASE):
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-IAC-003",
                    title="Encryption at Rest Disabled in IaC Resource",
                    severity="High",
                    language=language,
                    file_path=rel_path,
                    line_no=idx,
                    snippet=stripped,
                    cwe_id="CWE-311",
                    description="Disabling storage encryption exposes persisted volumes or databases if snapshots or media leak.",
                    recommendation="Enable encryption at rest (`encrypted = true` / `storage_encrypted = true`).",
                )
            )
        elif re.search(r"[\"']Action[\"']\s*[:=]\s*[\"']\*[\"']", stripped):
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-IAC-004",
                    title="Wildcard IAM Policy Action (*)",
                    severity="High",
                    language=language,
                    file_path=rel_path,
                    line_no=idx,
                    snippet=stripped,
                    cwe_id="CWE-732",
                    description="Wildcard IAM actions grant administrative control over cloud services.",
                    recommendation="Scope IAM statements to explicit least-privilege actions and resource ARNs.",
                )
            )
    return findings


def _analyze_web_or_env(rel_path: str, language: str, text: str) -> list[RawFinding]:
    findings: list[RawFinding] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if language == _LANG_WEB_SERVER_CONFIG:
            if re.search(r"\bautoindex\s+on\b|Options\s+[^\n]*Indexes", stripped, re.IGNORECASE):
                findings.append(
                    _cfg_finding(
                        rule_id="HG-CFG-WEB-001",
                        title="Web Server Directory Listing Enabled",
                        severity="Medium",
                        language=language,
                        file_path=rel_path,
                        line_no=idx,
                        snippet=stripped,
                        cwe_id="CWE-284",
                        description="Directory indexing exposes internal file structures to visitors.",
                        recommendation="Disable directory listing (`autoindex off;` / `Options -Indexes`).",
                    )
                )
            elif re.search(r"\b(?:SSLv3|TLSv1(?:\.0)?|TLSv1\.1)\b", stripped):
                findings.append(
                    _cfg_finding(
                        rule_id="HG-CFG-WEB-002",
                        title="Deprecated Weak SSL/TLS Protocol Enabled",
                        severity="High",
                        language=language,
                        file_path=rel_path,
                        line_no=idx,
                        snippet=stripped,
                        cwe_id="CWE-327",
                        description="Legacy SSLv3/TLS 1.0/1.1 protocols have known cryptographic weaknesses.",
                        recommendation="Allow only TLSv1.2 and TLSv1.3.",
                    )
                )
        elif language == "Environment" and re.match(r"^(?:FLASK_)?(?:APP_)?DEBUG\s*=\s*(?:true|1|yes)\b", stripped, re.IGNORECASE):
            findings.append(
                _cfg_finding(
                    rule_id="HG-CFG-ENV-001",
                    title="Debug Mode Enabled in Environment Configuration",
                    severity="Medium",
                    language=language,
                    file_path=rel_path,
                    line_no=idx,
                    snippet=stripped,
                    cwe_id="CWE-489",
                    description="Leaving DEBUG enabled in environment configs risks exposing stack traces in deployed environments.",
                    recommendation="Set DEBUG=false for staging and production environments.",
                )
            )
    return findings


class HexGuardConfigScanner(BaseScanner):
    """Built-in structural configuration and Infrastructure-as-Code analyzer."""

    name = _ENGINE_NAME
    display_name = "HexGuard IaC & Config Analyzer"
    engine_type = "config"
    is_builtin = True
    requires_network = False
    supported_languages = (
        "Dockerfile",
        _LANG_DOCKER_COMPOSE,
        "Kubernetes",
        "Terraform",
        "CloudFormation",
        "Helm",
        "YAML",
        "JSON",
        "Environment",
        _LANG_WEB_SERVER_CONFIG,
    )

    def check_availability(self) -> ScannerStatus:
        return ScannerStatus(
            name=self.name,
            display_name=self.display_name,
            engine_type=self.engine_type,
            is_builtin=True,
            is_available=True,
            version="0.1.0",
            executable_path="builtin://hexguard-config",
            requires_network=False,
            supported_languages=list(self.supported_languages),
            status_message="Built-in Dockerfile, Compose, Kubernetes, Terraform, CloudFormation, and web config analyzer ready.",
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
        findings: list[RawFinding] = []
        warnings: list[str] = []

        for file_info in files:
            if cancel_event is not None and cancel_event.is_set():
                warnings.append("Configuration scan cancelled.")
                break
            if file_info.is_binary or file_info.is_oversized or file_info.error:
                continue

            language, category, _grp = detect_file_language(file_info)
            if category != "config":
                continue

            try:
                text = file_info.absolute_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                warnings.append(f"Failed reading config {file_info.relative_path}: {exc}")
                continue

            file_findings: list[RawFinding] = []
            if language == "Dockerfile":
                file_findings = _analyze_dockerfile(file_info.relative_path, text)
            elif language == _LANG_DOCKER_COMPOSE:
                file_findings = _analyze_compose(file_info.relative_path, text)
            elif language in {"Kubernetes", "Helm"}:
                file_findings = _analyze_k8s(file_info.relative_path, language, text)
            elif language in {"Terraform", "CloudFormation"}:
                file_findings = _analyze_iac_text(file_info.relative_path, language, text)
            elif language in {_LANG_WEB_SERVER_CONFIG, "Environment"}:
                file_findings = _analyze_web_or_env(file_info.relative_path, language, text)

            findings.extend(f for f in file_findings if f.rule_id not in disabled_rules)

        return ScannerRunResult(
            scanner_name=self.name,
            succeeded=True,
            findings=findings,
            warnings=warnings,
        )
