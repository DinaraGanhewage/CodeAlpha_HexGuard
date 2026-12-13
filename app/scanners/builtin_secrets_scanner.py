"""Built-in HexGuard secrets and credential exposure scanner."""

from __future__ import annotations

import math
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from app.analysis.file_detector import DiscoveredFile
from app.analysis.language_detector import detect_file_language
from app.scanners.base_scanner import BaseScanner, RawFinding, ScannerRunResult, ScannerStatus
from app.security.secret_masker import mask_secret_value, mask_text

_ENGINE_NAME = "hexguard-secrets"
_CAT_SECRETS = "Secrets"

_PLACEHOLDER_MARKERS = (
    "changeme",
    "change-me",
    "change_this",
    "your_",
    "your-",
    "replace_me",
    "placeholder",
    "example",
    "dummy",
    "sample",
    "xxxx",
    "****",
    "<your",
    "${",
    "{{",
)


@dataclass(frozen=True, slots=True)
class _SecretSignature:
    rule_id: str
    title: str
    severity: str
    confidence: str
    cwe_id: str
    pattern: re.Pattern[str]
    group_index: int = 0
    check_placeholder: bool = False


_SECRET_SIGNATURES: tuple[_SecretSignature, ...] = (
    _SecretSignature(
        "HG-SEC-PRIVKEY-001",
        "Private Key Material Embedded in Source",
        "Critical",
        "High",
        "CWE-321",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    _SecretSignature(
        "HG-SEC-AWS-001",
        "AWS Access Key ID Detected",
        "Critical",
        "High",
        "CWE-798",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        group_index=1,
    ),
    _SecretSignature(
        "HG-SEC-AWS-002",
        "AWS Secret Access Key Assignment",
        "Critical",
        "High",
        "CWE-798",
        re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]([A-Za-z0-9/+=]{30,})['\"]"),
        group_index=1,
    ),
    _SecretSignature(
        "HG-SEC-GITHUB-001",
        "GitHub Personal Access Token Exposed",
        "Critical",
        "High",
        "CWE-798",
        re.compile(r"\b((?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        group_index=1,
    ),
    _SecretSignature(
        "HG-SEC-GITLAB-001",
        "GitLab Personal Access Token Exposed",
        "Critical",
        "High",
        "CWE-798",
        re.compile(r"\b(glpat-[A-Za-z0-9\-_]{18,})\b"),
        group_index=1,
    ),
    _SecretSignature(
        "HG-SEC-STRIPE-001",
        "Stripe Live API Key Exposed",
        "Critical",
        "High",
        "CWE-798",
        re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b"),
        group_index=1,
    ),
    _SecretSignature(
        "HG-SEC-GCP-001",
        "Google API Key Exposed",
        "High",
        "High",
        "CWE-798",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{25,})\b"),
        group_index=1,
    ),
    _SecretSignature(
        "HG-SEC-SLACK-001",
        "Slack Token Exposed",
        "High",
        "High",
        "CWE-798",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b"),
        group_index=1,
    ),
    _SecretSignature(
        "HG-SEC-DBURI-001",
        "Database Connection URI with Embedded Credentials",
        "Critical",
        "High",
        "CWE-259",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql|amqp)://"
            r"[^:/\s@'\"]+:([^@\s'\"]{3,})@[^\s'\"]+"
        ),
        group_index=1,
        check_placeholder=True,
    ),
    _SecretSignature(
        "HG-SEC-JWT-001",
        "Hardcoded JWT Secret or Signing Key",
        "Critical",
        "High",
        "CWE-321",
        re.compile(
            r"(?i)\b(?:jwt_secret|jwt_secret_key|token_secret|signing_key|secret_key)\b\s*[:=]\s*['\"]([^'\"]{6,})['\"]"
        ),
        group_index=1,
        check_placeholder=True,
    ),
    _SecretSignature(
        "HG-SEC-CRYPTOKEY-001",
        "Hardcoded Encryption Key Literal",
        "High",
        "High",
        "CWE-321",
        re.compile(
            r"(?i)\b(?:encryption_key|aes_key|cipher_key|master_key|private_key)\b\s*[:=]\s*['\"]([^'\"]{6,})['\"]"
        ),
        group_index=1,
        check_placeholder=True,
    ),
    _SecretSignature(
        "HG-SEC-CRED-001",
        "Hardcoded Password or API Credential",
        "High",
        "Medium",
        "CWE-798",
        re.compile(
            r"(?i)\b(?:password|passwd|db_password|admin_password|api_key|apikey|access_token|auth_token|client_secret)\b"
            r"\s*[:=]\s*['\"]([^'\"]{4,})['\"]"
        ),
        group_index=1,
        check_placeholder=True,
    ),
)

_ENV_LINE_SECRET_RE = re.compile(
    r"(?i)^\s*(?:export\s+)?([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*=\s*['\"]?([^\s#'\"]{5,})['\"]?"
)
_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"(?i)\b([a-z_][a-z0-9_]*(?:secret|token|key|auth|cred|pwd)[a-z0-9_]*)\b\s*[:=]\s*['\"]([A-Za-z0-9+/=_\-]{18,})['\"]"
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_placeholder(secret_val: str) -> bool:
    lower = secret_val.strip().lower()
    if not lower or len(lower) < 4:
        return True
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    # Pure repeated characters like "aaaaaa"
    if len(set(lower)) <= 2:
        return True
    return False


class HexGuardSecretsScanner(BaseScanner):
    """Built-in signature and entropy secrets scanner with automatic redaction."""

    name = _ENGINE_NAME
    display_name = "HexGuard Built-in Secrets Engine"
    engine_type = "secrets"
    is_builtin = True
    requires_network = False
    supported_languages = ("All Text & Config Files",)

    def check_availability(self) -> ScannerStatus:
        return ScannerStatus(
            name=self.name,
            display_name=self.display_name,
            engine_type=self.engine_type,
            is_builtin=True,
            is_available=True,
            version="0.1.0",
            executable_path="builtin://hexguard-secrets",
            requires_network=False,
            supported_languages=list(self.supported_languages),
            status_message="Built-in signature and entropy secrets analyzer ready.",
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
                warnings.append("Secrets scan cancelled.")
                break
            if file_info.is_binary or file_info.is_oversized or file_info.error:
                continue

            language, _cat, _grp = detect_file_language(file_info)
            try:
                content = file_info.absolute_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                warnings.append(f"Failed reading {file_info.relative_path}: {exc}")
                continue

            findings.extend(
                self._scan_file_text(
                    file_info.relative_path,
                    language,
                    content,
                    disabled_rules=disabled_rules,
                )
            )

        return ScannerRunResult(
            scanner_name=self.name,
            succeeded=True,
            findings=findings,
            warnings=warnings,
        )

    def _scan_file_text(
        self,
        rel_path: str,
        language: str,
        content: str,
        *,
        disabled_rules: set[str],
    ) -> list[RawFinding]:
        results: list[RawFinding] = []
        lines = content.splitlines()
        is_env_file = language == "Environment" or Path(rel_path).name.lower().startswith(".env")

        for line_no, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue

            matched_on_line = False
            for sig in _SECRET_SIGNATURES:
                if sig.rule_id in disabled_rules:
                    continue
                match = sig.pattern.search(raw_line)
                if not match:
                    continue
                extracted = match.group(sig.group_index) if sig.group_index else match.group(0)
                if sig.check_placeholder and _is_placeholder(extracted):
                    continue

                masked_val = mask_secret_value(extracted)
                safe_snippet = mask_text(raw_line.rstrip("\r\n"))
                if extracted and extracted in safe_snippet:
                    safe_snippet = safe_snippet.replace(extracted, masked_val)

                results.append(
                    RawFinding(
                        title=sig.title,
                        category=_CAT_SECRETS,
                        severity=sig.severity,
                        confidence=sig.confidence,
                        language=language,
                        file_path=rel_path,
                        line_start=line_no,
                        line_end=line_no,
                        code_snippet=safe_snippet,
                        cwe_id=sig.cwe_id,
                        scanner_name=self.name,
                        rule_id=sig.rule_id,
                        is_secret=True,
                        description=f"{sig.title}. Secret value masked ({masked_val}) to prevent exposure.",
                    )
                )
                matched_on_line = True
                break

            if matched_on_line:
                continue

            # Check unquoted .env assignments
            if is_env_file and "HG-SEC-ENV-001" not in disabled_rules and not stripped.startswith("#"):
                env_match = _ENV_LINE_SECRET_RE.match(raw_line)
                if env_match and not _is_placeholder(env_match.group(2)):
                    key_name, raw_val = env_match.group(1), env_match.group(2)
                    masked_val = mask_secret_value(raw_val)
                    results.append(
                        RawFinding(
                            title=f"Sensitive Credential in Environment File ({key_name})",
                            category=_CAT_SECRETS,
                            severity="High",
                            confidence="High",
                            language=language,
                            file_path=rel_path,
                            line_start=line_no,
                            line_end=line_no,
                            code_snippet=f"{key_name}={masked_val}",
                            cwe_id="CWE-798",
                            scanner_name=self.name,
                            rule_id="HG-SEC-ENV-001",
                            is_secret=True,
                            is_config_issue=True,
                            description=f"Environment file defines sensitive key '{key_name}' (masked: {masked_val}). Ensure .env files with real secrets are excluded from VCS.",
                        )
                    )
                    continue

            # High-entropy string heuristic on sensitive variable names
            if "HG-SEC-ENTROPY-001" not in disabled_rules:
                ent_match = _HIGH_ENTROPY_ASSIGN_RE.search(raw_line)
                if ent_match:
                    var_name, candidate = ent_match.group(1), ent_match.group(2)
                    if not _is_placeholder(candidate) and _shannon_entropy(candidate) >= 3.6:
                        masked_val = mask_secret_value(candidate)
                        safe_snippet = raw_line.rstrip("\r\n").replace(candidate, masked_val)
                        results.append(
                            RawFinding(
                                title=f"High-Entropy Credential Candidate ({var_name})",
                                category=_CAT_SECRETS,
                                severity="Medium",
                                confidence="Medium",
                                language=language,
                                file_path=rel_path,
                                line_start=line_no,
                                line_end=line_no,
                                code_snippet=mask_text(safe_snippet),
                                cwe_id="CWE-798",
                                scanner_name=self.name,
                                rule_id="HG-SEC-ENTROPY-001",
                                is_secret=True,
                                description=f"High-entropy literal assigned to '{var_name}' (masked: {masked_val}). Rotate and inject via a secrets manager if sensitive.",
                            )
                        )

        return results
