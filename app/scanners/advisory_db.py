"""Local offline vulnerability & outdated-version advisory catalog for SCA."""

from __future__ import annotations

from dataclasses import dataclass
from packaging.version import InvalidVersion, Version


@dataclass(frozen=True, slots=True)
class LocalAdvisory:
    """Offline package vulnerability and latest-version metadata."""

    ecosystem: str
    package_name: str
    affected_below: str
    fixed_version: str
    latest_version: str
    severity: str
    cve_ids: tuple[str, ...]
    summary: str


# Well-known historical vulnerabilities and baseline current versions for offline SCA testing & demos.
# Note: Real-time CVE databases require Trivy, pip-audit, or opt-in OSV advisory queries.
LOCAL_ADVISORIES: tuple[LocalAdvisory, ...] = (
    LocalAdvisory("pypi", "flask", "2.3.2", "2.3.2", "3.1.3", "Medium", ("CVE-2023-30861",), "Possible disclosure of permanent session cookie due to missing Vary: Cookie header."),
    LocalAdvisory("pypi", "django", "4.2.11", "4.2.11", "5.1.6", "High", ("CVE-2024-27351",), "Potential regular expression denial-of-service in Truncator."),
    LocalAdvisory("pypi", "pyyaml", "5.4", "5.4", "6.0.2", "Critical", ("CVE-2020-14343",), "Arbitrary code execution via FullLoader/yaml.load on untrusted input."),
    LocalAdvisory("pypi", "requests", "2.31.0", "2.31.0", "2.32.3", "Medium", ("CVE-2023-32681",), "Unintended leak of Proxy-Authorization header on HTTP redirects."),
    LocalAdvisory("pypi", "urllib3", "2.0.7", "2.0.7", "2.3.0", "Medium", ("CVE-2023-45803",), "Request body not stripped after redirect from 303/302/301."),
    LocalAdvisory("pypi", "jinja2", "3.1.4", "3.1.4", "3.1.6", "Medium", ("CVE-2024-34064",), "HTML attribute injection in xmlattr filter when keys contain spaces."),
    LocalAdvisory("pypi", "pillow", "10.3.0", "10.3.0", "11.1.0", "High", ("CVE-2024-28219",), "Buffer overflow in _imagingcms.c."),
    LocalAdvisory("pypi", "cryptography", "42.0.4", "42.0.4", "44.0.1", "High", ("CVE-2024-26130",), "NULL pointer dereference in pkcs12.serialize_key_and_certificates."),
    LocalAdvisory("npm", "lodash", "4.17.21", "4.17.21", "4.17.21", "Critical", ("CVE-2021-23337", "CVE-2020-8203"), "Command injection via template and prototype pollution."),
    LocalAdvisory("npm", "express", "4.19.2", "4.19.2", "4.21.2", "Medium", ("CVE-2024-29041",), "Open redirect vulnerability in express response.redirect."),
    LocalAdvisory("npm", "axios", "1.6.0", "1.6.0", "1.7.9", "High", ("CVE-2023-45857",), "Cross-Site Request Forgery token exposure in Axios."),
    LocalAdvisory("npm", "jsonwebtoken", "9.0.0", "9.0.0", "9.0.2", "High", ("CVE-2022-23529",), "Insecure key retrieval allowing arbitrary code/forged verification."),
    LocalAdvisory("npm", "minimist", "1.2.6", "1.2.6", "1.2.8", "Critical", ("CVE-2021-44906",), "Prototype pollution in argument parsing."),
    LocalAdvisory("maven", "org.apache.logging.log4j:log4j-core", "2.17.1", "2.17.1", "2.24.3", "Critical", ("CVE-2021-44228", "CVE-2021-45046"), "Log4Shell JNDI remote code execution."),
    LocalAdvisory("maven", "com.fasterxml.jackson.core:jackson-databind", "2.14.0", "2.14.0", "2.18.2", "High", ("CVE-2022-42003",), "Deserialization resource exhaustion in deep wrapper arrays."),
    LocalAdvisory("golang", "golang.org/x/crypto", "0.17.0", "0.17.0", "0.33.0", "High", ("CVE-2023-48795",), "Terrapin SSH prefix truncation weakness."),
    LocalAdvisory("composer", "symfony/http-foundation", "6.4.4", "6.4.4", "7.2.3", "Medium", ("CVE-2024-25118",), "HTTP header handling weakness."),
)

# Baseline latest stable versions for outdated-only distinction (packages with NO CVE triggered)
BASELINE_LATEST_VERSIONS: dict[tuple[str, str], str] = {
    ("pypi", "click"): "8.1.8",
    ("pypi", "sqlalchemy"): "2.0.38",
    ("pypi", "pytest"): "8.3.5",
    ("pypi", "werkzeug"): "3.1.3",
    ("npm", "react"): "19.0.0",
    ("npm", "typescript"): "5.8.2",
    ("npm", "helmet"): "8.0.0",
}


def _safe_version(raw: str | None) -> Version | None:
    if not raw:
        return None
    cleaned = str(raw).strip().lstrip("v^~>=<! ").split(",")[0].strip()
    if not cleaned or cleaned in {"*", "latest", "unspecified"}:
        return None
    try:
        return Version(cleaned)
    except InvalidVersion:
        return None


def evaluate_local_package(
    ecosystem: str,
    package_name: str,
    installed_version: str,
) -> dict:
    """Evaluate a package against local offline advisories and outdated baselines.

    Strictly separates vulnerable status (known CVE) from outdated status.
    """
    eco = ecosystem.lower()
    pkg = package_name.lower()
    inst_ver = _safe_version(installed_version)

    for adv in LOCAL_ADVISORIES:
        if adv.ecosystem == eco and adv.package_name == pkg:
            vuln_limit = _safe_version(adv.affected_below)
            latest_ver = _safe_version(adv.latest_version)
            is_vuln = bool(inst_ver is not None and vuln_limit is not None and inst_ver < vuln_limit)
            is_outdated = bool(inst_ver is not None and latest_ver is not None and inst_ver < latest_ver)
            if is_vuln:
                return {
                    "is_vulnerable": True,
                    "is_outdated": True,
                    "fixed_version": adv.fixed_version,
                    "latest_version": adv.latest_version,
                    "severity": adv.severity,
                    "cve_ids": list(adv.cve_ids),
                    "advisory_summary": adv.summary,
                }
            if is_outdated:
                return {
                    "is_vulnerable": False,
                    "is_outdated": True,
                    "fixed_version": None,
                    "latest_version": adv.latest_version,
                    "severity": "Informational",
                    "cve_ids": [],
                    "advisory_summary": None,
                }

    baseline_latest = BASELINE_LATEST_VERSIONS.get((eco, pkg))
    if baseline_latest and inst_ver is not None:
        base_ver = _safe_version(baseline_latest)
        if base_ver is not None and inst_ver < base_ver:
            return {
                "is_vulnerable": False,
                "is_outdated": True,
                "fixed_version": None,
                "latest_version": baseline_latest,
                "severity": "Informational",
                "cve_ids": [],
                "advisory_summary": None,
            }

    return {
        "is_vulnerable": False,
        "is_outdated": False,
        "fixed_version": None,
        "latest_version": None,
        "severity": "Informational",
        "cve_ids": [],
        "advisory_summary": None,
    }
