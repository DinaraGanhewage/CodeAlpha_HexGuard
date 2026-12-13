"""Authoritative CWE and OWASP Top 10 (2021) security taxonomy catalog."""

from __future__ import annotations

from dataclasses import dataclass

_OWASP_A01 = "A01:2021 - Broken Access Control"
_OWASP_A02 = "A02:2021 - Cryptographic Failures"
_OWASP_A03 = "A03:2021 - Injection"
_OWASP_A04 = "A04:2021 - Insecure Design"
_OWASP_A05 = "A05:2021 - Security Misconfiguration"
_OWASP_A06 = "A06:2021 - Vulnerable and Outdated Components"
_OWASP_A07 = "A07:2021 - Identification and Authentication Failures"
_OWASP_A08 = "A08:2021 - Software and Data Integrity Failures"
_OWASP_A09 = "A09:2021 - Security Logging and Monitoring Failures"
_OWASP_A10 = "A10:2021 - Server-Side Request Forgery (SSRF)"


@dataclass(frozen=True, slots=True)
class CWEEntry:
    """Metadata for a single CWE entry and its OWASP mapping."""

    cwe_id: str
    title: str
    owasp_category: str
    summary: str


CWE_CATALOG: dict[str, CWEEntry] = {
    "CWE-20": CWEEntry("CWE-20", "Improper Input Validation", _OWASP_A03, "Input is used without sufficient validation of type, length, or allowlisted values."),
    "CWE-22": CWEEntry("CWE-22", "Path Traversal", _OWASP_A01, "Unsanitized path input may allow reading or writing files outside intended directories."),
    "CWE-78": CWEEntry("CWE-78", "OS Command Injection", _OWASP_A03, "Untrusted input reaches an OS shell or command execution API without safe argument separation."),
    "CWE-79": CWEEntry("CWE-79", "Cross-Site Scripting (XSS)", _OWASP_A03, "Untrusted data is rendered into HTML/DOM contexts without contextual escaping."),
    "CWE-89": CWEEntry("CWE-89", "SQL Injection", _OWASP_A03, "Dynamic string assembly in SQL statements allows attackers to alter query logic."),
    "CWE-90": CWEEntry("CWE-90", "LDAP Injection", _OWASP_A03, "Untrusted values concatenated into LDAP filters can manipulate directory queries."),
    "CWE-94": CWEEntry("CWE-94", "Code Injection", _OWASP_A03, "Dynamic evaluation of untrusted code strings enables arbitrary code execution."),
    "CWE-119": CWEEntry("CWE-119", "Improper Restriction of Operations within Memory Buffer", _OWASP_A06, "Unsafe memory manipulation may read or write past allocated buffer bounds."),
    "CWE-120": CWEEntry("CWE-120", "Classic Buffer Overflow", _OWASP_A06, "Unbounded string or buffer copy functions can overwrite adjacent stack or heap memory."),
    "CWE-190": CWEEntry("CWE-190", "Integer Overflow or Wraparound", _OWASP_A06, "Unchecked arithmetic on sizes or offsets may wrap around and cause undersized allocations."),
    "CWE-209": CWEEntry("CWE-209", "Generation of Error Message Containing Sensitive Information", _OWASP_A05, "Detailed exceptions or stack traces exposed to clients leak internal implementation details."),
    "CWE-250": CWEEntry("CWE-250", "Execution with Unnecessary Privileges", _OWASP_A05, "Processes or containers running as root or privileged increase blast radius after compromise."),
    "CWE-259": CWEEntry("CWE-259", "Use of Hard-coded Password", _OWASP_A07, "Embedded plaintext passwords in source code or configs expose accounts to anyone reading code."),
    "CWE-284": CWEEntry("CWE-284", "Improper Access Control", _OWASP_A01, "Overly permissive network rules, IAM policies, or missing authorization checks expose resources."),
    "CWE-287": CWEEntry("CWE-287", "Improper Authentication", _OWASP_A07, "Authentication checks can be bypassed or weakened due to flawed verification logic."),
    "CWE-295": CWEEntry("CWE-295", "Improper Certificate Validation", _OWASP_A07, "Disabling TLS certificate checks exposes traffic to interception and tampering."),
    "CWE-306": CWEEntry("CWE-306", "Missing Authentication for Critical Function", _OWASP_A07, "Sensitive endpoints or operations lack explicit authentication enforcement."),
    "CWE-311": CWEEntry("CWE-311", "Missing Encryption of Sensitive Data", _OWASP_A02, "Sensitive stored data or cloud volumes lack encryption at rest."),
    "CWE-321": CWEEntry("CWE-321", "Use of Hard-coded Cryptographic Key", _OWASP_A02, "Embedded encryption or signing keys allow attackers with repository access to forge or decrypt data."),
    "CWE-327": CWEEntry("CWE-327", "Use of a Broken or Risky Cryptographic Algorithm", _OWASP_A02, "Legacy ciphers such as DES, RC4, or ECB mode fail to protect confidentiality."),
    "CWE-328": CWEEntry("CWE-328", "Use of Weak Hash", _OWASP_A02, "MD5 and SHA-1 are vulnerable to collisions and fast brute-force attacks in security contexts."),
    "CWE-330": CWEEntry("CWE-330", "Use of Insufficiently Random Values", _OWASP_A02, "Predictable PRNGs must not be used for tokens, session IDs, or cryptographic material."),
    "CWE-338": CWEEntry("CWE-338", "Use of Cryptographically Weak PRNG", _OWASP_A02, "Standard pseudo-random generators can be predicted by observing outputs."),
    "CWE-347": CWEEntry("CWE-347", "Improper Verification of Cryptographic Signature", _OWASP_A02, "Skipping JWT or signature verification permits forged claims."),
    "CWE-352": CWEEntry("CWE-352", "Cross-Site Request Forgery (CSRF)", _OWASP_A01, "State-changing web handlers lack anti-CSRF token or SameSite protection."),
    "CWE-377": CWEEntry("CWE-377", "Insecure Temporary File", _OWASP_A01, "Predictable temporary filenames create race-condition and symlink hijacking risks."),
    "CWE-416": CWEEntry("CWE-416", "Use After Free", _OWASP_A06, "Dereferencing memory after freeing it causes crashes or arbitrary code execution."),
    "CWE-434": CWEEntry("CWE-434", "Unrestricted Upload of File with Dangerous Type", _OWASP_A04, "Uploading files without type, size, and storage isolation permits web shell or payload execution."),
    "CWE-476": CWEEntry("CWE-476", "NULL Pointer Dereference", _OWASP_A06, "Dereferencing unchecked pointers from allocation or lookup functions causes crashes."),
    "CWE-489": CWEEntry("CWE-489", "Active Debug Code", _OWASP_A05, "Debug mode enabled in server configurations exposes interactive consoles and internal diagnostics."),
    "CWE-494": CWEEntry("CWE-494", "Download of Code Without Integrity Check", _OWASP_A08, "Fetching remote scripts or packages without cryptographic checksum validation risks supply-chain tampering."),
    "CWE-502": CWEEntry("CWE-502", "Deserialization of Untrusted Data", _OWASP_A08, "Unsafe deserializers instantiate arbitrary gadgets or execute code during payload loading."),
    "CWE-532": CWEEntry("CWE-532", "Insertion of Sensitive Information into Log File", _OWASP_A09, "Logging credentials, tokens, or PII leaks secrets to log aggregators."),
    "CWE-601": CWEEntry("CWE-601", "URL Redirection to Untrusted Site (Open Redirect)", _OWASP_A01, "Unvalidated redirect targets enable phishing campaigns using trusted application domains."),
    "CWE-611": CWEEntry("CWE-611", "Improper Restriction of XML External Entity Reference", _OWASP_A05, "XML parsers with external entities enabled risk local file disclosure and SSRF."),
    "CWE-614": CWEEntry("CWE-614", "Sensitive Cookie in HTTPS Session Without Secure Attribute", _OWASP_A05, "Cookies lacking Secure/HttpOnly flags risk interception or script exfiltration."),
    "CWE-643": CWEEntry("CWE-643", "XPath Injection", _OWASP_A03, "Dynamic XPath expression construction allows unauthorized XML data extraction."),
    "CWE-732": CWEEntry("CWE-732", "Incorrect Permission Assignment for Critical Resource", _OWASP_A01, "World-writable or overly permissive file/IAM permissions expose sensitive resources."),
    "CWE-798": CWEEntry("CWE-798", "Use of Hard-coded Credentials", _OWASP_A07, "Hardcoded API keys, tokens, or secrets in code compromise systems upon source disclosure."),
    "CWE-841": CWEEntry("CWE-841", "Improper Enforcement of Behavioral Workflow (Reentrancy)", _OWASP_A04, "External calls made before internal state updates risk reentrancy exploitation."),
    "CWE-918": CWEEntry("CWE-918", "Server-Side Request Forgery (SSRF)", _OWASP_A10, "Server-side HTTP requests using user-controlled URLs can probe internal network services."),
    "CWE-942": CWEEntry("CWE-942", "Permissive Cross-domain Policy with Untrusted Domains", _OWASP_A05, "Wildcard CORS policies allow untrusted origins to read sensitive responses."),
    "CWE-943": CWEEntry("CWE-943", "Improper Neutralization of Special Elements in Data Query Logic (NoSQLi)", _OWASP_A03, "Unsanitized query objects or operators in NoSQL queries permit authentication or data bypass."),
    "CWE-1004": CWEEntry("CWE-1004", "Sensitive Cookie Without HttpOnly Flag", _OWASP_A05, "Session cookies accessible via document.cookie are vulnerable to XSS theft."),
    "CWE-1104": CWEEntry("CWE-1104", "Use of Unmaintained Third Party Components", _OWASP_A06, "Known vulnerable or unsupported third-party dependencies introduce inherited risk."),
    "CWE-1336": CWEEntry("CWE-1336", "Improper Neutralization of Special Elements Used in a Template Engine (SSTI)", _OWASP_A03, "Rendering untrusted strings directly as templates allows server-side template injection."),
}

_CATEGORY_FALLBACK_OWASP: dict[str, tuple[str, str]] = {
    "Injection": ("CWE-20", _OWASP_A03),
    "Web Security": ("CWE-79", _OWASP_A03),
    "Authentication & Authorization": ("CWE-287", _OWASP_A07),
    "Secrets": ("CWE-798", _OWASP_A07),
    "Cryptography": ("CWE-327", _OWASP_A02),
    "Insecure Coding": ("CWE-502", _OWASP_A08),
    "Memory Safety": ("CWE-119", _OWASP_A06),
    "Dependencies": ("CWE-1104", _OWASP_A06),
    "Configuration & IaC": ("CWE-250", _OWASP_A05),
    "Smart Contracts": ("CWE-841", _OWASP_A04),
}


def normalize_cwe(cwe_raw: str | None) -> str | None:
    """Normalize CWE identifiers such as '89', 'cwe-89', or 'CWE-89: SQL Injection'."""
    if not cwe_raw:
        return None
    cleaned = str(cwe_raw).strip().upper()
    if cleaned.startswith("CWE-"):
        digits = "".join(ch for ch in cleaned.split(":", 1)[0][4:] if ch.isdigit())
        return f"CWE-{digits}" if digits else None
    digits = "".join(ch for ch in cleaned if ch.isdigit())
    return f"CWE-{digits}" if digits else None


def resolve_cwe_and_owasp(
    cwe_id: str | None,
    category: str,
    owasp_hint: str | None = None,
) -> tuple[str | None, str, list[str]]:
    """Return (normalized_cwe, owasp_category, reference_urls)."""
    norm_cwe = normalize_cwe(cwe_id)
    fallback_cwe, fallback_owasp = _CATEGORY_FALLBACK_OWASP.get(
        category, ("CWE-20", _OWASP_A05)
    )
    chosen_cwe = norm_cwe or fallback_cwe
    entry = CWE_CATALOG.get(chosen_cwe)

    owasp = owasp_hint or (entry.owasp_category if entry else fallback_owasp)
    refs: list[str] = []
    if chosen_cwe and chosen_cwe.startswith("CWE-"):
        num = chosen_cwe.split("-", 1)[1]
        refs.append(f"https://cwe.mitre.org/data/definitions/{num}.html")
    refs.append("https://owasp.org/Top10/")
    return chosen_cwe, owasp, refs


def list_cwe_catalog() -> list[dict[str, str]]:
    """Return sorted CWE & OWASP catalog items for Vulnerability Intelligence UI."""
    return [
        {
            "cwe_id": item.cwe_id,
            "title": item.title,
            "owasp_category": item.owasp_category,
            "summary": item.summary,
            "url": f"https://cwe.mitre.org/data/definitions/{item.cwe_id.split('-')[1]}.html",
        }
        for item in sorted(CWE_CATALOG.values(), key=lambda x: int(x.cwe_id.split("-")[1]))
    ]
