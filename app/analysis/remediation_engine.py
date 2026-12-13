"""Language-matched secure coding recommendations and Vulnerable vs. Secure examples."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RemediationAdvice:
    """Structured secure coding remediation guidance for a finding."""

    impact: str
    recommendation: str
    secure_code_example: str


_ADVICE_BY_CWE_LANG: dict[tuple[str, str], RemediationAdvice] = {
    ("CWE-89", "Python"): RemediationAdvice(
        impact="Attackers can alter SQL query logic, bypass authentication, dump sensitive tables, or modify database state.",
        recommendation="Use parameterized queries / prepared statements with bind placeholders instead of string concatenation, %-formatting, or f-strings.",
        secure_code_example=(
            'cursor.execute(\n'
            '    "SELECT id, username FROM users WHERE username = ?",\n'
            '    (username,)\n'
            ')'
        ),
    ),
    ("CWE-89", "JavaScript"): RemediationAdvice(
        impact="Attackers can inject arbitrary SQL clauses to extract, corrupt, or delete database records.",
        recommendation="Pass user parameters via bound placeholders ($1, ?) or an ORM query builder rather than template literals or '+' concatenation.",
        secure_code_example=(
            'const result = await db.query(\n'
            '  "SELECT id, username FROM users WHERE username = $1",\n'
            '  [username]\n'
            ');'
        ),
    ),
    ("CWE-89", "Java"): RemediationAdvice(
        impact="Untrusted string concatenation in JDBC queries allows full SQL syntax manipulation.",
        recommendation="Use PreparedStatement with bound parameters via setString()/setInt() instead of Statement concatenation.",
        secure_code_example=(
            'PreparedStatement ps = conn.prepareStatement(\n'
            '    "SELECT id, username FROM users WHERE username = ?"\n'
            ');\n'
            'ps.setString(1, username);\n'
            'ResultSet rs = ps.executeQuery();'
        ),
    ),
    ("CWE-89", "PHP"): RemediationAdvice(
        impact="Interpolating request data into SQL strings permits database compromise.",
        recommendation="Use PDO prepared statements with explicit parameter binding.",
        secure_code_example=(
            '$stmt = $pdo->prepare("SELECT id, username FROM users WHERE username = :username");\n'
            '$stmt->execute(["username" => $username]);\n'
            '$user = $stmt->fetch();'
        ),
    ),
    ("CWE-89", "Go"): RemediationAdvice(
        impact="Formatting SQL with fmt.Sprintf allows injected predicates or stacked queries.",
        recommendation="Pass query placeholders ($1 or ?) to db.QueryContext with separate argument parameters.",
        secure_code_example=(
            'row := db.QueryRowContext(\n'
            '    ctx,\n'
            '    "SELECT id, username FROM users WHERE username = $1",\n'
            '    username,\n'
            ')'
        ),
    ),
    ("CWE-78", "Python"): RemediationAdvice(
        impact="Injected shell metacharacters (;, |, &&, $()) can execute arbitrary OS commands under the service account.",
        recommendation="Avoid shell=True and os.system(). Pass an explicit argument list to subprocess.run(..., shell=False) and validate input against strict allowlists.",
        secure_code_example=(
            'import subprocess\n'
            'result = subprocess.run(\n'
            '    ["ping", "-c", "1", validated_host],\n'
            '    shell=False,\n'
            '    capture_output=True,\n'
            '    text=True,\n'
            '    check=True,\n'
            ')'
        ),
    ),
    ("CWE-78", "JavaScript"): RemediationAdvice(
        impact="Shell interpolation via exec() lets attackers run arbitrary system commands.",
        recommendation="Use execFile() or spawn() with shell: false and an argument array instead of exec().",
        secure_code_example=(
            'const { execFile } = require("node:child_process");\n'
            'execFile("git", ["status", "--short"], { shell: false }, (err, stdout) => {\n'
            '  // handle output safely\n'
            '});'
        ),
    ),
    ("CWE-79", "JavaScript"): RemediationAdvice(
        impact="Unsanitized DOM injection allows arbitrary JavaScript execution in users' browsers, enabling session hijacking and CSRF.",
        recommendation="Use textContent / innerText instead of innerHTML, or sanitize untrusted HTML with DOMPurify before rendering.",
        secure_code_example=(
            '// Safe plain-text assignment\n'
            'element.textContent = userInput;\n\n'
            '// Or sanitize rich HTML explicitly:\n'
            '// element.innerHTML = DOMPurify.sanitize(userHtml);'
        ),
    ),
    ("CWE-502", "Python"): RemediationAdvice(
        impact="Deserializing untrusted pickle or unsafe YAML payloads can execute arbitrary Python code during parsing.",
        recommendation="Replace pickle/yaml.load with JSON or yaml.safe_load() and validate deserialized schemas.",
        secure_code_example=(
            'import json\n'
            'import yaml\n\n'
            'data = json.loads(raw_json)\n'
            'config = yaml.safe_load(raw_yaml)'
        ),
    ),
    ("CWE-94", "Python"): RemediationAdvice(
        impact="eval() and exec() evaluate arbitrary Python expressions and risk full remote code execution.",
        recommendation="Replace eval()/exec() with ast.literal_eval() for literals, json.loads() for structured data, or an explicit dispatch table.",
        secure_code_example=(
            'import ast\n'
            'parsed_value = ast.literal_eval(user_literal)'
        ),
    ),
    ("CWE-328", "Python"): RemediationAdvice(
        impact="MD5 and SHA-1 suffer from practical collision and fast cracking attacks; passwords hashed with them can be recovered rapidly.",
        recommendation="Use Argon2id, bcrypt, or scrypt for password storage, and SHA-256 or SHA-3 for integrity verification.",
        secure_code_example=(
            'import hashlib\n'
            'from werkzeug.security import generate_password_hash\n\n'
            'pw_hash = generate_password_hash(password, method="scrypt")\n'
            'digest = hashlib.sha256(payload).hexdigest()'
        ),
    ),
    ("CWE-338", "Python"): RemediationAdvice(
        impact="Standard PRNG outputs can be predicted, allowing attackers to guess session tokens, OTPs, or reset links.",
        recommendation="Use Python's built-in secrets module for tokens, keys, and security-sensitive random values.",
        secure_code_example=(
            'import secrets\n'
            'session_token = secrets.token_urlsafe(32)'
        ),
    ),
    ("CWE-295", "Python"): RemediationAdvice(
        impact="Disabling TLS certificate checks permits trivial man-in-the-middle interception and credential theft.",
        recommendation="Keep verify=True (default) and configure trusted CA bundles via verify='/path/to/ca.pem' when using internal CAs.",
        secure_code_example=(
            'import requests\n'
            'response = requests.get("https://api.example.com/data", timeout=10, verify=True)'
        ),
    ),
    ("CWE-798", "Multi"): RemediationAdvice(
        impact="Anyone with access to source code, build logs, or repositories can extract hardcoded secrets and impersonate services.",
        recommendation="Rotate exposed credentials immediately, load secrets from environment variables or a dedicated vault/KMS, and add secret scanning to CI.",
        secure_code_example=(
            'import os\n'
            'API_KEY = os.environ["SERVICE_API_KEY"]  # Provided securely at runtime'
        ),
    ),
    ("CWE-120", "C"): RemediationAdvice(
        impact="Buffer overflows corrupt stack/heap memory and frequently enable arbitrary code execution or crashes.",
        recommendation="Replace gets/strcpy/strcat/sprintf with bounded alternatives (fgets, snprintf, strlcpy/memcpy_s) and validate lengths.",
        secure_code_example=(
            'char buf[128];\n'
            'snprintf(buf, sizeof(buf), "%s", input);'
        ),
    ),
    ("CWE-250", "Dockerfile"): RemediationAdvice(
        impact="Containers running as root or privileged grant attackers elevated capabilities upon breakout.",
        recommendation="Create a dedicated unprivileged user and switch to it with USER before running the application.",
        secure_code_example=(
            'RUN groupadd -r app && useradd -r -g app app\n'
            'USER app\n'
            'CMD ["python", "run.py"]'
        ),
    ),
    ("CWE-250", "Kubernetes"): RemediationAdvice(
        impact="Privileged pods or host namespace sharing compromise node isolation across the cluster.",
        recommendation="Enforce Pod Security Standards (restricted): set privileged: false, allowPrivilegeEscalation: false, runAsNonRoot: true, and drop ALL capabilities.",
        secure_code_example=(
            'securityContext:\n'
            '  allowPrivilegeEscalation: false\n'
            '  privileged: false\n'
            '  runAsNonRoot: true\n'
            '  capabilities:\n'
            '    drop: ["ALL"]'
        ),
    ),
    ("CWE-284", "Terraform"): RemediationAdvice(
        impact="Open 0.0.0.0/0 rules or public storage buckets expose internal services and data directly to the internet.",
        recommendation="Restrict security group CIDR blocks to known internal subnets and enforce private bucket ACLs with public access blocks.",
        secure_code_example=(
            'ingress {\n'
            '  from_port   = 443\n'
            '  to_port     = 443\n'
            '  protocol    = "tcp"\n'
            '  cidr_blocks = ["10.0.0.0/8"]\n'
            '}'
        ),
    ),
}

_DEFAULT_BY_CATEGORY: dict[str, RemediationAdvice] = {
    "Injection": RemediationAdvice(
        impact="Untrusted input interpreted as commands or queries can compromise application data or host execution.",
        recommendation="Separate untrusted data from interpreters via parameterized APIs, strict allowlists, and contextual escaping.",
        secure_code_example="# Validate input against strict allowlists and use parameterized APIs.",
    ),
    "Web Security": RemediationAdvice(
        impact="Client-facing or server-side boundary weaknesses can lead to session hijack, SSRF, or unauthorized file access.",
        recommendation="Apply contextual output encoding, strict URL/path canonicalization, CSRF tokens, and hardened HTTP/cookie headers.",
        secure_code_example="# Enforce canonical path checks, contextual escaping, and HttpOnly/Secure flags.",
    ),
    "Authentication & Authorization": RemediationAdvice(
        impact="Weak authentication, JWT flaws, or missing access checks allow privilege escalation and account takeover.",
        recommendation="Enforce strong server-side session/JWT signature verification, central authorization checks, and rate limiting.",
        secure_code_example="# Verify signatures with asymmetric or strong env-injected keys and explicit algorithm allowlists.",
    ),
    "Secrets": RemediationAdvice(
        impact="Exposed credentials allow immediate unauthorized access to databases, APIs, and cloud infrastructure.",
        recommendation="Revoke and rotate the credential immediately, purge it from git history if committed, and inject via a secrets manager.",
        secure_code_example="# Load secret from environment / vault rather than embedding literal strings in source.",
    ),
    "Cryptography": RemediationAdvice(
        impact="Weak algorithms, predictable randomness, or skipped TLS validation undermine confidentiality and integrity.",
        recommendation="Adopt modern algorithms (AES-GCM, ChaCha20-Poly1305, SHA-256+, Argon2/scrypt), CSPRNGs, and strict TLS verification.",
        secure_code_example="# Use standard high-level crypto libraries with authenticated encryption and verified TLS.",
    ),
    "Insecure Coding": RemediationAdvice(
        impact="Unsafe deserialization, debug consoles, permissive permissions, or log leaks expand attack surface.",
        recommendation="Use safe parsers, disable debug flags in production, follow least-privilege permissions, and scrub sensitive fields from logs.",
        secure_code_example="# Replace unsafe parsers with safe loaders and apply least-privilege defaults.",
    ),
    "Memory Safety": RemediationAdvice(
        impact="Memory corruption primitives risk application crashes or arbitrary code execution.",
        recommendation="Use bounds-checked APIs, validate buffer sizes prior to copying, and prefer safe abstractions.",
        secure_code_example="# Always pass explicit destination buffer sizes and check allocation/index bounds.",
    ),
    "Dependencies": RemediationAdvice(
        impact="Known CVEs in third-party packages can expose the application even when first-party code is secure.",
        recommendation="Upgrade affected dependencies to fixed versions, regenerate lockfiles, and monitor SBOM advisories continuously.",
        secure_code_example="# Pin patched dependency versions in manifest and lockfile.",
    ),
    "Configuration & IaC": RemediationAdvice(
        impact="Permissive infrastructure or container defaults increase blast radius and allow public resource exposure.",
        recommendation="Apply least privilege (non-root containers, restricted network CIDRs, encrypted storage) and validate IaC templates in CI.",
        secure_code_example="# Enforce non-root execution, encryption at rest, and scoped network/IAM rules.",
    ),
    "Smart Contracts": RemediationAdvice(
        impact="On-chain logic flaws such as tx.origin phishing or reentrancy can result in irreversible fund loss.",
        recommendation="Use msg.sender, Checks-Effects-Interactions ordering, reentrancy guards, and thorough formal verification.",
        secure_code_example="require(msg.sender == owner, 'Unauthorized'); // Never rely on tx.origin",
    ),
}


def get_remediation_advice(
    *,
    cwe_id: str | None,
    category: str,
    language: str,
) -> RemediationAdvice:
    """Return language-tailored remediation guidance and secure code comparison."""
    lang_norm = "JavaScript" if language in {"TypeScript", "JSX", "TSX"} else (
        "C" if language == "C++" else (
            "Kubernetes" if language == "Helm" else (
                "Dockerfile" if language == "Docker Compose" else (
                    "Terraform" if language == "CloudFormation" else language
                )
            )
        )
    )
    if cwe_id:
        specific = _ADVICE_BY_CWE_LANG.get((cwe_id, lang_norm))
        if specific is not None:
            return specific
        multi = _ADVICE_BY_CWE_LANG.get((cwe_id, "Multi"))
        if multi is not None:
            return multi
        # Fallback to any language entry matching the CWE if exact language not found
        for (entry_cwe, _entry_lang), adv in _ADVICE_BY_CWE_LANG.items():
            if entry_cwe == cwe_id:
                return adv

    return _DEFAULT_BY_CATEGORY.get(
        category,
        RemediationAdvice(
            impact="This issue may weaken application security posture depending on runtime context.",
            recommendation="Review affected code manually and apply least-privilege, input-validation, and secure-by-default practices.",
            secure_code_example="# Inspect manually and replace insecure pattern with validated safe API.",
        ),
    )
