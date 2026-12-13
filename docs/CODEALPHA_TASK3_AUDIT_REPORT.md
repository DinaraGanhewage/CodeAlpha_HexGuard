# CodeAlpha Cyber Security Internship – Task 3: Secure Coding Review

**Audited Application:** `samples/vuln_demo_app` (Deliberately Vulnerable Multi-Language Web & Infrastructure Fixture)  
**Project Name in HexGuard:** `CodeAlpha Task 3 Demo Audit`  
**Scan Identifier:** `SCAN-001` (`profile: deep`, `files_scanned: 7`)  
**Generated Deliverables:**
- Executive & Technical PDF Report: [`reports/RPT-006.pdf`](../reports/RPT-006.pdf)
- Standalone HTML Audit Report: [`reports/RPT-007.html`](../reports/RPT-007.html)
- Structured JSON Audit: [`reports/RPT-003.json`](../reports/RPT-003.json)
- SARIF v2.1.0 CI/CD Output: [`reports/RPT-004.sarif.json`](../reports/RPT-004.sarif.json)
- CycloneDX 1.5 SBOM: [`reports/RPT-005.json`](../reports/RPT-005.json)

---

## 1. Scope & Methodology

This audit demonstrates both **static automated code analysis** and **human manual code review** across a safe, non-executed multi-language application (`Python`, `JavaScript`, `Dockerfile`, `Kubernetes YAML`, `Environment Config`, `requirements.txt`, and `package.json`).

### Scanner Engines Executed & Coverage
| Engine | Status | Version | Scope Executed |
| :--- | :--- | :--- | :--- |
| HexGuard Built-in SAST | Available (Offline) | `0.1.0` | Python AST + Multi-language rule matching |
| HexGuard Built-in Secrets Engine | Available (Offline) | `0.1.0` | Token, private key, DB URI, and password detection (masked) |
| HexGuard Built-in SCA | Available (Offline) | `0.1.0` | Package manifest & lockfile parsing + local CVE separation |
| HexGuard Built-in IaC & Config | Available (Offline) | `0.1.0` | Dockerfile, Kubernetes, Terraform, CloudFormation rules |
| Semgrep / Bandit / Gitleaks / Trivy / pip-audit / Checkov | Unavailable on host PATH | — | Explicitly reported as unavailable; zero fabricated results |

### Analysis Limitations
- Static pattern and AST checks identify potentially insecure code constructs; runtime exploitability must be verified against input sanitization and deployment boundary context.
- External CLI engines not installed on host `PATH` did not contribute additional rules beyond HexGuard's built-in offline engines.

---

## 2. Executive Finding Summary (`SCAN-001` + Manual Inspection)

Total recorded findings across automated scanning (`21`) and manual inspection (`2`): **23 Findings**.

| Severity | Automated Findings | Manual Findings | Total |
| :--- | :---: | :---: | :---: |
| Critical | 10 | 1 | **11** |
| High | 7 | 1 | **8** |
| Medium | 3 | 0 | **3** |
| Low | 1 | 0 | **1** |
| Informational | 0 | 0 | **0** |

---

## 3. Automated Security Findings Summary (`provenance = automated`)

1. **`backend/auth_api.py:20` — Hardcoded JWT Secret or Signing Key** (`Critical`, `CWE-321`, `HG-SEC-JWT-001`)  
   *Masked Evidence:* `JWT_SECRET = "****"`
2. **`backend/auth_api.py:21` — AWS Access Key ID Detected** (`Critical`, `CWE-798`, `HG-SEC-AWS-001`)  
   *Masked Evidence:* `AWS_KEY_DEMO = "AKIA****************"`
3. **`backend/auth_api.py:26` — Weak Cryptographic Hash Function (MD5)** (`Medium`, `CWE-328`, `HG-PY-CRYPTO-001`)  
   *Evidence:* `return hashlib.md5(password.encode("utf-8")).hexdigest()`
4. **`backend/auth_api.py:34` — Potential SQL Injection via Dynamic Query Construction** (`Critical`, `CWE-89`, `HG-PY-SQLI-001`)  
   *Evidence:* `cursor.execute(query)` with concatenated username and digest inputs
5. **`backend/auth_api.py:40` — Subprocess Invoked with `shell=True`** (`High`, `CWE-78`, `HG-PY-CMDI-002`)  
   *Evidence:* `subprocess.check_output("ping -c 1 " + hostname, shell=True)`
6. **`backend/auth_api.py:45` — Unsafe Dynamic Code Execution via `eval()`** (`High`, `CWE-94`, `HG-PY-CODEI-001`)  
   *Evidence:* `return eval(expression)`
7. **`backend/auth_api.py:50` — Unsafe Binary Deserialization (`pickle.loads`)** (`Critical`, `CWE-502`, `HG-PY-DESER-001`)
8. **`backend/auth_api.py:55` — Unsafe YAML Deserialization (`yaml.Loader`)** (`High`, `CWE-502`, `HG-PY-YAML-001`)
9. **`backend/auth_api.py:67` — Web Server Started with `debug=True`** (`High`, `CWE-489`, `HG-PY-DEBUG-002`)
10. **`backend/auth_api.py:67` — Application Bound to All Network Interfaces (`0.0.0.0`)** (`Low`, `CWE-284`, `HG-PY-BIND-001`)
11. **`env.example:2` — Database Connection URI with Embedded Credentials** (`Critical`, `CWE-259`, `HG-SEC-DBURI-001`)  
    *Masked Evidence:* `DATABASE_URL=postgres://admin:****@prod-db.internal:5432/payments`
12. **`env.example:3` — GitHub Personal Access Token Exposed** (`Critical`, `CWE-798`, `HG-SEC-GITHUB-001`)  
    *Masked Evidence:* `GITHUB_TOKEN=gh*_****`
13. **`frontend/dashboard_widget.js:8` — DOM Cross-Site Scripting via `innerHTML`** (`High`, `CWE-79`, `HG-JS-XSS-001`)
14. **`frontend/dashboard_widget.js:18` — OS Command Injection via `child_process.exec`** (`High`, `CWE-78`, `HG-JS-CMDI-001`)
15. **`frontend/dashboard_widget.js:23` — Unsafe Dynamic Code Execution (`eval`)** (`High`, `CWE-94`, `HG-JS-EVAL-001`)
16. **`infra/Dockerfile:1` & `infra/Dockerfile:11` — Missing / Overridden Non-Root `USER`** (`Medium`, `CWE-250`, `HG-CFG-DOCKER-005`, `HG-CFG-DOCKER-002`)
17. **`infra/Dockerfile:5` — Hardcoded JWT Secret or Signing Key** (`Critical`, `CWE-321`, `HG-SEC-JWT-001`)  
    *Masked Evidence:* `ENV SECRET_KEY="****"`
18. **`infra/k8s-deployment.yaml:13` — Privileged Kubernetes Container (`api`)** (`Critical`, `CWE-250`, `HG-CFG-K8S-003`)
19. **`package.json` & `requirements.txt` — Known Vulnerable Dependencies** (`Critical`, `CWE-1104`, `HG-SCA-NPM-001` / `HG-SCA-PYPI-001`)

---

## 4. Manual Code Review Findings (`provenance = manual`)

Recorded explicitly through HexGuard's 13-domain human review checklist:

1. **Missing CSRF Protection on State-Changing Flask POST Endpoints** (`High`, `CWE-352`, `A01:2021 - Broken Access Control`)  
   - **Location:** `backend/auth_api.py:17`  
   - **Technical Explanation:** Flask application has no `CSRFProtect` middleware or `SameSite` token enforcement on authentication state mutations.  
   - **Recommended Remediation:** Enable `CSRFProtect(app)` from `Flask-WTF` and enforce `SESSION_COOKIE_SAMESITE="Lax"` (or `"Strict"`) plus `SESSION_COOKIE_HTTPONLY=True` and `SESSION_COOKIE_SECURE=True`.

2. **Unchecked Path Parameter in Template Reader Allows Directory Traversal** (`Critical`, `CWE-22`, `A01:2021 - Broken Access Control`)  
   - **Location:** `backend/auth_api.py:58` (`full_path = os.path.join(base_dir, template_name)`)  
   - **Technical Explanation:** `os.path.join` discards `base_dir` if `template_name` is absolute and permits `..` traversal outside `/var/app/templates`.  
   - **Recommended Remediation:** Canonicalize with `Path(base_dir).resolve()` and reject unless `(base_resolved / template_name).resolve().is_relative_to(base_resolved)`.

---

## 5. Software Composition Analysis (Vulnerable vs. Outdated Separation)

HexGuard separates packages with **known CVEs** from **outdated-only** packages without known CVEs:

| Package | Ecosystem | Installed | Classification | Fixed Version | CVE Reference(s) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `Flask` | pypi | `1.1.2` | **Vulnerable** | `2.3.2` | `CVE-2023-30861` |
| `Jinja2` | pypi | `2.11.2` | **Vulnerable** | `3.1.4` | `CVE-2024-34064` |
| `PyYAML` | pypi | `5.3.1` | **Vulnerable** | `5.4` | `CVE-2020-14343` |
| `requests` | pypi | `2.25.0` | **Vulnerable** | `2.31.0` | `CVE-2023-32681` |
| `express` | npm | `4.17.1` | **Vulnerable** | `4.19.2` | `CVE-2024-29041` |
| `lodash` | npm | `4.17.15` | **Vulnerable** | `4.17.21` | `CVE-2021-23337`, `CVE-2020-8203` |
| `werkzeug` | pypi | `2.3.8` | Outdated Only | — | None in local advisory DB |

---

## 6. Secure Coding Recommendations & Code Comparisons

### A. SQL Injection (`backend/auth_api.py:34` — CWE-89)
**Vulnerable Code:**
```python
query = "SELECT id, role FROM users WHERE username='" + username + "' AND pw_hash='" + hash_password(password) + "'"
cursor.execute(query)
```
**Recommended Secure Code:**
```python
cursor.execute(
    "SELECT id, pw_hash, role FROM users WHERE username = ?",
    (username,),
)
```
Use bound SQL placeholders and verify password digests server-side using a constant-time check.

### B. Weak Password Hashing (`backend/auth_api.py:26` — CWE-328)
**Vulnerable Code:**
```python
return hashlib.md5(password.encode("utf-8")).hexdigest()
```
**Recommended Secure Code:**
```python
from werkzeug.security import generate_password_hash, check_password_hash

pw_hash = generate_password_hash(password, method="scrypt")
is_valid = check_password_hash(pw_hash, password)
```

### C. OS Command Injection (`backend/auth_api.py:40` — CWE-78)
**Vulnerable Code:**
```python
return subprocess.check_output("ping -c 1 " + hostname, shell=True)
```
**Recommended Secure Code:**
```python
import ipaddress

ipaddress.ip_address(hostname)  # strict input validation
return subprocess.check_output(["ping", "-c", "1", hostname], shell=False)
```

### D. Unsafe Deserialization (`backend/auth_api.py:50,55` — CWE-502)
**Vulnerable Code:**
```python
pickle.loads(blob)
yaml.load(raw_yaml, Loader=yaml.Loader)
```
**Recommended Secure Code:**
```python
import json, yaml

profile = json.loads(blob.decode("utf-8"))
settings = yaml.safe_load(raw_yaml)
```

### E. Path Traversal (`backend/auth_api.py:58` — CWE-22)
**Vulnerable Code:**
```python
full_path = os.path.join(base_dir, template_name)
```
**Recommended Secure Code:**
```python
from pathlib import Path

base = Path("/var/app/templates").resolve()
candidate = (base / template_name).resolve()
if not candidate.is_relative_to(base):
    raise ValueError("Invalid template path")
```

### F. DOM XSS & Command Execution in JS (`frontend/dashboard_widget.js:8,18` — CWE-79, CWE-78)
**Vulnerable Code:**
```javascript
container.innerHTML = "Welcome back, " + username;
exec("git log --oneline " + repoName);
```
**Recommended Secure Code:**
```javascript
const { execFile } = require("child_process");

container.textContent = `Welcome back, ${username}`;
execFile("git", ["log", "--oneline", repoName], { shell: false });
```

### G. Kubernetes & Dockerfile Least Privilege (`infra/k8s-deployment.yaml`, `infra/Dockerfile` — CWE-250)
Switch container execution to a dedicated non-root user (`USER appuser`), set `securityContext.privileged: false`, `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, and remove secrets from `ENV` directives and `.env` files.
