<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/Flask-3.1-000000?style=for-the-badge&logo=flask&logoColor=white" alt="Flask">
  <img src="https://img.shields.io/badge/SQLAlchemy-2.0+-D71F00?style=for-the-badge&logo=sqlalchemy&logoColor=white" alt="SQLAlchemy">
  <img src="https://img.shields.io/badge/Typer-CLI-009688?style=for-the-badge" alt="Typer CLI">
  <img src="https://img.shields.io/badge/Status-Complete-brightgreen?style=for-the-badge" alt="Status Complete">
</p>

<h1 align="center">HexGuard</h1>
<h3 align="center">Multi-Language Secure Coding Review &amp; Vulnerability Analysis Platform</h3>

<p align="center">
  A multi-language static application security testing (SAST), secrets detection, software composition analysis (SCA), infrastructure-as-code (IaC) auditing, and manual code review platform driven by a centralized analysis engine, an interactive Web Dashboard, and the <code>hexguard</code> CLI.
  <br>
  <strong>CodeAlpha Cyber Security Internship — Task 03 (Secure Coding Review)</strong>
</p>

---

## Table of Contents

- [1. Overview](#1-overview)
- [2. Key Features](#2-key-features)
  - [Core Analysis Capabilities](#core-analysis-capabilities)
  - [Web Dashboard and CLI Interfaces](#web-dashboard-and-cli-interfaces)
- [3. Prerequisites and Installation](#3-prerequisites-and-installation)
  - [Prerequisites](#prerequisites)
  - [Step-by-Step Setup](#step-by-step-setup)
- [4. Quick Start](#4-quick-start)
- [5. How to Use the Web Dashboard](#5-how-to-use-the-web-dashboard)
  - [5.1 Launching and Navigation Shell](#51-launching-and-navigation-shell)
  - [5.2 Scanning Files, Folders, ZIPs, and Git Repositories](#52-scanning-files-folders-zips-and-git-repositories)
  - [5.3 Security Posture Dashboard and Global Search](#53-security-posture-dashboard-and-global-search)
  - [5.4 Real-Time Live Monitor with Watchdog](#54-real-time-live-monitor-with-watchdog)
  - [5.5 Read-Only Code Explorer and Version Diffs](#55-read-only-code-explorer-and-version-diffs)
  - [5.6 Triaging Security Findings and Secure Code Guidance](#56-triaging-security-findings-and-secure-code-guidance)
  - [5.7 Dependency SCA, Secrets Scanner, and Configuration Security](#57-dependency-sca-secrets-scanner-and-configuration-security)
  - [5.8 Manual Code Review Checklist](#58-manual-code-review-checklist)
  - [5.9 Scan History, Scan Comparison, and Report Exports](#59-scan-history-scan-comparison-and-report-exports)
  - [5.10 Rules, Integrations, Notifications, Audit Logs, and Settings](#510-rules-integrations-notifications-audit-logs-and-settings)
- [6. How to Use the CLI](#6-how-to-use-the-cli)
  - [CLI Scan Commands and Exit Codes](#cli-scan-commands-and-exit-codes)
  - [Monitoring, Dependencies, History, Comparison, and Reports](#monitoring-dependencies-history-comparison-and-reports)
- [7. Architecture and Project Structure](#7-architecture-and-project-structure)
- [8. Detection Engines and Coverage Transparency](#8-detection-engines-and-coverage-transparency)
- [9. Demonstration Audit for CodeAlpha Task 03](#9-demonstration-audit-for-codealpha-task-03)
- [10. Configuration and Theme System](#10-configuration-and-theme-system)
- [11. Security, Privacy, and Known Limitations](#11-security-privacy-and-known-limitations)
- [12. Testing and Verification](#12-testing-and-verification)
- [13. Technology Stack and Development Roadmap](#13-technology-stack-and-development-roadmap)
- [14. Acknowledgments](#14-acknowledgments)

---

## 1. Overview

**HexGuard** is a practical, defensive secure coding review platform developed for **CodeAlpha Cyber Security Internship — Task 03: Secure Coding Review**. It identifies insecure patterns in source code, secrets, dependencies, and infrastructure configurations; explains why each pattern poses a risk; maps detections to **CWE** and **OWASP Top 10** categories; shows language-specific **Vulnerable vs. Recommended Secure Code** remediation examples; supports formal **Manual Code Review** inspection alongside static analysis; and exports structured audit deliverables.

> **Static Analysis Notice:** HexGuard performs **static analysis only** and never imports or executes uploaded or scanned code. Automated scanner findings identify potentially insecure patterns rather than automatically confirming runtime exploitability; always confirm findings in application and deployment context.

[Back to Top](#table-of-contents)

---

## 2. Key Features

### Core Analysis Capabilities

- **Centralized Engine & Database:** Both the Web Dashboard (`run.py`) and CLI (`hexguard`) share the same scanning orchestration, rule catalog, and SQLite/SQLAlchemy database (`data/hexguard.db`).
- **Multi-Source Target Ingestion:** Supports single files, multi-file uploads, full nested drag-and-drop folders, local filesystem path scanning, ZIP archives, and authorized Git repository URLs (`http://`, `https://`, `git@`, `ssh://`, or local Git repos).
- **Automatic Language & Manifest Detection:** Recognizes **59 programming languages, config formats, and package manifests** via extensions, filenames, shebangs, and content heuristics, skipping binary files automatically and reporting `Full`, `Partial`, `Unsupported`, or `Failed` coverage status transparently.
- **Multi-Module Security Analysis:**
  - **SAST (`hexguard-builtin`):** Python `ast` structural checks plus **36 built-in declarative YAML rules** (`rules/builtin_rules.yaml`) covering SQLi, Command Injection, Code Injection (`eval`/`exec`), XSS, XXE, SSTI, Unsafe Deserialization (`pickle`, `yaml.Loader`), Weak Crypto, Path Traversal, and insecure defaults.
  - **Secrets Scanner (`hexguard-secrets`):** Signature + entropy detection for API keys, AWS/GitHub/Stripe credentials, JWT secrets, private keys, and database URIs with **mandatory secret masking** across UI, logs, CLI, DB snippets, and reports.
  - **Dependency SCA (`hexguard-sca`):** Parses 18 Python, JavaScript, Java, Go, Rust, Ruby, and PHP manifest/lockfile formats, strictly separating **Vulnerable (known CVEs)** from **Outdated Only** packages and exporting **CycloneDX 1.5**, **SPDX 2.3**, and **CSV**.
  - **IaC & Config Security (`hexguard-config`):** Audits `Dockerfile`, Docker Compose, Kubernetes YAML, Terraform, CloudFormation, `.env`, and web server configurations.
- **Manual Code Review Workflow:** 13-domain human inspection checklist allowing security reviewers to record verified findings (`provenance = manual`) independently of automated scanners.
- **Immutable Scan History & Smart Comparison:** Preserves historical snapshots even after files on disk change, matching findings via exact SHA-256 fingerprints and shifted-line matching (`±15` lines).
- **Multi-Format Reporting:** Exports **PDF**, standalone **HTML**, **JSON**, **CSV**, **SARIF v2.1.0**, and **CycloneDX SBOM** with masked sensitive tokens.

### Web Dashboard and CLI Interfaces

- **Primary Interface — Web Dashboard:** Starts directly on **New Scan** (`/`), backed by 21 routed views, a 19-item collapsible sidebar, top search/project switcher/Quick Scan modal, **Dark Mode** (`#0B1220`), **Light Mode** (`#F8FAFC`), and **System Default** themes.
- **Secondary Interface — CLI (`hexguard`):** Rich colorized terminal tables, progress spinners, `--json` machine-readable output, and CI/CD exit codes (`0`, `1`, `2`).

[Back to Top](#table-of-contents)

---

## 3. Prerequisites and Installation

### Prerequisites

- **Python 3.11+** (verified on Python 3.13)
- **Git** (optional; required only when scanning remote/local Git URLs)
- **Optional External CLI Scanners:** `semgrep`, `bandit`, `gitleaks`, `trivy`, `pip-audit`, `checkov` (HexGuard works completely offline out of the box with its 4 built-in engines, and automatically activates any external tool installed on `PATH`)

### Step-by-Step Setup

Run the following commands from inside the repository root:

```powershell
# 1. Clone the repository
git clone https://github.com/DinaraGanhewage/CodeAlpha_HexGuard.git
cd CodeAlpha_HexGuard

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# On Linux/macOS instead use:
# python3 -m venv .venv
# source .venv/bin/activate

# 3. Install Python dependencies and the editable `hexguard` CLI command
pip install -r requirements.txt
pip install setuptools wheel
pip install -e . --no-build-isolation --no-deps

# 4. Initialize or upgrade the SQLite schema
flask --app run db upgrade
```

[Back to Top](#table-of-contents)

---

## 4. Quick Start

Once installed, start HexGuard with a clean database (`0` pre-loaded findings until you run your first scan):

### Option A: Start the Web Dashboard (Recommended Primary Interface)

```powershell
.\.venv\Scripts\python.exe run.py
```

Open **`http://127.0.0.1:5000`** in your browser. HexGuard opens directly on the **New Scan** workspace (`/`).

### Option B: Run a Quick Scan from the Terminal (`hexguard`)

```powershell
# Check system status and scanner engine availability
hexguard status
hexguard scanners

# Scan the included deliberately-vulnerable sample application
hexguard scan .\samples\vuln_demo_app --profile standard
```

[Back to Top](#table-of-contents)

---

## 5. How to Use the Web Dashboard

### 5.1 Launching and Navigation Shell

1. Run `python run.py` in your project terminal and keep the terminal open while using the dashboard.
2. Open `http://127.0.0.1:5000`.
3. Use the **left collapsible sidebar** to move across all 19 workspace modules (`New Scan`, `Dashboard`, `Projects`, `Live Monitor`, `Code Explorer`, `Security Findings`, `Dependency Security`, `Secrets Scanner`, `Configuration Security`, `Manual Review`, `Scan History`, `Scan Comparison`, `Reports`, `Security Rules`, `Vulnerability Intelligence`, `Integrations`, `Notifications`, `Audit Logs`, `Settings`, and `Help & Documentation`).
4. Use the **top navigation bar** at any time to:
   - Scope dashboard/module views using the **Project Selector** dropdown.
   - Search projects, scan codes (`SCAN-001`), CWE IDs, or finding titles in **Global Search**.
   - Launch a fast directory/file audit from any page via the **Quick Scan** button.
   - Switch between **Dark**, **Light**, and **System** themes cleanly without reloading.
   - View unread alerts in the **Notifications** popover.

### 5.2 Scanning Files, Folders, ZIPs, and Git Repositories

HexGuard opens on **New Scan** (`/`), offering 4 target tabs:

1. **Files & Folders Tab (Default):**
   - **Drag & Drop Zone:** Drag one file, multiple files, an entire nested project folder, or a `.zip` file onto the drop box. HexGuard automatically skips `.git`, `node_modules`, `.venv`/`venv`, `__pycache__`, binaries, and media files inside dropped folders and queues everything in memory so browser folder drops submit reliably.
   - **Device Picker Buttons:** Click **`Select File(s)`** or **`Select Folder`** to browse files/folders from disk.
   - **Local File or Folder Path:** Paste any path on your machine (for example `D:\Projects\MyApp` or `D:\Projects\app.py`), or click **`Browse...`** to select a directory via HexGuard's local folder picker modal (`GET /api/filesystem/browse`).
   - **Tip for Large Repositories (>35–50 MB):** Use **Local File or Folder Path** rather than browser drag-and-drop so large repositories scan directly from disk without browser upload payload limits.
2. **ZIP Archive Tab:** Drop or select a `.zip` archive (automatically protected against Zip Slip traversal, symlinks, file-count floods, and high-compression zip bombs).
3. **Saved Project Tab:** Re-scan a previously registered local-directory or Git project.
4. **Git Repo Tab:** Paste an authorized Git repository URL (and optional branch) to clone safely (`git -c core.hooksPath=/dev/null`) and scan statically.
5. **Run the Scan:**
   - Choose a **Scan Profile** (`Quick`, `Standard`, `Deep`, `Changed Files Only`, or `Custom`) and optional **Project Name**.
   - Expand **Advanced Scan Settings** only if you want to filter specific languages, toggle Dependency/Secrets/Config/Custom Rules engines, select vulnerability categories, or add custom directory/extension exclusions.
   - Click **`Start Security Scan`**, monitor real-time progress, then click **`Open Project Findings`** or **`View Dashboard`**.

### 5.3 Security Posture Dashboard and Global Search

Navigate to **`Dashboard`** (`/dashboard`) after running scans:
- Review **11 live KPI summary cards** (`Total Projects`, `Total Scans`, `Total Files Scanned`, `Languages Detected`, `Total Vulnerabilities`, `Critical`, `High`, `Medium`, `Low`, `Resolved Findings`, `Active Scans`).
- Inspect interactive **Chart.js** breakdowns (`Vulnerabilities by Severity`, `By Language`, `By Category`, `Scan Activity Over Time`, `Open vs. Resolved`, `Project Security Overview`, and `Most Vulnerable Projects`).
- Note that all dashboard counts read live from SQLite — a fresh installation shows clean empty states (`0`) until you run your first scan.

### 5.4 Real-Time Live Monitor with Watchdog

Navigate to **`Live Monitor`** (`/live-monitor`) to scan files automatically as you save edits:
1. Select the project/workspace directory to watch (or click **`Start Monitoring`** after picking a target directory).
2. Edit or create a source file in that folder (`*.py`, `*.js`, etc.).
3. HexGuard's `Watchdog` observer debounces rapid editor writes, detects create/modify/delete events, ignores virtual environments/`node_modules`/`.git`, runs incremental single-file analysis, and pushes live severity counters and findings over WebSockets.
4. Use **`Pause`**, **`Resume`**, and **`Stop`** controls at any time.

### 5.5 Read-Only Code Explorer and Version Diffs

Navigate to **`Code Explorer`** (`/code-explorer`):
- Select a project and scan snapshot from the dropdowns.
- Click any file in the left **File Tree** to view syntax-highlighted source code (`Highlight.js`) with **line numbers**, highlighted vulnerable lines, clickable finding badges, and masked sensitive lines.
- Use the inline **Code Search** bar to search across snapshot contents of that scan.
- Switch to diff comparison mode to inspect unified diffs against an earlier scan of the same project.

### 5.6 Triaging Security Findings and Secure Code Guidance

Navigate to **`Security Findings`** (`/findings`):
1. Search by keyword, or filter by **Project**, **Severity**, **Language**, **Category**, **Status** (`New`, `Open`, `In Progress`, `Resolved`, `Accepted Risk`, `False Positive`), or **Provenance** (`automated` vs `manual`).
2. Select multiple rows to perform **Bulk Status Updates**, or click any finding title to open its **Finding Details** page (`/findings/<id>`):
   - Review technical impact, surrounding code context, **CWE ID**, and **OWASP Top 10** mapping.
   - Study the language-aware **Vulnerable Code vs. Recommended Secure Code** side-by-side comparison.
   - Update status, record suppression/false-positive notes, assign/review comments, and view full status transition history.

### 5.7 Dependency SCA, Secrets Scanner, and Configuration Security

- **Dependency Security (`/dependencies`):** Switch cleanly between **`All Packages`**, **`Vulnerable (CVE)`**, and **`Outdated Only`** tabs, inspect fixed versions and CVE identifiers, and download **CycloneDX SBOM (`JSON`)**, **SPDX 2.3 (`JSON`)**, or **CSV** inventories.
- **Secrets Scanner (`/secrets`):** Dedicated queue of hardcoded credential detections with all secret values masked (`AKIA****************`, `****`).
- **Configuration Security (`/configuration`):** Dedicated view of Docker, Docker Compose, Kubernetes, Terraform, CloudFormation, `.env`, and web server findings.

### 5.8 Manual Code Review Checklist

Navigate to **`Manual Review`** (`/manual-review`) to satisfy human inspection documentation:
1. Review the **13 security domains** (`Input validation`, `Authentication`, `Authorization`, `Session management`, `Database query safety`, `Output encoding`, `File handling`, `Error handling`, `Cryptographic practices`, `Secrets management`, `Dependency security`, `Logging practices`, `Configuration security`).
2. Fill in the manual finding form (`Project`, `Checklist Domain`, `Title`, `Severity`, `File Path`, `Line`, `Evidence Snippet`, `Technical Explanation`, `Recommendation`, `CWE ID`, and `Status`).
3. Confirmed/Reviewed entries automatically appear in Security Findings clearly tagged **`manual`** (`manual-reviewer` / `HG-MANUAL-REVIEW`), keeping human analysis clearly distinguished from automated SAST tools.

### 5.9 Scan History, Scan Comparison, and Report Exports

- **Scan History (`/history` & `/history/<scan_ref>`):** Inspect past scan snapshots (`SCAN-001`, `SCAN-002`, ...) even after local files change, view per-scan coverage breakdown & limitations, or click **`Re-Run Configuration`**.
- **Scan Comparison (`/compare`):** Pick a **Baseline Scan** and **Target Scan** from the same project to see **Newly Introduced**, **Resolved**, **Persistent** (including `±15` line shifted matches flagged explicitly), newly affected/fixed files, and net security improvement percentage.
- **Reports (`/reports`):** Choose scope (`Scan`, `Filtered`, `Comparison`, or `SBOM`) and format (**`PDF`**, **`HTML`**, **`JSON`**, **`CSV`**, **`SARIF`**, or **`SBOM`**), generate the deliverable, and click **`Download`**. All secrets remain masked in generated files.

### 5.10 Rules, Integrations, Notifications, Audit Logs, and Settings

- **Security Rules (`/rules`):** Enable/disable rules, override severities, or add validated **Custom YAML Rules** (checked for ReDoS regex complexity before saving).
- **Vulnerability Intelligence (`/intelligence`):** Reference catalog mapping detected CWE IDs, OWASP categories, severities, and built-in advisories.
- **Integrations (`/integrations`):** Click **`Re-Probe Scanners`** to check live availability, CLI paths, and versions of all 10 engines (`4` built-in + `6` optional external CLIs).
- **Notifications (`/notifications`) & Audit Logs (`/audit-logs`):** Filter alerts (`Critical`, `High`, `Secret`, `Reappeared`, `Scanner Unavailable`) and track non-sensitive operational events.
- **Settings (`/settings`):** Configure default theme (`Dark`/`Light`/`System`), default scan profile, items per page, and opt-in **`Enable Network Advisory Lookups`** (`False` by default for strict offline privacy).

[Back to Top](#table-of-contents)

---

## 6. How to Use the CLI

Activate your virtual environment (`.\.venv\Scripts\Activate.ps1` on Windows) to run `hexguard` directly from any directory:

```powershell
# Display all available commands and flags
hexguard --help
```

### CLI Scan Commands and Exit Codes

```powershell
# 1. Scan a single source file (auto-detects language)
hexguard scan .\samples\vuln_demo_app\backend\auth_api.py

# 2. Scan an entire project directory with a chosen profile
#    Profiles: quick | standard | deep | custom | changed
hexguard scan .\samples\vuln_demo_app --profile deep

# 3. Scan a ZIP archive or an authorized Git repository URL
hexguard scan .\project.zip
hexguard scan https://github.com/org/repo.git --git

# 4. Filter by language, toggle sub-engines, output JSON, and fail CI/CD builds
hexguard scan .\samples\vuln_demo_app --language python --no-deps --no-config --json
hexguard scan .\samples\vuln_demo_app --profile deep --fail-on high
```

**CI/CD Exit Codes:**
- `0` — Scan completed and findings are below the `--fail-on` threshold (or `--fail-on none`).
- `1` — At least one finding meets or exceeds `--fail-on` (`critical`, `high`, `medium`, `low`).
- `2` — Invalid target path, missing scan/report reference, or ingestion safety violation.

### Monitoring, Dependencies, History, Comparison, and Reports

```powershell
# Inspect supported language & manifest matrix (59 entries) and scanner engine status
hexguard languages
hexguard scanners --json
hexguard status

# Real-time Watchdog incremental directory monitoring (Ctrl+C or --duration seconds)
hexguard watch .\my_project
hexguard watch .\my_project --duration 30

# Software Composition Analysis separating Vulnerable (CVE) vs Outdated Only packages
hexguard dependencies .\samples\vuln_demo_app
hexguard dependencies .\samples\vuln_demo_app --json

# Historical scans, fingerprint comparison, and multi-format report exports
hexguard history --limit 10
hexguard compare SCAN-001 SCAN-002
hexguard report SCAN-001 --format pdf --output .\audit_report.pdf
hexguard report SCAN-001 --format sarif --output .\audit_report.sarif.json
```

[Back to Top](#table-of-contents)

---

## 7. Architecture and Project Structure

```text
HexGuard/
│
├── app/                                      # Centralized Flask + SQLAlchemy application
│   ├── __init__.py                           # App factory, SQLite FK pragma, Origin guard, JSON API error handlers
│   ├── config.py                             # Security caps (10MB file / 50MB ZIP), exclusions, timeouts
│   ├── extensions.py                         # SQLAlchemy 2.x DeclarativeBase, Flask-Migrate, Flask-SocketIO
│   ├── bootstrap.py                          # Seeds default reviewer, preferences, 10 engines & 36 rules
│   │
│   ├── routes/                               # 9 modular Flask blueprints (21 HTML views + REST APIs)
│   │   ├── scans.py                          # /, /scans/new, /api/scans, /api/filesystem/browse
│   │   ├── dashboard.py                      # /dashboard, /api/dashboard/metrics, /api/search
│   │   ├── projects.py                       # /projects, CRUD & per-project risk/settings
│   │   ├── monitoring.py                     # /live-monitor & Watchdog SocketIO controls
│   │   ├── explorer.py                       # /code-explorer file tree, viewer, search & version diff
│   │   ├── operations.py                     # Findings, Secrets, Config, SCA/SBOM, Manual Review, Rules
│   │   ├── reports_history.py                # /history, /compare, /reports & verified download paths
│   │   ├── platform.py                       # Intelligence, Integrations, Notifications, Audit, Settings, Help
│   │   └── health.py                         # /api/health readiness endpoint
│   │
│   ├── services/                             # 12 shared services used identically by Web & CLI
│   │   ├── scan_service.py                   # Target staging, profile mapping & sync/async launch
│   │   ├── scan_orchestrator.py              # Engine execution pipeline, dedup & startup recovery
│   │   ├── project_service.py                # Project lifecycle & severity-weighted risk scoring
│   │   ├── finding_service.py                # Multi-facet filtering, triage transitions & KPIs
│   │   ├── manual_review_service.py          # 13-domain checklist & manual finding provenance linking
│   │   ├── history_service.py                # Immutable snapshots & configuration re-runs
│   │   ├── comparison_service.py             # Exact SHA-256 fingerprint + ±15 line shifted comparison
│   │   ├── report_service.py                 # PDF, HTML, JSON, CSV, SARIF & SBOM generation (collision-safe)
│   │   ├── rule_service.py                   # Built-in rule overrides & custom YAML persistence
│   │   ├── notification_service.py           # Critical/High/Secret/Reappeared alert dispatch
│   │   ├── audit_service.py                  # Secret-safe operational audit log recorder
│   │   └── settings_service.py               # User theme, pagination & advisory preferences
│   │
│   ├── scanners/                             # 4 built-in offline engines + 6 optional external CLI adapters
│   │   ├── base_scanner.py                   # Unified scanner contract, probes & RawFinding/RawDependency
│   │   ├── registry.py                       # Dynamic availability probing & profile engine selection
│   │   ├── python_ast_analyzer.py            # Python AST analyzer
│   │   ├── builtin_sast_scanner.py           # Multi-language YAML rule scanner + AST integration
│   │   ├── builtin_secrets_scanner.py        # Signature & Shannon entropy secret detector
│   │   ├── dependency_analyzer.py            # 18-format SCA parser + CycloneDX 1.5 / SPDX 2.3 builder
│   │   ├── advisory_db.py                    # Local offline CVE vs outdated-package advisory catalog
│   │   ├── config_analyzer.py                # Dockerfile, Compose, K8s, Terraform, CFN, web server audit
│   │   ├── semgrep_scanner.py                # Optional Semgrep CLI adapter
│   │   ├── bandit_scanner.py                 # Optional Bandit CLI adapter
│   │   ├── gitleaks_scanner.py               # Optional Gitleaks CLI adapter
│   │   ├── trivy_scanner.py                  # Optional Trivy CLI adapter
│   │   ├── pip_audit_scanner.py              # Optional pip-audit CLI adapter
│   │   └── checkov_scanner.py                # Optional Checkov CLI adapter
│   │
│   ├── analysis/                             # Language detection, CWE/OWASP & remediation engine
│   │   ├── file_detector.py                  # Exclusion-aware walk, binary & size protection
│   │   ├── language_detector.py              # 59-language & manifest classifier + coverage statuses
│   │   ├── rule_manager.py                   # Declarative YAML validator with ReDoS check
│   │   ├── cwe_owasp_catalog.py              # CWE & OWASP Top 10 2021 mappings
│   │   ├── remediation_engine.py             # Language-aware Vulnerable vs Recommended Secure Code
│   │   ├── result_normalizer.py              # Snippet masking & surrounding context extraction
│   │   ├── finding_deduplicator.py           # Stable SHA-256 fingerprinting & deduplication
│   │   └── risk_calculator.py                # Project security risk formula (0–100)
│   │
│   ├── security/                             # Ingestion & runtime security controls
│   │   ├── ingestion_guard.py                # Zip-Slip, symlink, size & zip-bomb defenses
│   │   ├── git_ingestion.py                  # Hook-disabled authorized Git cloning
│   │   ├── subprocess_guard.py               # Argument-vector command execution (shell=False)
│   │   └── secret_masker.py                  # Centralized token masking & logging filter
│   │
│   ├── monitoring/                           # Watchdog real-time file monitoring
│   │   ├── file_monitor.py                   # Debounced observer + Pause/Resume/Stop state machine
│   │   └── event_manager.py                  # Incremental single-file scan & SocketIO notifications
│   │
│   ├── models/                               # 17 SQLAlchemy ORM models across 11 modules
│   └── templates/ & static/                  # 25 Jinja2 templates, CSS themes, Chart.js, Highlight.js
│
├── cli/main.py                               # Typer + Rich `hexguard` CLI
├── rules/builtin_rules.yaml                  # 36 built-in declarative SAST & IaC YAML rules
├── samples/vuln_demo_app/                    # Safe deliberately-vulnerable Task 03 demo fixture
├── docs/CODEALPHA_TASK3_AUDIT_REPORT.md      # Formal CodeAlpha Task 03 audit documentation
├── migrations/versions/                      # Alembic schema migration (`ca3de1ba3661`)
├── reports/                                  # Reference Task 03 deliverables + user export folder
├── tests/                                    # Phase 1–10 automated Pytest suite (11 test files)
├── .env.example                              # Environment configuration template
├── pyproject.toml                            # Package config & `hexguard` script entry point
├── requirements.txt                          # Python runtime & test dependencies
└── run.py                                    # Local Flask-SocketIO server entry point (`use_reloader=False`)
```

[Back to Top](#table-of-contents)

---

## 8. Detection Engines and Coverage Transparency

| Engine / Adapter | Identifier | Type | Network Required | Coverage Scope |
| :--- | :--- | :--- | :---: | :--- |
| **HexGuard Built-in SAST** | `hexguard-builtin` | Built-in Offline | No | Python AST analysis + 36 multi-language YAML rules |
| **HexGuard Secrets Engine** | `hexguard-secrets` | Built-in Offline | No | Signatures & entropy checks with automatic masking |
| **HexGuard SCA** | `hexguard-sca` | Built-in Offline | No | 18 manifest/lockfile formats + CycloneDX/SPDX SBOM |
| **HexGuard Config & IaC** | `hexguard-config` | Built-in Offline | No | Dockerfile, Compose, K8s, Terraform, CFN, web configs |
| **Semgrep** | `semgrep` | Optional External CLI | No | Deep semantic multi-language SAST when on `PATH` |
| **Bandit** | `bandit` | Optional External CLI | No | Extended Python AST checks when on `PATH` |
| **Gitleaks** | `gitleaks` | Optional External CLI | No | Extended Git history & secret scanning when on `PATH` |
| **Trivy** | `trivy` | Optional External CLI | Yes | CVE & IaC vulnerability DB scanning when on `PATH` |
| **pip-audit** | `pip-audit` | Optional External CLI | Yes | Live PyPI/OSV advisory checks when enabled & on `PATH` |
| **Checkov** | `checkov` | Optional External CLI | No | Extended Terraform/K8s policy auditing when on `PATH` |

### Coverage Status Meanings

- **`Full`** — Relevant built-in and matching external SAST/IaC/SCA engines executed cleanly.
- **`Partial`** — Supported built-in AST, secrets, config, or pattern rules ran, while deeper external CLI engines were absent or limited to pattern scope.
- **`Unsupported`** — File type or binary asset has no applicable static security scanner.
- **`Failed`** — Engine timed out or failed (reported explicitly in scan limitations without fabricating findings).

[Back to Top](#table-of-contents)

---

## 9. Demonstration Audit for CodeAlpha Task 03

HexGuard includes a safe, deliberately vulnerable multi-language application under [`samples/vuln_demo_app/`](samples/vuln_demo_app/) (`backend/auth_api.py`, `frontend/dashboard_widget.js`, `infra/Dockerfile`, `infra/k8s-deployment.yaml`, `.env.example`, `requirements.txt`, `package.json`) for Task 03 auditing (**never execute sample fixtures**).

An end-to-end audit of this fixture identified **23 total findings** (**21 automated detections** across SAST, Secrets, SCA, and IaC + **2 human Manual Code Review** findings for Missing CSRF `CWE-352` and Path Traversal `CWE-22`), plus **6 CVE-affected packages** clearly separated from **1 outdated-only package** (`werkzeug 2.3.8`):

- Full Written Audit Report & Remediation Comparisons: [CODEALPHA_TASK3_AUDIT_REPORT.md](docs/CODEALPHA_TASK3_AUDIT_REPORT.md)
- Reference Audit Deliverables in `reports/`:
  - PDF Executive Report: [RPT-006.pdf](reports/RPT-006.pdf)
  - Standalone HTML Report: [RPT-007.html](reports/RPT-007.html)
  - Structured JSON Export: [RPT-003.json](reports/RPT-003.json)
  - CI/CD SARIF v2.1.0: [RPT-004.sarif.json](reports/RPT-004.sarif.json)
  - CycloneDX 1.5 SBOM: [RPT-005.json](reports/RPT-005.json)

*(Runtime database state in `data/hexguard.db` ships clean at `0` projects, `0` scans, and `0` findings so your dashboard remains empty until you scan your own code. New reports generated automatically pick free `RPT-XXX` filenames without overwriting reference files.)*

[Back to Top](#table-of-contents)

---

## 10. Configuration and Theme System

Copy `.env.example` to `.env` to override default runtime configuration in `app/config.py`:

| Environment Variable | Default | Purpose |
| :--- | :--- | :--- |
| `HEXGUARD_HOST` / `HEXGUARD_PORT` | `127.0.0.1` / `5000` | Localhost web server bind address and port |
| `DATABASE_URL` | `sqlite:///data/hexguard.db` | SQLAlchemy database URI (supports PostgreSQL migration) |
| `HEXGUARD_MAX_FILE_SIZE_BYTES` | `10485760` (10 MB) | Single-file read/upload safety cap |
| `HEXGUARD_MAX_ARCHIVE_SIZE_BYTES` | `52428800` (50 MB) | Maximum ZIP upload & HTTP request size |
| `HEXGUARD_MAX_EXTRACTED_SIZE_BYTES` | `157286400` (150 MB) | Decompressed ZIP extraction cap |
| `HEXGUARD_MAX_EXTRACTED_FILES` | `5000` | Maximum files accepted per ZIP archive |
| `HEXGUARD_MAX_ZIP_RATIO` | `50` | Zip-bomb compression ratio threshold |
| `HEXGUARD_SCAN_TIMEOUT_SECONDS` | `120` | Global scan pipeline timeout |
| `HEXGUARD_TOOL_TIMEOUT_SECONDS` | `60` | Per-scanner execution timeout |
| `HEXGUARD_ENABLE_NETWORK_ADVISORY` | `false` | Keeps external advisory lookups off unless opted in |

Themes (**Dark Mode** `#0B1220`, **Light Mode** `#F8FAFC`, and **System Default**) are implemented via CSS custom properties in `app/static/css/themes.css` and `app/static/js/theme.js`, persisted locally and in SQLite (`UserPreference`), and update syntax-highlighting stylesheets, tables, charts, forms, and dialogs instantaneously.

[Back to Top](#table-of-contents)

---

## 11. Security, Privacy, and Known Limitations

### Built-In Security Controls

- **Zero Target Code Execution:** Uploaded source files, archives, and cloned repositories are parsed statically and never executed or imported.
- **Archive & Upload Hardening:** Rejects path-traversal (`Zip Slip`) entries, symlinks, file-count bombs, decompression bombs, and invalid filenames before staging under isolated temporary folders (`data/tmp/`).
- **Mandatory Secret Masking:** Sensitive values detected by `builtin_secrets_scanner` are redacted via `app/security/secret_masker.py` across database snapshots, UI views, `logs/hexguard.log` (`SecretMaskingFilter`), CLI output, and exported reports.
- **Origin Guard & Subprocess Hardening:** State-changing requests verify same-host `Origin`/`Referer` headers and return JSON 403/413/500 responses on `/api/*`; external tools run strictly with argument lists (`shell=False`) and explicit timeouts; `git clone` disables repository hooks (`core.hooksPath=/dev/null`).

### Known Limitations

- **No Static Analyzer Catches 100% of Bugs:** Pattern and AST rules surface potential security weaknesses and cannot prove runtime exploitability or trace deep cross-service taint without contextual human review.
- **External CLI Scanners Are Optional:** When `semgrep`, `bandit`, `gitleaks`, `trivy`, `pip-audit`, or `checkov` are not installed on `PATH`, HexGuard explicitly reports them as `Unavailable` and runs only available engines.
- **Localhost Single-Reviewer Scope:** Designed for local developer/reviewer workstations (`127.0.0.1`) rather than multi-tenant cloud exposure.

[Back to Top](#table-of-contents)

---

## 12. Testing and Verification

Run the automated Phase 1–10 test suite (`11` test files, `36` tests):

```powershell
# Run automated suite using a clean local temp folder
.\.venv\Scripts\python.exe -m pytest tests\ -v --basetemp=.pytest_tmp

# Remove temporary pytest artifacts afterward
Remove-Item -Recurse -Force .pytest_tmp
```

Verified automated + live end-to-end checks:
- **Pytest Suite:** `35` tests covering Foundation, Ingestion Security, Language Detection, Built-in SAST/Adapters, Secrets/SCA/IaC, Services, Web Dashboard, Watchdog Live Monitor, Operations Modules, History/Comparison/Reports, and CLI + `1` local `git clone` validation test (`36` total).
- **Live HTTP E2E Audit (`run.py` on `127.0.0.1:5000`):** Verified `/api/health`, all 21 GET pages, all 18 static assets, Drag & Drop JSON folder upload, directory/single-file/ZIP scans, Zip-Slip 400 rejection, CSRF Origin 403 JSON rejection, Watchdog real-time file creation scanning, Code Explorer, Finding triage, Dependency SBOM/CSV, Manual Review, Custom YAML rules, Scan History/Comparison, all 6 Report exports with secret masking, and Projects CRUD.
- **Live CLI E2E Audit (`hexguard`):** Verified `scan` (single file, dir, ZIP, `--json` masked, `--fail-on` exit code `1`, invalid path exit code `2`), `dependencies`, `watch`, `languages` (59 entries), `scanners`, `history`, `compare`, `report` (all 6 formats), and `status`.

[Back to Top](#table-of-contents)

---

## 13. Technology Stack and Development Roadmap

| Layer | Technology |
| :--- | :--- |
| **Backend & Real-Time** | Python 3.11+, Flask 3.1, Flask-SocketIO, Flask-Migrate |
| **Database Layer** | SQLAlchemy 2.0+, Alembic (`ca3de1ba3661`), SQLite (PostgreSQL-ready) |
| **Frontend UI** | HTML5, CSS3 (Custom Dark/Light Variables), Vanilla JavaScript, Chart.js, Highlight.js |
| **Static Analysis & Monitoring** | Python `ast`, Custom Declarative YAML Rules, Watchdog, Optional External CLI Adapters |
| **CLI & Reporting** | Typer, Rich, ReportLab (PDF), Jinja2 (HTML), SARIF v2.1.0, CycloneDX 1.5, SPDX 2.3 |
| **Testing** | Pytest |

### Development Roadmap

- [x] **Phase 1:** Workspace structure, Flask app factory, 17 SQLAlchemy ORM models, and Alembic migrations
- [x] **Phase 2:** Security perimeter (`ingestion_guard`, `secret_masker`, `git_ingestion`, `subprocess_guard`) & 59-entry language detector
- [x] **Phase 3:** Built-in Python AST + 36 YAML rules, CWE/OWASP catalog, remediation comparisons & external CLI adapters
- [x] **Phase 4:** Secrets scanner, 18-format Dependency SCA + SBOM builder, and IaC/Configuration analyzer
- [x] **Phase 5:** Shared application services, background scan orchestrator, and risk score engine
- [x] **Phase 6:** Enterprise Dark/Light/System Web Dashboard, Drag & Drop Scan Center, and Projects module
- [x] **Phase 7:** Watchdog real-time Live Monitor (`Flask-SocketIO`) and read-only Code Explorer with scan diffs
- [x] **Phase 8:** Findings Triage, 13-Domain Manual Code Review, SCA tabs, Secrets, Config, and Custom Rules
- [x] **Phase 9:** Immutable Scan History, Fingerprint + Shifted-Line Comparison, and PDF/HTML/JSON/CSV/SARIF/SBOM Exports
- [x] **Phase 10:** Centralized `hexguard` CLI, CodeAlpha Task 03 audit deliverables, comprehensive testing, and documentation

[Back to Top](#table-of-contents)

---

## 14. Acknowledgments

- **CodeAlpha** — Cyber Security Internship Program (Task 03: Secure Coding Review)
- **Flask & SQLAlchemy** — Backend web framework and database abstraction layer
- **Watchdog, Typer & Rich** — File-system monitoring and developer CLI experience
- **ReportLab, Chart.js & Highlight.js** — Executive PDF reporting, visualizations, and syntax highlighting

---

<p align="center">
  <strong>Developed by Dinara Ganhewage</strong>
  <br>
  CodeAlpha Cyber Security Internship — Task 03
</p>
