"""Deterministic Python AST security analyzer (read-only static inspection)."""

from __future__ import annotations

import ast
from typing import Any

from app.scanners.base_scanner import RawFinding

_ENGINE_NAME = "hexguard-builtin"
_LANG_PYTHON = "Python"

_CAT_INJECTION = "Injection"
_CAT_CRYPTO = "Cryptography"
_CAT_INSECURE = "Insecure Coding"
_CAT_WEB = "Web Security"
_CAT_AUTH = "Authentication & Authorization"

_SEV_CRITICAL = "Critical"
_SEV_HIGH = "High"
_SEV_MEDIUM = "Medium"
_SEV_LOW = "Low"


def _dotted_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _kwarg_value(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_true_const(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false_const(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_dynamic_string_expr(node: ast.AST) -> bool:
    """Detect string concatenation, %-formatting, f-strings, or .format() SQL/command assembly."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


class _PythonSecurityVisitor(ast.NodeVisitor):
    """AST visitor detecting insecure Python idioms without executing target code."""

    def __init__(self, rel_path: str, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.findings: list[RawFinding] = []
        self.tainted_sql_vars: set[str] = set()

    def _emit(
        self,
        node: ast.AST,
        *,
        rule_id: str,
        title: str,
        category: str,
        severity: str,
        confidence: str,
        cwe_id: str,
        description: str,
    ) -> None:
        line_no = getattr(node, "lineno", 1) or 1
        end_line = getattr(node, "end_lineno", line_no) or line_no
        snippet = self.lines[line_no - 1].rstrip("\r\n") if 0 < line_no <= len(self.lines) else ""
        self.findings.append(
            RawFinding(
                title=title,
                category=category,
                severity=severity,
                confidence=confidence,
                language=_LANG_PYTHON,
                file_path=self.rel_path,
                line_start=line_no,
                line_end=end_line,
                code_snippet=snippet,
                cwe_id=cwe_id,
                scanner_name=_ENGINE_NAME,
                rule_id=rule_id,
                description=description,
            )
        )

    def visit_Assign(self, node: ast.Assign) -> Any:
        # Track variables holding dynamically formatted SQL-like strings
        if _is_dynamic_string_expr(node.value):
            src_seg = ast.get_source_segment("\n".join(self.lines), node.value) or ""
            upper_seg = src_seg.upper()
            if any(kw in upper_seg for kw in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE ")):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.tainted_sql_vars.add(target.id)

        # Detect Flask debug / secret_key weak patterns
        for target in node.targets:
            tname = _dotted_name(target).lower()
            if tname.endswith("debug") and _is_true_const(node.value):
                self._emit(
                    node,
                    rule_id="HG-PY-DEBUG-001",
                    title="Debug Mode Enabled in Application Configuration",
                    category=_CAT_INSECURE,
                    severity=_SEV_MEDIUM,
                    confidence="High",
                    cwe_id="CWE-489",
                    description="Setting DEBUG = True in configuration can expose tracebacks or interactive debuggers in production.",
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> Any:
        fname = _dotted_name(node.func)
        short = fname.split(".")[-1] if fname else ""

        self._check_injection_calls(node, fname, short)
        self._check_deserialization_and_eval(node, fname)
        self._check_crypto_and_tls(node, fname, short)
        self._check_web_and_file_calls(node, fname, short)
        self.generic_visit(node)

    def _check_injection_calls(self, node: ast.Call, fname: str, short: str) -> None:
        # SQL Injection in .execute(), .executemany(), .raw()
        if short in {"execute", "executemany", "raw"} and node.args:
            first_arg = node.args[0]
            if _is_dynamic_string_expr(first_arg) or (
                isinstance(first_arg, ast.Name) and first_arg.id in self.tainted_sql_vars
            ):
                self._emit(
                    node,
                    rule_id="HG-PY-SQLI-001",
                    title="Potential SQL Injection via Dynamic Query Construction",
                    category=_CAT_INJECTION,
                    severity=_SEV_CRITICAL,
                    confidence="High",
                    cwe_id="CWE-89",
                    description="Dynamic string formatting or concatenation is passed directly into a SQL execution call instead of parameterized bindings.",
                )

        # OS Command Injection
        if fname in {"os.system", "os.popen", "commands.getoutput"}:
            self._emit(
                node,
                rule_id="HG-PY-CMDI-001",
                title="OS Command Execution via Shell Invocation",
                category=_CAT_INJECTION,
                severity=_SEV_HIGH,
                confidence="High",
                cwe_id="CWE-78",
                description=f"Calling {fname}() invokes a system shell, creating OS command injection risk if any argument includes untrusted data.",
            )
        elif fname.startswith("subprocess.") and short in {"run", "Popen", "call", "check_call", "check_output"}:
            if _is_true_const(_kwarg_value(node, "shell")):
                self._emit(
                    node,
                    rule_id="HG-PY-CMDI-002",
                    title="Subprocess Invoked with shell=True",
                    category=_CAT_INJECTION,
                    severity=_SEV_HIGH,
                    confidence="High",
                    cwe_id="CWE-78",
                    description=f"{fname}(..., shell=True) executes via an OS shell and permits command injection if input is not strictly allowlisted.",
                )

        # SSTI via render_template_string / Template
        if short == "render_template_string" and node.args and not isinstance(node.args[0], ast.Constant):
            self._emit(
                node,
                rule_id="HG-PY-SSTI-001",
                title="Potential Server-Side Template Injection (SSTI)",
                category=_CAT_INJECTION,
                severity=_SEV_HIGH,
                confidence="Medium",
                cwe_id="CWE-1336",
                description="Passing dynamic content to render_template_string() can allow template expression injection.",
            )

    def _check_deserialization_and_eval(self, node: ast.Call, fname: str) -> None:
        if fname in {"eval", "exec"}:
            self._emit(
                node,
                rule_id="HG-PY-CODEI-001",
                title=f"Unsafe Dynamic Code Execution via {fname}()",
                category=_CAT_INSECURE,
                severity=_SEV_HIGH,
                confidence="High",
                cwe_id="CWE-94",
                description=f"Using {fname}() dynamically executes Python code and becomes arbitrary code execution if reached by untrusted input.",
            )

        if fname in {"pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "marshal.loads", "shelve.open", "jsonpickle.decode"}:
            self._emit(
                node,
                rule_id="HG-PY-DESER-001",
                title="Unsafe Binary Deserialization",
                category=_CAT_INSECURE,
                severity=_SEV_CRITICAL,
                confidence="High",
                cwe_id="CWE-502",
                description=f"{fname}() can construct arbitrary Python objects and execute code when parsing untrusted payloads.",
            )

        if fname in {"yaml.load", "yaml.unsafe_load"}:
            loader_node = _kwarg_value(node, "Loader")
            loader_name = _dotted_name(loader_node) if loader_node is not None else ""
            if fname == "yaml.unsafe_load" or "SafeLoader" not in loader_name:
                self._emit(
                    node,
                    rule_id="HG-PY-YAML-001",
                    title="Unsafe YAML Deserialization",
                    category=_CAT_INSECURE,
                    severity=_SEV_HIGH,
                    confidence="High",
                    cwe_id="CWE-502",
                    description="yaml.load() without SafeLoader permits arbitrary Python object instantiation; use yaml.safe_load().",
                )

    def _check_crypto_and_tls(self, node: ast.Call, fname: str, short: str) -> None:
        if fname in {"hashlib.md5", "hashlib.sha1"}:
            if not _is_false_const(_kwarg_value(node, "usedforsecurity")):
                self._emit(
                    node,
                    rule_id="HG-PY-CRYPTO-001",
                    title=f"Weak Cryptographic Hash Function ({short.upper()})",
                    category=_CAT_CRYPTO,
                    severity=_SEV_MEDIUM,
                    confidence="Medium",
                    cwe_id="CWE-328",
                    description=f"{fname}() uses a legacy broken hash algorithm; avoid MD5/SHA-1 for passwords, signatures, or integrity.",
                )

        if fname in {"random.random", "random.randint", "random.choice", "random.randrange"}:
            self._emit(
                node,
                rule_id="HG-PY-PRNG-001",
                title="Non-Cryptographic Random Generator Usage",
                category=_CAT_CRYPTO,
                severity=_SEV_LOW,
                confidence="Low",
                cwe_id="CWE-338",
                description=f"{fname}() uses Mersenne Twister, which is predictable; use the secrets module for tokens, passwords, or keys.",
            )

        if fname.startswith("requests.") and _is_false_const(_kwarg_value(node, "verify")):
            self._emit(
                node,
                rule_id="HG-PY-TLS-001",
                title="Disabled SSL/TLS Certificate Verification",
                category=_CAT_CRYPTO,
                severity=_SEV_HIGH,
                confidence="High",
                cwe_id="CWE-295",
                description="Setting verify=False disables TLS certificate checks and exposes connections to man-in-the-middle attacks.",
            )
        elif fname == "ssl._create_unverified_context":
            self._emit(
                node,
                rule_id="HG-PY-TLS-002",
                title="Unverified SSL Context Created",
                category=_CAT_CRYPTO,
                severity=_SEV_HIGH,
                confidence="High",
                cwe_id="CWE-295",
                description="ssl._create_unverified_context() disables certificate verification globally for the context.",
            )

        if fname == "jwt.decode":
            self._check_jwt_decode(node)

    def _check_jwt_decode(self, node: ast.Call) -> None:
        alg_arg = _kwarg_value(node, "algorithms")
        verify_arg = _kwarg_value(node, "verify")
        src = ast.get_source_segment("\n".join(self.lines), node) or ""
        if _is_false_const(verify_arg) or ("verify_signature" in src and "False" in src):
            self._emit(
                node,
                rule_id="HG-PY-JWT-001",
                title="JWT Signature Verification Disabled",
                category=_CAT_AUTH,
                severity=_SEV_CRITICAL,
                confidence="High",
                cwe_id="CWE-347",
                description="Disabling JWT signature verification allows attackers to forge arbitrary token claims.",
            )
        elif isinstance(alg_arg, ast.List) and any(
            isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in alg_arg.elts
        ):
            self._emit(
                node,
                rule_id="HG-PY-JWT-002",
                title="JWT Accepts 'none' Signing Algorithm",
                category=_CAT_AUTH,
                severity=_SEV_CRITICAL,
                confidence="High",
                cwe_id="CWE-347",
                description="Allowing algorithm 'none' lets unauthenticated clients bypass JWT signature verification.",
            )

    def _check_web_and_file_calls(self, node: ast.Call, fname: str, short: str) -> None:
        if fname == "tempfile.mktemp":
            self._emit(
                node,
                rule_id="HG-PY-TEMP-001",
                title="Insecure Temporary File Creation (tempfile.mktemp)",
                category=_CAT_INSECURE,
                severity=_SEV_MEDIUM,
                confidence="High",
                cwe_id="CWE-377",
                description="tempfile.mktemp() is vulnerable to race conditions; use tempfile.NamedTemporaryFile or mkstemp().",
            )

        if fname == "os.chmod" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
            mode = node.args[1].value
            if isinstance(mode, int) and (mode & 0o002 or mode == 0o777):
                self._emit(
                    node,
                    rule_id="HG-PY-PERM-001",
                    title="Overly Permissive File Permissions (World-Writable)",
                    category=_CAT_INSECURE,
                    severity=_SEV_MEDIUM,
                    confidence="High",
                    cwe_id="CWE-732",
                    description="Granting world-writable permissions (e.g. 0o777/0o666) lets local users tamper with sensitive files.",
                )

        if fname in {"xml.etree.ElementTree.fromstring", "xml.etree.ElementTree.parse", "xml.dom.minidom.parseString"}:
            self._emit(
                node,
                rule_id="HG-PY-XXE-001",
                title="XML Parser May Be Vulnerable to XXE/Entity Expansion",
                category=_CAT_WEB,
                severity=_SEV_MEDIUM,
                confidence="Low",
                cwe_id="CWE-611",
                description=f"{fname}() can be susceptible to entity expansion or XXE depending on XML library version; prefer defusedxml for untrusted XML.",
            )

        if short == "run" and node.keywords:
            if _is_true_const(_kwarg_value(node, "debug")):
                self._emit(
                    node,
                    rule_id="HG-PY-DEBUG-002",
                    title="Web Server Started with debug=True",
                    category=_CAT_INSECURE,
                    severity=_SEV_HIGH,
                    confidence="High",
                    cwe_id="CWE-489",
                    description="Running Flask/Werkzeug with debug=True exposes an interactive PIN-protected debugger capable of arbitrary code execution.",
                )
            host_node = _kwarg_value(node, "host")
            if isinstance(host_node, ast.Constant) and host_node.value == "0.0.0.0":
                self._emit(
                    node,
                    rule_id="HG-PY-BIND-001",
                    title="Application Bound to All Network Interfaces (0.0.0.0)",
                    category=_CAT_INSECURE,
                    severity=_SEV_LOW,
                    confidence="Medium",
                    cwe_id="CWE-284",
                    description="Binding directly to 0.0.0.0 exposes development servers across all network interfaces.",
                )


def analyze_python_source(rel_path: str, source_text: str) -> tuple[list[RawFinding], str | None]:
    """Parse Python source statically into an AST and collect security findings."""
    lines = source_text.splitlines()
    try:
        tree = ast.parse(source_text, filename=rel_path)
    except SyntaxError as exc:
        return [], f"Python syntax parse skipped for {rel_path} at line {exc.lineno}: {exc.msg}"

    visitor = _PythonSecurityVisitor(rel_path=rel_path, lines=lines)
    visitor.visit(tree)
    return visitor.findings, None
