"""CodeAlpha Task 3 — Safe Deliberately Vulnerable Sample Application (Python API).

WARNING: Static security review fixture only. Contains intentional security
anti-patterns for auditing with HexGuard. Do NOT deploy or execute.
"""

from __future__ import annotations

import hashlib
import os
import pickle
import sqlite3
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)
app.config["DEBUG"] = True
JWT_SECRET = "dev-hardcoded-jwt-signing-secret-12345"
AWS_KEY_DEMO = "AKIAIOSFODNN7EXAMPLE"


def hash_password(password: str) -> str:
    # Weak hashing without salt or key-stretching (CWE-328 / CWE-916)
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def authenticate_user(username: str, password: str):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # SQL Injection via direct string concatenation (CWE-89)
    query = "SELECT id, role FROM users WHERE username='" + username + "' AND pw_hash='" + hash_password(password) + "'"
    cursor.execute(query)
    return cursor.fetchone()


def run_diagnostics(hostname: str) -> bytes:
    # OS Command Injection via shell=True (CWE-78)
    return subprocess.check_output("ping -c 1 " + hostname, shell=True)


def evaluate_discount_formula(expression: str):
    # Arbitrary Code Execution sink (CWE-95)
    return eval(expression)


def load_cached_profile(blob: bytes):
    # Unsafe deserialization (CWE-502)
    return pickle.loads(blob)


def load_yaml_settings(raw_yaml: str):
    # Unsafe yaml.load without SafeLoader (CWE-502)
    return yaml.load(raw_yaml, Loader=yaml.Loader)


def read_user_template(template_name: str) -> str:
    # Path traversal vulnerability (CWE-22)
    base_dir = "/var/app/templates"
    full_path = os.path.join(base_dir, template_name)
    with open(full_path, "r", encoding="utf-8") as handle:
        return handle.read()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
