"""Secret redaction and log-masking utilities for HexGuard."""

from __future__ import annotations

import logging
import re
from typing import Any

# Common credential and token patterns to sanitize before persistence or logging
_SENSITIVE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Private key PEM blocks
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "-----BEGIN PRIVATE KEY-----\n[MASKED_PRIVATE_KEY]\n-----END PRIVATE KEY-----",
    ),
    # URLs with embedded user:password@host
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@\s]+)(@)"),
        r"\1****\3",
    ),
    # Bearer / Authorization tokens
    (
        re.compile(r"(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)", re.IGNORECASE),
        r"\1****",
    ),
    # Known provider key prefixes (AWS, GitHub, Stripe, Google, Slack, OpenAI-like)
    (
        re.compile(r"\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\b"),
        "AKIA****************",
    ),
    (
        re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "gh*_****",
    ),
    (
        re.compile(r"\b(sk_live_[0-9a-zA-Z]{16,}|rk_live_[0-9a-zA-Z]{16,}|sk-[A-Za-z0-9]{20,})\b"),
        "sk_****",
    ),
    (
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{25,})\b"),
        "AIza****",
    ),
    (
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b"),
        "xox*-****",
    ),
    # JWT tokens (header.payload.signature)
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "eyJ****.eyJ****.****",
    ),
    # Generic assignment patterns for password / secret / token / api_key
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|secret_key|api_key|apikey|access_token|auth_token|"
            r"jwt_secret|private_key|encryption_key|db_password|client_secret)\b\s*[:=]\s*['\"])"
            r"([^'\"]{3,})(['\"])"
        ),
        r"\1****\3",
    ),
)

_SENSITIVE_KEY_NAMES = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "secret_key",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "refresh_token",
    "jwt_secret",
    "private_key",
    "encryption_key",
    "client_secret",
    "token",
    "credentials",
}


def mask_secret_value(raw_value: str) -> str:
    """Mask an extracted secret value without exposing recoverable plaintext."""
    if not raw_value:
        return "****"
    cleaned = raw_value.strip()
    if len(cleaned) <= 8:
        return "****"
    if len(cleaned) <= 14:
        return f"{cleaned[:2]}****{cleaned[-2:]}"
    return f"{cleaned[:4]}{'*' * 8}{cleaned[-4:]}"


def mask_text(text: str | None) -> str:
    """Redact known secret/credential patterns from arbitrary text or code snippets."""
    if not text:
        return ""
    masked = text
    for pattern, replacement in _SENSITIVE_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def sanitize_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively mask sensitive keys and string patterns in audit/log payloads."""
    sanitized: dict[str, Any] = {}
    for key, value in data.items():
        lower_key = str(key).lower()
        if any(sensitive in lower_key for sensitive in _SENSITIVE_KEY_NAMES):
            sanitized[key] = "****"
        elif isinstance(value, dict):
            sanitized[key] = sanitize_mapping(value)
        elif isinstance(value, list):
            sanitized[key] = [
                sanitize_mapping(item)
                if isinstance(item, dict)
                else (mask_text(item) if isinstance(item, str) else item)
                for item in value
            ]
        elif isinstance(value, str):
            sanitized[key] = mask_text(value)
        else:
            sanitized[key] = value
    return sanitized


class SecretMaskingFilter(logging.Filter):
    """Logging filter that strips sensitive values from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = mask_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    mask_text(arg) if isinstance(arg, str) else arg for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = sanitize_mapping(record.args)
        return True
