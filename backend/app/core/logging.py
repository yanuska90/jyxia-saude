"""Sanitized structured logging preventing secrets, DSNs, tokens or PII payloads in logs."""

from __future__ import annotations

import logging
import re
import traceback
from typing import Any

LOGGER_NAME = "jyxia.backend"

_STANDARD_LOG_RECORD_ATTRS: frozenset[str] = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "message",
        "asctime",
        "taskName",
    }
)

_SECRET_AND_PII_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), "Bearer [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?"), "[JWT_REDACTED]"),
    (
        re.compile(
            r"((?:postgres(?:ql)?|sqlite|https?)(?:\+[a-z0-9_]+)?://[^:\s/@]+):[^\s@]+@",
            re.IGNORECASE,
        ),
        r"\1:[REDACTED]@",
    ),
    (
        re.compile(r"((?:set-)?cookie\s*[:=]\s*)([^\r\n]+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), "[CPF_REDACTED]"),
    (
        re.compile(
            r'("?(?:password|secret|client_secret|session_secret|csrf_secret|token|oidc_token|'
            r'id_token|access_token|refresh_token|session_token|csrf_token|code_verifier|dsn|'
            r'database_url|auth_database_url|worker_database_url|migration_database_url|'
            r'authorization|cpf|patient_name|birth_date|raw_value|quote_excerpt|extracted_text)"?'
            r'\s*[=:]\s*)("[^"]*"|\'[^\']*\'|[^\s,;\}\]]+)',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)

FORBIDDEN_LOG_KEYS: frozenset[str] = frozenset(
    {
        "document_text",
        "extracted_text",
        "raw_bytes",
        "pdf_content",
        "patient_name",
        "birth_date",
        "cpf",
        "raw_value",
        "quote_excerpt",
        "password",
        "token",
        "oidc_token",
        "id_token",
        "access_token",
        "refresh_token",
        "session_token",
        "csrf_token",
        "code_verifier",
        "nonce",
        "secret",
        "client_secret",
        "session_secret",
        "csrf_secret",
        "dsn",
        "database_url",
        "auth_database_url",
        "worker_database_url",
        "migration_database_url",
        "lease_token",
        "authorization",
        "cookie",
        "set-cookie",
        "x-csrf-token",
    }
)


def redact_sensitive_text(text: str) -> str:
    """Mask connection credentials, bearer/JWT tokens, cookies, CPF patterns and PII keys."""
    sanitized = text
    for pattern, replacement in _SECRET_AND_PII_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if str(k).lower() in FORBIDDEN_LOG_KEYS else _sanitize_value(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    return value


def build_safe_log_extra(**fields: Any) -> dict[str, Any]:
    """Return a whitelisted extra dictionary with forbidden payload keys stripped recursively."""
    cleaned: dict[str, Any] = {}
    for key, value in fields.items():
        if key.lower() in FORBIDDEN_LOG_KEYS:
            cleaned[key] = "[REDACTED]"
        else:
            cleaned[key] = _sanitize_value(value)
    return cleaned


class SanitizingFilter(logging.Filter):
    """Filter that strips sensitive attributes, exceptions, stacks, and patterns before emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = redact_sensitive_text(rendered)
        record.args = ()

        if record.exc_info:
            try:
                formatted_exc = "".join(traceback.format_exception(*record.exc_info))
            except Exception:
                formatted_exc = "<exception traceback unavailable>"
            record.exc_text = redact_sensitive_text(formatted_exc)
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact_sensitive_text(str(record.exc_text))

        if record.stack_info:
            record.stack_info = redact_sensitive_text(str(record.stack_info))

        for attr_name in list(vars(record).keys()):
            if attr_name in _STANDARD_LOG_RECORD_ATTRS:
                continue
            if attr_name.lower() in FORBIDDEN_LOG_KEYS:
                setattr(record, attr_name, "[REDACTED]")
            else:
                setattr(record, attr_name, _sanitize_value(getattr(record, attr_name)))
        return True


def _attach_sanitizing_filter(target_logger: logging.Logger) -> None:
    if not any(isinstance(f, SanitizingFilter) for f in target_logger.filters):
        target_logger.addFilter(SanitizingFilter())
    for handler in target_logger.handlers:
        if not any(isinstance(f, SanitizingFilter) for f in handler.filters):
            handler.addFilter(SanitizingFilter())


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure and return the module logger with idempotent sanitizing handlers."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    _attach_sanitizing_filter(logger)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
        )
        handler.addFilter(SanitizingFilter())
        logger.addHandler(handler)
    logger.propagate = False

    # Ensure ASGI server loggers also sanitize messages, exceptions, and headers.
    for server_logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        _attach_sanitizing_filter(logging.getLogger(server_logger_name))

    return logger
