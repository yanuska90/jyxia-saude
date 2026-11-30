"""Self-contained institutional E2E harness (FastAPI + subprocess ProcessingWorker + seeded synthetic cases)
used by tests/e2e/test_institutional_e2e.mjs for real-browser CDP E2E verification.

Supports:
- Mandatory PostgreSQL 16 mode in CI (`JYXIA_E2E_REQUIRE_POSTGRES=1` / `--require-postgres`) with strict
  role separation (`jyxia_app` for HTTP backend, `jyxia_worker` for worker subprocess, and
  `jyxia_migration_owner` exclusively for identity bootstrap), `NOBYPASSRLS` and `FORCE ROW LEVEL SECURITY`
  verification, and Alembic revision `20261129_0011` validation without silent SQLite fallback.
- Local file-based SQLite multiprocess fallback when PostgreSQL is not configured and
  `JYXIA_E2E_REQUIRE_POSTGRES` is not active.
- Real independent worker subprocess (`python -m app.worker`) with `PYTHONSAFEPATH=1`, explicit minimal
  environment, log file capture (no unconsumed pipe buffers), and deterministic queue drainage polling.
"""

from __future__ import annotations

import argparse
import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, TextIO
import urllib.request

from fastapi import Request, Response
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker
import uvicorn

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.core.config import Settings  # noqa: E402
from app.core.constants import (  # noqa: E402
    ACTIVE_PROCESSING_STATUSES,
    DocumentKind,
    HumanReviewAction,
    OrganizationRole,
    ProcessingStatus,
    ProcessingStepType,
)
from app.core.oidc import StandardOidcProviderAdapter  # noqa: E402
from app.core.session_crypto import hmac_token_digest  # noqa: E402
from app.db.base import Base, new_uuid  # noqa: E402
from app.db.session import (  # noqa: E402
    apply_pg_identity_context,
    apply_pg_rls_context,
    clear_pg_rls_context,
    create_db_engine,
    create_session_factory,
)
from app.main import create_app  # noqa: E402
from app.models.entities import AUDIT_SCHEMA_VERSION  # noqa: E402
from app.repositories.identity import (  # noqa: E402
    IdentityAndSessionRepository,
    SecurityAuditRepository,
)
from app.repositories.institutional import (  # noqa: E402
    GENESIS_AUDIT_HASH,
    OrganizationRepository,
    ProcessingQueueRepository,
    compute_audit_event_hash,
)
from app.schemas.tenant import DocumentCaseCreateInput, TenantContext  # noqa: E402
from app.services.institutional_service import InstitutionalService  # noqa: E402
from app.services.storage import LocalControlledSyntheticStorage  # noqa: E402
from tests.backend.test_human_review_and_institutional_ui import (  # noqa: E402
    _build_synthetic_selectable_pdf,
)

EXPECTED_ALEMBIC_HEAD = "20261129_0013"

REQUIRED_FORCE_RLS_TABLES: tuple[str, ...] = (
    "organization_memberships",
    "document_cases",
    "documents",
    "document_versions",
    "processing_runs",
    "extracted_fields",
    "evidence_references",
    "consistency_assessments",
    "consistency_axis_results",
    "consistency_axis_evidences",
    "human_reviews",
    "audit_events",
    "security_auth_events",
    "external_identities",
    "oidc_auth_states",
    "auth_sessions",
)

_ESSENTIAL_OS_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "windir",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "LD_LIBRARY_PATH",
)

_ACTIVE_WIN_JOB_HANDLES: list[Any] = []


def _is_truthy_env(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _is_postgres_url(url: str) -> bool:
    cleaned = url.strip().lower()
    return cleaned.startswith("postgresql://") or cleaned.startswith("postgresql+psycopg://")


def _resolve_and_validate_db_urls(
    *,
    require_postgres: bool,
    sqlite_fallback_path: Path | None,
    env_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Validate database URLs with fail-closed semantics when PostgreSQL is required."""
    src = env_map if env_map is not None else os.environ
    app_url = src.get("JYXIA_DATABASE_URL", "").strip()
    worker_url = src.get("JYXIA_WORKER_DATABASE_URL", "").strip()
    migration_url = src.get("JYXIA_MIGRATION_DATABASE_URL", "").strip()

    if require_postgres:
        if not app_url:
            raise RuntimeError(
                "JYXIA_E2E_REQUIRE_POSTGRES=1: missing mandatory JYXIA_DATABASE_URL."
            )
        if not worker_url:
            raise RuntimeError(
                "JYXIA_E2E_REQUIRE_POSTGRES=1: missing mandatory JYXIA_WORKER_DATABASE_URL."
            )
        if not _is_postgres_url(app_url):
            raise RuntimeError(
                "JYXIA_E2E_REQUIRE_POSTGRES=1: JYXIA_DATABASE_URL must be a PostgreSQL URL "
                "(SQLite fallback is strictly forbidden)."
            )
        if not _is_postgres_url(worker_url):
            raise RuntimeError(
                "JYXIA_E2E_REQUIRE_POSTGRES=1: JYXIA_WORKER_DATABASE_URL must be a PostgreSQL URL "
                "(SQLite fallback is strictly forbidden)."
            )
        if migration_url and not _is_postgres_url(migration_url):
            raise RuntimeError(
                "JYXIA_E2E_REQUIRE_POSTGRES=1: JYXIA_MIGRATION_DATABASE_URL must be a PostgreSQL URL."
            )
        return {
            "db_mode": "postgresql",
            "app_db_url": app_url,
            "worker_db_url": worker_url,
            "migration_db_url": migration_url or app_url,
        }

    # Optional PostgreSQL mode when configured without require_postgres flag
    if app_url or worker_url:
        if _is_postgres_url(app_url) or _is_postgres_url(worker_url):
            if not (_is_postgres_url(app_url) and _is_postgres_url(worker_url)):
                raise RuntimeError(
                    "Both JYXIA_DATABASE_URL and JYXIA_WORKER_DATABASE_URL must be PostgreSQL URLs."
                )
            return {
                "db_mode": "postgresql",
                "app_db_url": app_url,
                "worker_db_url": worker_url,
                "migration_db_url": migration_url or app_url,
            }
        if ":memory:" in app_url or ":memory:" in worker_url:
            raise RuntimeError(
                "In-memory SQLite is forbidden for multiprocess E2E harness execution."
            )

    if sqlite_fallback_path is None:
        raise RuntimeError("SQLite fallback path is required when PostgreSQL is not configured.")
    sqlite_url = f"sqlite:///{sqlite_fallback_path.resolve().as_posix()}"
    return {
        "db_mode": "sqlite_file",
        "app_db_url": sqlite_url,
        "worker_db_url": sqlite_url,
        "migration_db_url": sqlite_url,
    }


_REQUIRED_KEYCLOAK_ENV_KEYS: tuple[str, ...] = (
    "JYXIA_KEYCLOAK_E2E_URL",
    "JYXIA_KEYCLOAK_CLIENT_ID",
    "JYXIA_KEYCLOAK_CLIENT_SECRET",
    "JYXIA_KEYCLOAK_MFA_USER_SUB",
    "JYXIA_KEYCLOAK_MFA_USERNAME",
    "JYXIA_KEYCLOAK_MFA_PASSWORD",
    "JYXIA_KEYCLOAK_MFA_TOTP_SECRET",
)


def _resolve_and_validate_keycloak_config(
    *,
    require_keycloak: bool,
    require_postgres: bool,
    env_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Validate OIDC/Keycloak configuration with fail-closed semantics when Keycloak is required."""
    src = env_map if env_map is not None else os.environ
    kc_url = src.get("JYXIA_KEYCLOAK_E2E_URL", "").strip().rstrip("/")

    if require_keycloak:
        if not require_postgres:
            raise RuntimeError(
                "JYXIA_E2E_REQUIRE_KEYCLOAK=1 requires JYXIA_E2E_REQUIRE_POSTGRES=1 "
                "(SQLite or pre-seeded fallback is strictly forbidden)."
            )
        for key in _REQUIRED_KEYCLOAK_ENV_KEYS:
            if not src.get(key, "").strip():
                raise RuntimeError(
                    f"JYXIA_E2E_REQUIRE_KEYCLOAK=1: missing mandatory {key}."
                )
        if not (kc_url.startswith("http://") or kc_url.startswith("https://")):
            raise RuntimeError(
                "JYXIA_E2E_REQUIRE_KEYCLOAK=1: JYXIA_KEYCLOAK_E2E_URL must be an HTTP/HTTPS OIDC issuer URL."
            )
        return {
            "auth_mode": "keycloak_oidc_mfa",
            "oidc_enabled": True,
            "oidc_issuer": kc_url,
            "oidc_client_id": src["JYXIA_KEYCLOAK_CLIENT_ID"].strip(),
            "oidc_client_secret": src["JYXIA_KEYCLOAK_CLIENT_SECRET"].strip(),
            "mfa_user_sub": src["JYXIA_KEYCLOAK_MFA_USER_SUB"].strip(),
            "mfa_username": src["JYXIA_KEYCLOAK_MFA_USERNAME"].strip(),
        }

    if kc_url:
        for key in _REQUIRED_KEYCLOAK_ENV_KEYS:
            if not src.get(key, "").strip():
                raise RuntimeError(
                    f"JYXIA_KEYCLOAK_E2E_URL is set but mandatory {key} is missing."
                )
        if not (kc_url.startswith("http://") or kc_url.startswith("https://")):
            raise RuntimeError(
                "JYXIA_KEYCLOAK_E2E_URL must be an HTTP/HTTPS OIDC issuer URL."
            )
        return {
            "auth_mode": "keycloak_oidc_mfa",
            "oidc_enabled": True,
            "oidc_issuer": kc_url,
            "oidc_client_id": src["JYXIA_KEYCLOAK_CLIENT_ID"].strip(),
            "oidc_client_secret": src["JYXIA_KEYCLOAK_CLIENT_SECRET"].strip(),
            "mfa_user_sub": src["JYXIA_KEYCLOAK_MFA_USER_SUB"].strip(),
            "mfa_username": src["JYXIA_KEYCLOAK_MFA_USERNAME"].strip(),
        }

    return {
        "auth_mode": "preseeded_bff_session",
        "oidc_enabled": False,
        "oidc_issuer": "https://idp.jyxia.local/realms/e2e",
        "oidc_client_id": None,
        "oidc_client_secret": None,
        "mfa_user_sub": None,
        "mfa_username": None,
    }


def _verify_keycloak_environment(*, oidc_issuer: str) -> dict[str, Any]:
    """Actively probe live Keycloak OIDC discovery and JWKS endpoints before starting harness."""
    discovery_url = f"{oidc_issuer.rstrip('/')}/.well-known/openid-configuration"
    try:
        with urllib.request.urlopen(discovery_url, timeout=5.0) as resp:
            if resp.status != 200:
                raise RuntimeError(
                    f"Keycloak OIDC discovery returned HTTP {resp.status} at {discovery_url}"
                )
            disc = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        raise RuntimeError(
            f"Failed to reach live Keycloak 26.8.2 OIDC discovery at {discovery_url}: {exc}"
        ) from exc

    actual_issuer = str(disc.get("issuer") or "").strip().rstrip("/")
    if actual_issuer != oidc_issuer.rstrip("/"):
        raise RuntimeError(
            f"Keycloak issuer mismatch: expected '{oidc_issuer}', got '{actual_issuer}'."
        )
    pkce_methods = disc.get("code_challenge_methods_supported") or []
    if "S256" not in pkce_methods:
        raise RuntimeError(
            f"Keycloak discovery does not advertise PKCE S256 support: {pkce_methods}"
        )
    jwks_uri = str(disc.get("jwks_uri") or "").strip()
    if not jwks_uri:
        raise RuntimeError("Keycloak discovery payload missing jwks_uri.")
    try:
        with urllib.request.urlopen(jwks_uri, timeout=5.0) as jresp:
            jwks = json.loads(jresp.read().decode("utf-8"))
            keys = jwks.get("keys") or []
            if not keys:
                raise RuntimeError("Keycloak JWKS endpoint returned empty keys list.")
    except Exception as exc:
        raise RuntimeError(f"Failed to verify Keycloak JWKS at {jwks_uri}: {exc}") from exc

    return {
        "oidc_issuer": actual_issuer,
        "authorization_endpoint": disc.get("authorization_endpoint"),
        "token_endpoint": disc.get("token_endpoint"),
        "jwks_keys_count": len(keys),
        "pkce_s256_verified": True,
    }


def _verify_postgres_environment(
    *,
    app_engine: Engine,
    worker_db_url: str,
    migration_db_url: str,
) -> dict[str, Any]:
    """Actively verify PostgreSQL 16, least-privilege roles, NOBYPASSRLS, FORCE RLS, and Alembic head."""
    with app_engine.connect() as app_conn:
        app_row = app_conn.execute(
            text(
                "SELECT current_user, "
                "current_setting('server_version_num')::int, "
                "current_setting('server_version')"
            )
        ).first()
        if app_row is None:
            raise RuntimeError("Failed to query PostgreSQL identity on JYXIA_DATABASE_URL.")
        app_user, pg_version_num, pg_version_str = (
            str(app_row[0]),
            int(app_row[1]),
            str(app_row[2]),
        )
        if app_user != "jyxia_app":
            raise RuntimeError(
                f"Expected backend connection user 'jyxia_app', but connected as '{app_user}'."
            )
        if not (160000 <= pg_version_num < 170000):
            raise RuntimeError(
                f"Expected PostgreSQL 16 (160000..169999), got server_version_num={pg_version_num}."
            )

        role_flags = app_conn.execute(
            text(
                "SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls "
                "FROM pg_roles WHERE rolname = current_user"
            )
        ).first()
        if role_flags is None or any(bool(flag) for flag in role_flags):
            raise RuntimeError(
                f"Role 'jyxia_app' has excessive privileges (expected all false): {role_flags}"
            )

        for table_name in REQUIRED_FORCE_RLS_TABLES:
            rls_row = app_conn.execute(
                text(
                    "SELECT relrowsecurity, relforcerowsecurity "
                    "FROM pg_class WHERE relname = :tbl"
                ),
                {"tbl": table_name},
            ).first()
            if rls_row != (True, True):
                raise RuntimeError(
                    f"Table '{table_name}' does not enforce ENABLE + FORCE ROW LEVEL SECURITY: {rls_row}"
                )

    app_check_session = create_session_factory(app_engine)()
    try:
        clear_pg_rls_context(app_check_session)
        visible_cases = int(
            app_check_session.execute(text("SELECT count(*) FROM document_cases")).scalar() or 0
        )
        visible_sessions = int(
            app_check_session.execute(text("SELECT count(*) FROM auth_sessions")).scalar() or 0
        )
        if visible_cases != 0 or visible_sessions != 0:
            raise RuntimeError(
                "FORCE ROW LEVEL SECURITY check failed: rows visible without tenant/session context."
            )
    finally:
        app_check_session.close()

    worker_probe_engine = create_db_engine(worker_db_url)
    try:
        with worker_probe_engine.connect() as w_conn:
            w_row = w_conn.execute(
                text(
                    "SELECT current_user, "
                    "current_setting('server_version_num')::int, "
                    "rolsuper, "
                    "rolbypassrls "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            ).first()
            if w_row is None:
                raise RuntimeError("Failed to query PostgreSQL identity on JYXIA_WORKER_DATABASE_URL.")
            worker_user, w_ver_num, w_super, w_bypass = (
                str(w_row[0]),
                int(w_row[1]),
                bool(w_row[2]),
                bool(w_row[3]),
            )
            if worker_user != "jyxia_worker":
                raise RuntimeError(
                    f"Expected worker connection user 'jyxia_worker', but connected as '{worker_user}'."
                )
            if not (160000 <= w_ver_num < 170000):
                raise RuntimeError(
                    f"Expected PostgreSQL 16 on worker connection, got {w_ver_num}."
                )
            if w_super or w_bypass:
                raise RuntimeError(
                    f"Role 'jyxia_worker' must not have superuser or bypassrls: super={w_super}, bypass={w_bypass}"
                )
    finally:
        worker_probe_engine.dispose()

    mig_probe_engine = create_db_engine(migration_db_url)
    try:
        with mig_probe_engine.connect() as m_conn:
            alembic_ver = str(
                m_conn.execute(text("SELECT version_num FROM alembic_version")).scalar() or ""
            ).strip()
            if alembic_ver != EXPECTED_ALEMBIC_HEAD:
                raise RuntimeError(
                    f"Expected Alembic migration head '{EXPECTED_ALEMBIC_HEAD}', got '{alembic_ver}'."
                )
    finally:
        mig_probe_engine.dispose()

    return {
        "db_mode": "postgresql",
        "backend_db_user": app_user,
        "worker_db_user": worker_user,
        "pg_server_version_num": pg_version_num,
        "pg_server_version": pg_version_str,
        "app_rolbypassrls": False,
        "worker_rolbypassrls": False,
        "force_rls_verified": True,
        "force_rls_tables_count": len(REQUIRED_FORCE_RLS_TABLES),
        "alembic_version": alembic_ver,
    }


def _bind_process_to_windows_kill_on_close_job(pid: int) -> Any | None:
    """Bind child process to a Win32 Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        job_handle = kernel32.CreateJobObjectW(None, None)
        if not job_handle:
            return None

        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(
            job_handle,
            9,  # JobObjectExtendedLimitInformation
            ctypes.byref(info),
            ctypes.sizeof(info),
        ):
            kernel32.CloseHandle(job_handle)
            return None

        proc_handle = kernel32.OpenProcess(0x0100 | 0x0001, False, int(pid))
        if not proc_handle:
            kernel32.CloseHandle(job_handle)
            return None
        try:
            if not kernel32.AssignProcessToJobObject(job_handle, proc_handle):
                kernel32.CloseHandle(job_handle)
                return None
        finally:
            kernel32.CloseHandle(proc_handle)

        _ACTIVE_WIN_JOB_HANDLES.append(job_handle)
        return job_handle
    except Exception:
        return None


def _build_worker_subprocess_env(
    *,
    app_db_url: str,
    worker_db_url: str,
    storage_dir: Path,
    settings: Settings,
    worker_id: str,
) -> dict[str, str]:
    """Construct an explicit minimal environment for `python -m app.worker`."""
    worker_env: dict[str, str] = {}
    for key in _ESSENTIAL_OS_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            worker_env[key] = val

    worker_env.update(
        {
            "PYTHONPATH": str(BACKEND_DIR),
            "PYTHONSAFEPATH": "1",
            "PYTHONUNBUFFERED": "1",
            "JYXIA_ENV": "test",
            "JYXIA_WORKER_ENABLED": "true",
            "JYXIA_WORKER_ID": worker_id,
            "JYXIA_WORKER_DATABASE_URL": worker_db_url,
            "JYXIA_DATABASE_URL": app_db_url,
            "JYXIA_STORAGE_ROOT": str(storage_dir),
            "JYXIA_ALLOW_LOCAL_SYNTHETIC_STORAGE": "true",
            "JYXIA_WORKER_POLL_INTERVAL_SECONDS": "0.15",
            "JYXIA_SESSION_SECRET": settings.session_secret,
            "JYXIA_CSRF_SECRET": settings.csrf_secret,
            "JYXIA_LOG_LEVEL": "INFO",
        }
    )
    return worker_env


def _read_worker_log_tail(log_path: Path | None, *, max_chars: int = 4000) -> str:
    if log_path is None or not log_path.exists():
        return "<no worker log available>"
    try:
        text_content = log_path.read_text(encoding="utf-8", errors="replace")
        return text_content[-max_chars:] if len(text_content) > max_chars else text_content
    except Exception as exc:
        return f"<failed to read worker log: {exc}>"


class _GracefulShutdownInterrupted(Exception):
    """Raised when a termination signal arrives while waiting for queue drainage before HTTP server start."""


class _GracefulHarnessServer(uvicorn.Server):
    """Uvicorn Server subclass whose `capture_signals` does not call `signal.raise_signal(SIGTERM)`
    with `SIG_DFL` on exit, ensuring `server.run()` always returns to the caller's `finally:` block."""

    @contextlib.contextmanager
    def capture_signals(self):
        yield


def _parse_linux_proc_stat_content(raw_stat: str) -> dict[str, Any] | None:
    """Parse `/proc/<pid>/stat` content safely even when `(comm)` contains spaces or parentheses."""
    text_val = raw_stat.strip()
    if not text_val:
        return None
    lpar = text_val.find("(")
    rpar = text_val.rfind(")")
    if lpar <= 0 or rpar <= lpar or rpar + 2 > len(text_val):
        return None
    try:
        pid_val = int(text_val[:lpar].strip())
        comm_val = text_val[lpar + 1 : rpar]
        rest = text_val[rpar + 2 :].split()
        if len(rest) < 20:
            return None
        state_code = rest[0]
        ppid_val = int(rest[1])
        starttime_ticks = int(rest[19])
        return {
            "pid": pid_val,
            "comm": comm_val,
            "state": state_code,
            "ppid": ppid_val,
            "starttime_ticks": starttime_ticks,
        }
    except Exception:
        return None


def _capture_pid_identity(
    pid: int | None,
    *,
    expected_cmdline_token: str | None = None,
    proc_root: Path | None = None,
) -> dict[str, Any]:
    """Capture immutable OS process identity attributes at startup to detect PID reuse later."""
    if pid is None or int(pid) <= 0:
        return {"pid": pid, "platform": sys.platform}
    target_pid = int(pid)
    identity: dict[str, Any] = {
        "pid": target_pid,
        "platform": sys.platform,
        "expected_cmdline_token": expected_cmdline_token,
        "proc_starttime_ticks": None,
        "proc_cmdline": None,
        "win32_creation_time": None,
    }
    effective_proc_root = proc_root if proc_root is not None else Path("/proc")
    if proc_root is not None or (
        sys.platform.startswith("linux") and effective_proc_root.is_dir()
    ):
        stat_path = effective_proc_root / str(target_pid) / "stat"
        cmdline_path = effective_proc_root / str(target_pid) / "cmdline"
        try:
            parsed = _parse_linux_proc_stat_content(
                stat_path.read_text(encoding="utf-8", errors="replace")
            )
            if parsed is not None:
                identity["proc_starttime_ticks"] = int(parsed["starttime_ticks"])
        except Exception:
            pass
        try:
            raw_cmd = cmdline_path.read_bytes()
            identity["proc_cmdline"] = (
                raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            )
        except Exception:
            pass
    elif sys.platform == "win32":
        try:
            import ctypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, target_pid)
            if handle:
                try:
                    ct = ctypes.c_ulonglong(0)
                    et = ctypes.c_ulonglong(0)
                    kt = ctypes.c_ulonglong(0)
                    ut = ctypes.c_ulonglong(0)
                    if kernel32.GetProcessTimes(
                        handle,
                        ctypes.byref(ct),
                        ctypes.byref(et),
                        ctypes.byref(kt),
                        ctypes.byref(ut),
                    ):
                        identity["win32_creation_time"] = int(ct.value)
                finally:
                    kernel32.CloseHandle(handle)
        except Exception:
            pass
    return identity


def _inspect_pid_state(
    pid: int | None,
    expected_identity: dict[str, Any] | None = None,
    *,
    proc_root: Path | None = None,
) -> dict[str, Any]:
    """Inspect OS process state, differentiating active, zombie ('Z'), terminated, and reused PID."""
    if pid is None or int(pid) <= 0:
        return {
            "pid": pid,
            "classification": "terminated",
            "alive": False,
            "zombie": False,
            "pid_reused": False,
            "detail": "invalid_or_missing_pid",
        }
    target_pid = int(pid)
    effective_proc_root = proc_root if proc_root is not None else Path("/proc")
    use_procfs = proc_root is not None or (
        sys.platform.startswith("linux") and effective_proc_root.is_dir()
    )

    if use_procfs:
        stat_path = effective_proc_root / str(target_pid) / "stat"
        cmdline_path = effective_proc_root / str(target_pid) / "cmdline"
        try:
            raw_stat = stat_path.read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, ProcessLookupError, NotADirectoryError):
            return {
                "pid": target_pid,
                "classification": "terminated",
                "alive": False,
                "zombie": False,
                "pid_reused": False,
                "detail": "proc_stat_not_found",
            }
        except PermissionError:
            pass
        else:
            parsed = _parse_linux_proc_stat_content(raw_stat)
            if parsed is None:
                return {
                    "pid": target_pid,
                    "classification": "terminated",
                    "alive": False,
                    "zombie": False,
                    "pid_reused": False,
                    "detail": "proc_stat_unparseable",
                }
            cmdline_val = ""
            try:
                raw_cmd = cmdline_path.read_bytes()
                cmdline_val = (
                    raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
                )
            except Exception:
                cmdline_val = ""

            exp_start = (
                expected_identity.get("proc_starttime_ticks")
                if isinstance(expected_identity, dict)
                else None
            )
            if exp_start is not None and int(exp_start) != int(parsed["starttime_ticks"]):
                return {
                    "pid": target_pid,
                    "classification": "pid_reused",
                    "alive": False,
                    "zombie": False,
                    "pid_reused": True,
                    "proc_state": parsed["state"],
                    "ppid": parsed["ppid"],
                    "starttime_ticks": parsed["starttime_ticks"],
                    "expected_starttime_ticks": int(exp_start),
                    "cmdline": cmdline_val,
                }

            exp_token = (
                expected_identity.get("expected_cmdline_token")
                if isinstance(expected_identity, dict)
                else None
            )
            state_code = str(parsed["state"])
            if state_code == "Z":
                return {
                    "pid": target_pid,
                    "classification": "zombie",
                    "alive": False,
                    "zombie": True,
                    "pid_reused": False,
                    "proc_state": state_code,
                    "ppid": parsed["ppid"],
                    "starttime_ticks": parsed["starttime_ticks"],
                    "cmdline": cmdline_val,
                }
            if state_code in {"X", "x"}:
                return {
                    "pid": target_pid,
                    "classification": "terminated",
                    "alive": False,
                    "zombie": False,
                    "pid_reused": False,
                    "proc_state": state_code,
                    "ppid": parsed["ppid"],
                    "starttime_ticks": parsed["starttime_ticks"],
                }
            if exp_start is None and exp_token and cmdline_val and exp_token not in cmdline_val:
                return {
                    "pid": target_pid,
                    "classification": "pid_reused",
                    "alive": False,
                    "zombie": False,
                    "pid_reused": True,
                    "proc_state": state_code,
                    "ppid": parsed["ppid"],
                    "starttime_ticks": parsed["starttime_ticks"],
                    "cmdline": cmdline_val,
                }
            return {
                "pid": target_pid,
                "classification": "active",
                "alive": True,
                "zombie": False,
                "pid_reused": False,
                "proc_state": state_code,
                "ppid": parsed["ppid"],
                "starttime_ticks": parsed["starttime_ticks"],
                "cmdline": cmdline_val,
            }

    if sys.platform == "win32":
        try:
            import ctypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            SYNCHRONIZE = 0x00100000
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = kernel32.OpenProcess(
                SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, target_pid
            )
            if not handle:
                return {
                    "pid": target_pid,
                    "classification": "terminated",
                    "alive": False,
                    "zombie": False,
                    "pid_reused": False,
                    "detail": "win32_open_process_failed",
                }
            try:
                WAIT_OBJECT_0 = 0x00000000
                res = kernel32.WaitForSingleObject(handle, 0)
                if res == WAIT_OBJECT_0:
                    return {
                        "pid": target_pid,
                        "classification": "terminated",
                        "alive": False,
                        "zombie": False,
                        "pid_reused": False,
                        "detail": "win32_wait_signaled",
                    }
                ct = ctypes.c_ulonglong(0)
                et = ctypes.c_ulonglong(0)
                kt = ctypes.c_ulonglong(0)
                ut = ctypes.c_ulonglong(0)
                creation_time: int | None = None
                if kernel32.GetProcessTimes(
                    handle,
                    ctypes.byref(ct),
                    ctypes.byref(et),
                    ctypes.byref(kt),
                    ctypes.byref(ut),
                ):
                    creation_time = int(ct.value)
                exp_ct = (
                    expected_identity.get("win32_creation_time")
                    if isinstance(expected_identity, dict)
                    else None
                )
                if (
                    exp_ct is not None
                    and creation_time is not None
                    and int(exp_ct) != creation_time
                ):
                    return {
                        "pid": target_pid,
                        "classification": "pid_reused",
                        "alive": False,
                        "zombie": False,
                        "pid_reused": True,
                        "win32_creation_time": creation_time,
                        "expected_win32_creation_time": int(exp_ct),
                    }
                return {
                    "pid": target_pid,
                    "classification": "active",
                    "alive": True,
                    "zombie": False,
                    "pid_reused": False,
                    "win32_creation_time": creation_time,
                }
            finally:
                kernel32.CloseHandle(handle)
        except Exception as exc:
            return {
                "pid": target_pid,
                "classification": "terminated",
                "alive": False,
                "zombie": False,
                "pid_reused": False,
                "detail": f"win32_error:{exc}",
            }

    try:
        os.kill(target_pid, 0)
        return {
            "pid": target_pid,
            "classification": "active",
            "alive": True,
            "zombie": False,
            "pid_reused": False,
        }
    except ProcessLookupError:
        return {
            "pid": target_pid,
            "classification": "terminated",
            "alive": False,
            "zombie": False,
            "pid_reused": False,
        }
    except PermissionError:
        return {
            "pid": target_pid,
            "classification": "active",
            "alive": True,
            "zombie": False,
            "pid_reused": False,
        }


def _start_worker_subprocess(
    *,
    app_db_url: str,
    worker_db_url: str,
    storage_dir: Path,
    settings: Settings,
    worker_id: str,
    log_path: Path,
    poll_interval_seconds: float = 0.15,
) -> tuple[Any, TextIO, dict[str, Any]]:
    log_fh = open(log_path, "w+", encoding="utf-8")
    worker_env = _build_worker_subprocess_env(
        app_db_url=app_db_url,
        worker_db_url=worker_db_url,
        storage_dir=storage_dir,
        settings=settings,
        worker_id=worker_id,
    )
    worker_env["JYXIA_WORKER_POLL_INTERVAL_SECONDS"] = str(poll_interval_seconds)
    proc = subprocess.Popen(
        [sys.executable, "-m", "app.worker"],
        cwd=str(BACKEND_DIR),
        env=worker_env,
        stdin=subprocess.DEVNULL,
        stdout=log_fh,
        stderr=subprocess.STDOUT,
    )
    _bind_process_to_windows_kill_on_close_job(proc.pid)

    # Confirm the worker process did not fail immediately on startup/import
    time.sleep(0.25)
    if proc.poll() is not None:
        log_fh.flush()
        tail = _read_worker_log_tail(log_path)
        log_fh.close()
        raise RuntimeError(
            f"Worker subprocess exited immediately during startup (code={proc.returncode}).\n"
            f"Worker log:\n{tail}"
        )
    worker_identity = _capture_pid_identity(
        proc.pid,
        expected_cmdline_token="app.worker",
    )
    return proc, log_fh, worker_identity


def _stop_worker_subprocess(
    proc: Any | None,
    log_fh: TextIO | None,
    *,
    timeout_seconds: float = 5.0,
    kill_timeout_seconds: float = 3.0,
    expected_identity: dict[str, Any] | None = None,
) -> dict[str, Any]:
    worker_pid: int | None = getattr(proc, "pid", None) if proc is not None else None
    result: dict[str, Any] = {
        "worker_pid": worker_pid,
        "worker_shutdown_requested": False,
        "worker_shutdown_confirmed": False,
        "worker_forced_kill": False,
        "worker_exit_code": None,
        "worker_process_alive": False,
        "worker_pid_state": "terminated",
    }
    try:
        if proc is not None:
            result["worker_shutdown_requested"] = True
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=timeout_seconds)
                except Exception:
                    result["worker_forced_kill"] = True
                    proc.kill()
                    proc.wait(timeout=kill_timeout_seconds)

            exit_code = proc.poll()
            if exit_code is None:
                with contextlib.suppress(Exception):
                    proc.wait(timeout=1.0)
                exit_code = proc.poll()

            # Wait briefly for kernel process table / procfs entry to settle
            settle_deadline = time.monotonic() + 2.0
            pid_state = _inspect_pid_state(worker_pid, expected_identity)
            while (
                pid_state["alive"] or pid_state["zombie"]
            ) and time.monotonic() < settle_deadline:
                if hasattr(os, "waitpid") and worker_pid is not None:
                    with contextlib.suppress(Exception):
                        os.waitpid(int(worker_pid), getattr(os, "WNOHANG", 1))
                with contextlib.suppress(Exception):
                    proc.wait(timeout=0.1)
                time.sleep(0.05)
                pid_state = _inspect_pid_state(worker_pid, expected_identity)

            is_alive_or_zombie = bool(pid_state["alive"] or pid_state["zombie"])
            result["worker_exit_code"] = exit_code
            result["worker_pid_state"] = str(pid_state["classification"])
            result["worker_process_alive"] = is_alive_or_zombie
            result["worker_shutdown_confirmed"] = bool(
                exit_code is not None and not is_alive_or_zombie
            )
            if exit_code is None or is_alive_or_zombie:
                raise RuntimeError(
                    f"Worker subprocess PID {worker_pid} failed to terminate cleanly: "
                    f"result={result}, pid_state={pid_state}"
                )
    finally:
        if log_fh is not None:
            with contextlib.suppress(Exception):
                log_fh.flush()
                log_fh.close()
    return result


def _inspect_cases_queue_snapshot(
    session: Session,
    ctx: TenantContext,
    case_expectations: dict[str, dict[str, Any]],
) -> tuple[bool, dict[str, Any]]:
    """Inspect queue and assessment state for target cases under authenticated tenant RLS context."""
    apply_pg_identity_context(session, session_token_hash=ctx.session_token_hash)
    apply_pg_rls_context(
        session,
        organization_id=ctx.organization_id,
        user_id=ctx.actor_user_id,
    )

    all_ready = True
    cases_report: dict[str, Any] = {}

    for case_id, exp in case_expectations.items():
        runs_rows, _ = ProcessingQueueRepository.list_case_runs(
            session,
            ctx,
            case_id=case_id,
            limit=200,
            offset=0,
        )
        runs = [r for r, _, _ in runs_rows]
        active_runs = [
            r.id for r in runs if r.status in ACTIVE_PROCESSING_STATUSES or r.status == "pending"
        ]
        active_leases = [
            r.id
            for r in runs
            if r.lease_token_hash is not None
            or r.lease_expires_at is not None
            or r.status == ProcessingStatus.RUNNING.value
        ]
        failed_runs = [
            {
                "run_id": r.id,
                "step_type": r.step_type,
                "status": r.status,
                "error_code": r.last_error_code,
                "error_detail": r.last_error_detail,
            }
            for r in runs
            if r.status in (ProcessingStatus.FAILED.value, ProcessingStatus.CANCELLED.value)
        ]
        succeeded_by_step: dict[str, int] = {
            ProcessingStepType.VERIFY_OBJECT_INTEGRITY.value: 0,
            ProcessingStepType.EXTRACT_PDF_TEXT.value: 0,
            ProcessingStepType.COMPARE_CONSISTENCY.value: 0,
        }
        for r in runs:
            if r.status == ProcessingStatus.SUCCEEDED.value and r.step_type in succeeded_by_step:
                succeeded_by_step[r.step_type] += 1

        assessments_rows, assessments_total = (
            ProcessingQueueRepository.list_case_consistency_assessments(
                session,
                ctx,
                case_id=case_id,
                limit=50,
                offset=0,
            )
        )
        latest_assessment = assessments_rows[0][0] if assessments_rows else None
        latest_readiness = latest_assessment.readiness_state if latest_assessment else None
        latest_seq = int(latest_assessment.assessment_sequence) if latest_assessment else 0
        latest_hrc = bool(latest_assessment.human_review_completed) if latest_assessment else False

        exp_docs = int(exp.get("expected_docs", 2))
        min_assessments = int(exp.get("min_assessments", 1))
        exp_readiness = exp.get("expected_readiness")
        exp_hrc = exp.get("expected_human_review_completed")

        steps_ok = (
            succeeded_by_step[ProcessingStepType.VERIFY_OBJECT_INTEGRITY.value] >= exp_docs
            and succeeded_by_step[ProcessingStepType.EXTRACT_PDF_TEXT.value] >= exp_docs
            and succeeded_by_step[ProcessingStepType.COMPARE_CONSISTENCY.value] >= min_assessments
        )
        assessments_ok = (
            assessments_total >= min_assessments
            and (exp_readiness is None or latest_readiness == exp_readiness)
            and (exp_hrc is None or latest_hrc is bool(exp_hrc))
        )
        case_ok = (
            len(active_runs) == 0
            and len(active_leases) == 0
            and len(failed_runs) == 0
            and steps_ok
            and assessments_ok
        )
        if not case_ok:
            all_ready = False

        cases_report[case_id] = {
            "case_code": exp.get("case_code"),
            "drained": case_ok,
            "total_runs": len(runs),
            "active_runs": active_runs,
            "active_leases": active_leases,
            "failed_runs": failed_runs,
            "succeeded_by_step": succeeded_by_step,
            "assessments_total": assessments_total,
            "latest_assessment_sequence": latest_seq,
            "latest_readiness_state": latest_readiness,
            "latest_human_review_completed": latest_hrc,
        }

    return all_ready, cases_report


def wait_for_cases_queue_drained(
    *,
    app_factory: sessionmaker[Session],
    ctx: TenantContext,
    case_expectations: dict[str, dict[str, Any]],
    worker_proc: Any | None = None,
    worker_log_path: Path | None = None,
    timeout_seconds: float = 25.0,
    poll_interval_seconds: float = 0.15,
    should_abort: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Poll database until all expected case runs are terminal, lease-free, and assessments exist."""
    deadline = time.monotonic() + timeout_seconds
    last_snapshot: dict[str, Any] = {}

    while time.monotonic() < deadline:
        if should_abort is not None and should_abort():
            raise _GracefulShutdownInterrupted("Shutdown signal received while draining queue.")
        if worker_proc is not None and worker_proc.poll() is not None:
            tail = _read_worker_log_tail(worker_log_path)
            raise RuntimeError(
                f"Worker subprocess terminated unexpectedly while draining queue "
                f"(exit_code={worker_proc.returncode}).\nWorker log:\n{tail}"
            )

        session = app_factory()
        try:
            ready, last_snapshot = _inspect_cases_queue_snapshot(
                session, ctx, case_expectations
            )
            if ready:
                return last_snapshot
        finally:
            session.rollback()
            session.close()

        if should_abort is not None and should_abort():
            raise _GracefulShutdownInterrupted("Shutdown signal received while draining queue.")
        time.sleep(poll_interval_seconds)

    tail = _read_worker_log_tail(worker_log_path)
    raise RuntimeError(
        f"Timeout ({timeout_seconds}s) waiting for processing queue to drain.\n"
        f"Cases diagnostic: {json.dumps(last_snapshot, ensure_ascii=False)}\n"
        f"Worker log tail:\n{tail}"
    )


_REQUIRED_RLS_SCENARIO_NAMES: tuple[str, ...] = (
    "valid_session_correct_context",
    "revoked_by_logout",
    "revoked_by_rotation",
    "nonexistent_session",
    "invalid_hash",
    "unauthorized_organization",
    "forged_tenant_context",
)


def _extract_pg_exception_details(exc: BaseException) -> tuple[str | None, str]:
    """Extract (sqlstate, primary_message) from a SQLAlchemy DBAPIError / psycopg exception."""
    orig = getattr(exc, "orig", None) if isinstance(exc, DBAPIError) else None
    target = orig if orig is not None else exc
    sqlstate = getattr(target, "sqlstate", None) or getattr(target, "pgcode", None)
    if sqlstate is not None:
        sqlstate = str(sqlstate).strip().upper()
    diag = getattr(target, "diag", None)
    primary = getattr(diag, "message_primary", None) if diag is not None else None
    if primary:
        return sqlstate, str(primary).strip()
    raw_msg = str(target).strip()
    first_line = raw_msg.splitlines()[0].strip() if raw_msg else ""
    return sqlstate, first_line


def _validate_pg_definer_rejection_exception(
    exc: BaseException,
    *,
    expected_message_substring: str,
) -> dict[str, Any]:
    """Validate that a PostgreSQL SECURITY DEFINER exception is strictly a P0001 auth/authz rejection.

    Re-raises the exception if it is not a DBAPIError, if the connection was invalidated, if
    SQLSTATE != 'P0001', if it is a sequence/hash mismatch, or if the primary message does not
    contain the expected rejection reason.
    """
    if not isinstance(exc, DBAPIError) or getattr(exc, "connection_invalidated", False):
        raise exc
    sqlstate, primary_msg = _extract_pg_exception_details(exc)
    lower_msg = primary_msg.lower()
    if (
        sqlstate != "P0001"
        or "Audit append rejected:" not in primary_msg
        or expected_message_substring not in primary_msg
        or "sequence mismatch" in lower_msg
        or "prev_event_hash mismatch" in lower_msg
    ):
        raise RuntimeError(
            f"Unexpected PostgreSQL exception during SECURITY DEFINER audit probe: "
            f"sqlstate={sqlstate!r}, message={primary_msg!r}, expected={expected_message_substring!r}"
        ) from exc
    return {
        "blocked": True,
        "sqlstate": sqlstate,
        "expected_message": expected_message_substring,
        "actual_message": primary_msg,
    }


def _validate_pg_rls_with_check_exception(exc: BaseException) -> dict[str, Any]:
    """Validate that a cross-tenant INSERT failure is strictly a PostgreSQL RLS WITH CHECK violation (42501)."""
    if not isinstance(exc, DBAPIError) or getattr(exc, "connection_invalidated", False):
        raise exc
    sqlstate, primary_msg = _extract_pg_exception_details(exc)
    if sqlstate != "42501" or "row-level security policy" not in primary_msg.lower():
        raise RuntimeError(
            f"Unexpected PostgreSQL exception during RLS WITH CHECK probe: "
            f"sqlstate={sqlstate!r}, message={primary_msg!r}"
        ) from exc
    return {
        "blocked": True,
        "sqlstate": sqlstate,
        "expected_message": "new row violates row-level security policy",
        "actual_message": primary_msg,
    }


def _build_valid_audit_append_params(
    app_sess: Session,
    *,
    target_org: str,
    actor_user: str,
    session_token_hash: str | None = None,
    event_type: str = "RLS_AUDIT_PROBE",
) -> dict[str, Any]:
    """Query the current tenant audit head as jyxia_app under valid tenant/session context and compute parameters."""
    clear_pg_rls_context(app_sess)
    apply_pg_rls_context(
        app_sess,
        organization_id=target_org,
        user_id=actor_user,
        session_token_hash=session_token_hash,
    )
    head_row = app_sess.execute(
        text(
            "SELECT sequence_number, event_hash "
            "FROM public.audit_events "
            "WHERE organization_id = :org_id "
            "ORDER BY sequence_number DESC "
            "LIMIT 1"
        ),
        {"org_id": target_org},
    ).first()
    app_sess.rollback()
    next_seq = 1 if head_row is None else int(head_row[0]) + 1
    prev_hash = GENESIS_AUDIT_HASH if head_row is None else str(head_row[1])
    now_ts = datetime.now(timezone.utc)
    payload_dict = {
        "probe": True,
        "administrative_only": True,
        "clinical_approval": False,
    }
    ev_hash = compute_audit_event_hash(
        schema_version=AUDIT_SCHEMA_VERSION,
        organization_id=target_org,
        sequence_number=next_seq,
        actor_user_id=actor_user,
        event_type=event_type,
        target_entity_type="organization",
        target_entity_id=target_org,
        created_at=now_ts,
        payload_json=payload_dict,
        prev_event_hash=prev_hash,
    )
    return {
        "p_id": new_uuid(),
        "p_organization_id": target_org,
        "p_schema_version": AUDIT_SCHEMA_VERSION,
        "p_sequence_number": next_seq,
        "p_actor_user_id": actor_user,
        "p_event_type": event_type,
        "p_target_entity_type": "organization",
        "p_target_entity_id": target_org,
        "p_payload_json": json.dumps(payload_dict, ensure_ascii=True),
        "p_prev_event_hash": prev_hash,
        "p_event_hash": ev_hash,
        "p_created_at": now_ts,
    }


def _build_not_applicable_sqlite_rls_matrix() -> dict[str, Any]:
    """Return explicit non-executed RLS matrix metadata when running in local SQLite mode."""
    return {
        "status": "not_applicable_sqlite",
        "backend": "sqlite",
        "current_user": "sqlite_local",
        "force_rls_validated": False,
        "scenarios": {
            name: {
                "status": "not_applicable_sqlite",
                "backend": "sqlite",
                "current_user": "sqlite_local",
                "query_or_function": None,
                "rows_returned": None,
                "sqlstate": None,
                "expected_message": None,
                "evidence": "PostgreSQL RLS is not applicable to SQLite and was not executed.",
            }
            for name in _REQUIRED_RLS_SCENARIO_NAMES
        },
        "forged_tenant_controls": {
            "session_gate_without_guc_blocked": "not_applicable_sqlite",
            "same_tenant_read_with_forged_guc": "not_applicable_sqlite",
            "cross_tenant_read_with_forged_guc_blocked": "not_applicable_sqlite",
            "valid_session_forged_cross_org_guc_blocked": "not_applicable_sqlite",
            "forged_user_membership_blocked": "not_applicable_sqlite",
            "cross_tenant_write_blocked": "not_applicable_sqlite",
            "unauthorized_audit_append_blocked": "not_applicable_sqlite",
        },
    }


UI_UPLOAD_CASE_CODE = "CASO-UI-UPLOAD-336"
UI_UPLOAD_FILENAME = "solicitacao-ui-upload-336.pdf"
SECONDARY_ORG_CASE_CODE = "CASO-ORG2-ISOLADO"


def _recent_iso_date(days_ago: int) -> str:
    return (datetime.now(timezone.utc).date() - timedelta(days=days_ago)).isoformat()


def _build_ui_upload_synthetic_pdf() -> tuple[bytes, str]:
    pdf_bytes = _build_synthetic_selectable_pdf(
        [
            "Tipo: solicitacao",
            "Subfamilia: oftalmologia",
            "Origem: Ambulatorio Upload UI E2E",
            "Paciente: Beatriz Sintetica Upload",
            "Nascimento: 1982-04-19",
            "Identificador: CPF-SYN-336-UI",
            f"Emissao: {_recent_iso_date(3)}",
            "Procedimento: Facoemulsificacao com implante de lente intraocular",
            "Sistema: TUSS",
            "Codigo: 31309054",
            "Lateralidade: OD",
        ]
    )
    sha256_hex = hashlib.sha256(pdf_bytes).hexdigest()
    return pdf_bytes, sha256_hex


def _seed_harness_data(
    *,
    bootstrap_factory: sessionmaker[Session],
    app_factory: sessionmaker[Session],
    storage: LocalControlledSyntheticStorage,
    settings: Settings,
    session_token: str,
    csrf_token: str,
    run_uid: str,
    auth_cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Bootstrap identity via privileged session, then create cases/documents strictly via app_factory.

    In `keycloak_oidc_mfa` mode, ZERO `auth_sessions` rows are created for the test reviewer user
    (forcing real browser OIDC + PKCE S256 + TOTP MFA authentication). An internal fixture-seeding
    operator account is used strictly for seeding initial cases and polling queue drainage under
    `jyxia_app` FORCE ROW LEVEL SECURITY.
    """
    effective_auth = auth_cfg or {"auth_mode": "preseeded_bff_session", "oidc_enabled": False}
    is_keycloak_oidc = effective_auth.get("auth_mode") == "keycloak_oidc_mfa"

    sess_hash = hmac_token_digest(
        session_token, secret=settings.session_secret, context="session_token"
    )
    csrf_hash = hmac_token_digest(
        csrf_token, secret=settings.csrf_secret, context="csrf_token"
    )
    seed_sess_token = f"internal-seed-operator-session-{run_uid}-{new_uuid()}"
    seed_csrf_token = f"internal-seed-operator-csrf-{run_uid}-{new_uuid()}"
    seed_sess_hash = hmac_token_digest(
        seed_sess_token, secret=settings.session_secret, context="session_token"
    )
    seed_csrf_hash = hmac_token_digest(
        seed_csrf_token, secret=settings.csrf_secret, context="csrf_token"
    )
    seed_b_sess_token = f"internal-seed-operator-orgb-session-{run_uid}-{new_uuid()}"
    seed_b_sess_hash = hmac_token_digest(
        seed_b_sess_token, secret=settings.session_secret, context="session_token"
    )

    oidc_issuer = str(
        effective_auth.get("oidc_issuer") or "https://idp.jyxia.local/realms/e2e"
    ).strip()
    oidc_subject = (
        str(effective_auth["mfa_user_sub"]).strip()
        if is_keycloak_oidc
        else f"sub-e2e-reviewer-335-{run_uid}"
    )
    reviewer_email = (
        f"{effective_auth['mfa_username']}.{run_uid}@jyxia.local"
        if is_keycloak_oidc
        else f"revisor.e2e.{run_uid}@jyxia.local"
    )

    bootstrap_db = bootstrap_factory()
    try:
        # Remove any stale test session or previous external_identity binding for the same OIDC subject
        bootstrap_db.execute(
            text("DELETE FROM auth_sessions WHERE session_token_hash = :h"),
            {"h": sess_hash},
        )
        old_user_ids = [
            str(r[0])
            for r in bootstrap_db.execute(
                text(
                    "SELECT user_id FROM external_identities WHERE issuer = :iss AND subject = :sub"
                ),
                {"iss": oidc_issuer, "sub": oidc_subject},
            ).fetchall()
        ]
        for old_uid in old_user_ids:
            bootstrap_db.execute(
                text("DELETE FROM auth_sessions WHERE user_id = :u"), {"u": old_uid}
            )
            bootstrap_db.execute(
                text("DELETE FROM external_identities WHERE user_id = :u"), {"u": old_uid}
            )
            bootstrap_db.execute(
                text("DELETE FROM organization_memberships WHERE user_id = :u"), {"u": old_uid}
            )

        org = OrganizationRepository.create_organization(
            bootstrap_db,
            slug=f"a-hospital-sintetico-335-{run_uid}",
            name=f"A - Hospital Sintetico JYXIA {run_uid}",
        )
        secondary_org = OrganizationRepository.create_organization(
            bootstrap_db,
            slug=f"b-clinica-isolada-336-{run_uid}",
            name=f"B - Clinica Regional Isolada JYXIA {run_uid}",
        )
        unassociated_org = OrganizationRepository.create_organization(
            bootstrap_db,
            slug=f"c-org-nao-associada-336-{run_uid}",
            name=f"C - Organizacao Externa Nao Associada {run_uid}",
        )

        reviewer = OrganizationRepository.create_user(
            bootstrap_db,
            email=reviewer_email,
            display_name="Dra. Clara Revisora (Sintetica)",
            mfa_enrolled=True,
        )
        OrganizationRepository.assign_membership(
            bootstrap_db,
            TenantContext(organization_id=org.id),
            user_id=reviewer.id,
            role=OrganizationRole.ORG_ADMIN.value,
        )
        OrganizationRepository.assign_membership(
            bootstrap_db,
            TenantContext(organization_id=secondary_org.id),
            user_id=reviewer.id,
            role=OrganizationRole.ORG_ADMIN.value,
        )
        ext = IdentityAndSessionRepository.bind_external_identity(
            bootstrap_db,
            user_id=reviewer.id,
            issuer=oidc_issuer,
            subject=oidc_subject,
            email_at_binding=reviewer.email,
        )

        now = datetime.now(timezone.utc)
        if not is_keycloak_oidc:
            IdentityAndSessionRepository.create_auth_session(
                bootstrap_db,
                user_id=reviewer.id,
                external_identity_id=ext.id,
                active_organization_id=org.id,
                session_token_hash=sess_hash,
                csrf_token_hash=csrf_hash,
                auth_method="oidc_authorization_code_pkce",
                acr="urn:jyxia:loa:mfa",
                amr_json=["pwd", "otp"],
                mfa_verified_at=now,
                oidc_auth_time=now,
                idle_expires_at=now + timedelta(minutes=30),
                absolute_expires_at=now + timedelta(hours=8),
                now=now,
            )

        # Internal harness operator account used strictly for seeding initial fixtures and queue drainage checks
        seed_operator = OrganizationRepository.create_user(
            bootstrap_db,
            email=f"seed.operator.{run_uid}@jyxia.local",
            display_name="Operador Interno de Semeadura E2E",
            mfa_enrolled=True,
        )
        OrganizationRepository.assign_membership(
            bootstrap_db,
            TenantContext(organization_id=org.id),
            user_id=seed_operator.id,
            role=OrganizationRole.ORG_ADMIN.value,
        )
        OrganizationRepository.assign_membership(
            bootstrap_db,
            TenantContext(organization_id=secondary_org.id),
            user_id=seed_operator.id,
            role=OrganizationRole.ORG_ADMIN.value,
        )
        seed_ext = IdentityAndSessionRepository.bind_external_identity(
            bootstrap_db,
            user_id=seed_operator.id,
            issuer="https://idp.jyxia.local/realms/harness-seed",
            subject=f"sub-harness-seed-operator-{run_uid}",
            email_at_binding=seed_operator.email,
        )
        IdentityAndSessionRepository.create_auth_session(
            bootstrap_db,
            user_id=seed_operator.id,
            external_identity_id=seed_ext.id,
            active_organization_id=org.id,
            session_token_hash=seed_sess_hash,
            csrf_token_hash=seed_csrf_hash,
            auth_method="oidc_authorization_code_pkce",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now,
            oidc_auth_time=now,
            idle_expires_at=now + timedelta(minutes=30),
            absolute_expires_at=now + timedelta(hours=8),
            now=now,
        )
        IdentityAndSessionRepository.create_auth_session(
            bootstrap_db,
            user_id=seed_operator.id,
            external_identity_id=seed_ext.id,
            active_organization_id=secondary_org.id,
            session_token_hash=seed_b_sess_hash,
            csrf_token_hash=seed_csrf_hash,
            auth_method="oidc_authorization_code_pkce",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now,
            oidc_auth_time=now,
            idle_expires_at=now + timedelta(minutes=30),
            absolute_expires_at=now + timedelta(hours=8),
            now=now,
        )

        bootstrap_db.commit()
        org_id = str(org.id)
        secondary_org_id = str(secondary_org.id)
        unassociated_org_id = str(unassociated_org.id)
        reviewer_id = str(reviewer.id)
        seed_operator_id = str(seed_operator.id)
    finally:
        bootstrap_db.close()

    seed_ctx_a = TenantContext(
        organization_id=org_id,
        actor_user_id=seed_operator_id,
        session_token_hash=seed_sess_hash,
        source="authenticated_request",
    )
    seed_ctx_b = TenantContext(
        organization_id=secondary_org_id,
        actor_user_id=seed_operator_id,
        session_token_hash=seed_b_sess_hash,
        source="authenticated_request",
    )

    def _bind_app_tx(sess: Session, target_ctx: TenantContext = seed_ctx_a) -> None:
        apply_pg_identity_context(sess, session_token_hash=target_ctx.session_token_hash)
        apply_pg_rls_context(
            sess,
            organization_id=target_ctx.organization_id,
            user_id=target_ctx.actor_user_id,
        )

    app_db = app_factory()
    try:
        # Isolated case in Secondary Organization B (must never leak into Organization A)
        _bind_app_tx(app_db, seed_ctx_b)
        case_org2 = InstitutionalService.create_case(
            app_db,
            seed_ctx_b,
            DocumentCaseCreateInput(
                case_code=SECONDARY_ORG_CASE_CODE,
                procedure_reference="TUSS:31309054",
                external_reference=f"GUIA-ORG2-{run_uid}",
                declared_laterality="OE",
            ),
        )
        app_db.commit()
        secondary_org_case_id = str(case_org2.id)

        # Scenario A: Coherent 4-axis case (awaiting human review -> transitions to conferida)
        _bind_app_tx(app_db, seed_ctx_a)
        case_a = InstitutionalService.create_case(
            app_db,
            seed_ctx_a,
            DocumentCaseCreateInput(
                case_code="CASO-E2E-COERENTE-A",
                procedure_reference="TUSS:31309054",
                external_reference=f"GUIA-E2E-001-{run_uid}",
                declared_laterality="OD",
            ),
        )
        app_db.commit()
        case_a_id = str(case_a.id)

        _bind_app_tx(app_db, seed_ctx_a)
        ing_a1 = InstitutionalService.ingest_case_document(
            app_db,
            seed_ctx_a,
            storage=storage,
            case_id=case_a_id,
            content=_build_synthetic_selectable_pdf(
                [
                    "Tipo: solicitacao",
                    "Subfamilia: oftalmologia",
                    "Origem: Ambulatorio Sintetico E2E",
                    "Paciente: Helena Sintetica Oliveira",
                    "Nascimento: 1975-08-14",
                    "Identificador: CPF-SYN-335-01",
                    f"Emissao: {_recent_iso_date(7)}",
                    "Procedimento: Facoemulsificacao com implante de lente intraocular",
                    "Sistema: TUSS",
                    "Codigo: 31309054",
                    "Lateralidade: OD",
                ]
            ),
            mime_type="application/pdf",
            original_filename="solicitacao-coerente-a.pdf",
            document_kind=DocumentKind.PEDIDO,
            source_label="Solicitacao Medica A",
        )

        _bind_app_tx(app_db, seed_ctx_a)
        ing_a2 = InstitutionalService.ingest_case_document(
            app_db,
            seed_ctx_a,
            storage=storage,
            case_id=case_a_id,
            content=_build_synthetic_selectable_pdf(
                [
                    "Tipo: laudo",
                    "Subfamilia: oftalmologia",
                    "Origem: Centro Diagnostico Sintetico E2E",
                    "Paciente: Helena Sintetica Oliveira",
                    "Nascimento: 1975-08-14",
                    "Identificador: CPF-SYN-335-01",
                    f"Emissao: {_recent_iso_date(5)}",
                    "Procedimento: Facoemulsificacao com implante de lente intraocular",
                    "Sistema: TUSS",
                    "Codigo: 31309054",
                    "Lateralidade: Olho Direito (OD)",
                ]
            ),
            mime_type="application/pdf",
            original_filename="laudo-coerente-b.pdf",
            document_kind=DocumentKind("laudo"),
            source_label="Laudo Biometria B",
        )

        # Scenario B: Conflicting Laterality (OD vs OE -> remains bloqueado even after human review)
        _bind_app_tx(app_db, seed_ctx_a)
        case_b = InstitutionalService.create_case(
            app_db,
            seed_ctx_a,
            DocumentCaseCreateInput(
                case_code="CASO-E2E-CONFLITO-B",
                procedure_reference="TUSS:31309054",
                external_reference=f"GUIA-E2E-002-{run_uid}",
            ),
        )
        app_db.commit()
        case_b_id = str(case_b.id)

        _bind_app_tx(app_db, seed_ctx_a)
        ing_b1 = InstitutionalService.ingest_case_document(
            app_db,
            seed_ctx_a,
            storage=storage,
            case_id=case_b_id,
            content=_build_synthetic_selectable_pdf(
                [
                    "Tipo: solicitacao",
                    "Paciente: Marcos Sintetico Souza",
                    "Nascimento: 1968-02-20",
                    "Identificador: CPF-SYN-335-02",
                    f"Emissao: {_recent_iso_date(4)}",
                    "Procedimento: Facoemulsificacao",
                    "Sistema: TUSS",
                    "Codigo: 31309054",
                    "Lateralidade: OD",
                ]
            ),
            mime_type="application/pdf",
            original_filename="solicitacao-conflito-od.pdf",
            document_kind=DocumentKind.PEDIDO,
            source_label="Solicitacao OD",
        )

        _bind_app_tx(app_db, seed_ctx_a)
        ing_b2 = InstitutionalService.ingest_case_document(
            app_db,
            seed_ctx_a,
            storage=storage,
            case_id=case_b_id,
            content=_build_synthetic_selectable_pdf(
                [
                    "Tipo: laudo",
                    "Paciente: Marcos Sintetico Souza",
                    "Nascimento: 1968-02-20",
                    "Identificador: CPF-SYN-335-02",
                    f"Emissao: {_recent_iso_date(4)}",
                    "Procedimento: Facoemulsificacao",
                    "Sistema: TUSS",
                    "Codigo: 31309054",
                    "Lateralidade: OE",
                ]
            ),
            mime_type="application/pdf",
            original_filename="laudo-conflito-oe.pdf",
            document_kind=DocumentKind("laudo"),
            source_label="Laudo Divergente OE",
        )

        ui_pdf_bytes, ui_pdf_sha256 = _build_ui_upload_synthetic_pdf()

        return {
            "auth_mode": effective_auth.get("auth_mode", "preseeded_bff_session"),
            "oidc_issuer": oidc_issuer,
            "oidc_subject": oidc_subject,
            "organization_id": org_id,
            "secondary_organization_id": secondary_org_id,
            "unassociated_organization_id": unassociated_org_id,
            "secondary_org_case_id": secondary_org_case_id,
            "reviewer_user_id": reviewer_id,
            "seed_operator_user_id": seed_operator_id,
            "session_token_hash": seed_sess_hash,
            "preseeded_reviewer_session_token_hash": None if is_keycloak_oidc else sess_hash,
            "ctx": seed_ctx_a,
            "case_a_id": case_a_id,
            "case_b_id": case_b_id,
            "case_a_versions": [
                (str(ing_a1.document.id), str(ing_a1.version.id)),
                (str(ing_a2.document.id), str(ing_a2.version.id)),
            ],
            "case_b_versions": [
                (str(ing_b1.document.id), str(ing_b1.version.id)),
                (str(ing_b2.document.id), str(ing_b2.version.id)),
            ],
            "ui_upload_pdf_bytes": ui_pdf_bytes,
            "expected_ui_upload_sha256": ui_pdf_sha256,
            "expected_ui_upload_bytes": len(ui_pdf_bytes),
            "expected_ui_case_code": UI_UPLOAD_CASE_CODE,
            "expected_ui_upload_filename": UI_UPLOAD_FILENAME,
        }
    finally:
        app_db.close()


def _write_report_file(report_path: Path | None, payload: dict[str, Any]) -> None:
    if report_path is None:
        return
    try:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_file = report_path.with_suffix(".tmp")
        tmp_file.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp_file.replace(report_path)
    except Exception:
        pass


def _is_pid_running(
    pid: int | None,
    expected_identity: dict[str, Any] | None = None,
) -> bool:
    info = _inspect_pid_state(pid, expected_identity)
    return bool(info.get("alive") or info.get("zombie"))


def _run_self_test_fail_closed() -> None:
    """Verify fail-closed rejection when JYXIA_E2E_REQUIRE_POSTGRES=1 or JYXIA_E2E_REQUIRE_KEYCLOAK=1."""
    for bad_env, expected_msg in (
        ({}, "missing mandatory JYXIA_DATABASE_URL"),
        (
            {"JYXIA_DATABASE_URL": "postgresql+psycopg://jyxia_app:pw@127.0.0.1:5432/db"},
            "missing mandatory JYXIA_WORKER_DATABASE_URL",
        ),
        (
            {
                "JYXIA_DATABASE_URL": "sqlite:///tmp/fallback.db",
                "JYXIA_WORKER_DATABASE_URL": "postgresql+psycopg://jyxia_worker:pw@127.0.0.1:5432/db",
            },
            "SQLite fallback is strictly forbidden",
        ),
        (
            {
                "JYXIA_DATABASE_URL": "postgresql+psycopg://jyxia_app:pw@127.0.0.1:5432/db",
                "JYXIA_WORKER_DATABASE_URL": "sqlite:///tmp/fallback.db",
            },
            "SQLite fallback is strictly forbidden",
        ),
    ):
        try:
            _resolve_and_validate_db_urls(
                require_postgres=True,
                sqlite_fallback_path=Path("/tmp/should_not_be_used.db"),
                env_map=bad_env,
            )
        except RuntimeError as exc:
            if expected_msg not in str(exc):
                raise AssertionError(
                    f"Expected '{expected_msg}' in error, got: {exc}"
                ) from exc
        else:
            raise AssertionError(f"Expected RuntimeError for invalid config: {bad_env}")

    # Verify fail-closed rejection when JYXIA_E2E_REQUIRE_KEYCLOAK=1
    base_kc_env = {
        "JYXIA_KEYCLOAK_E2E_URL": "http://127.0.0.1:8080/realms/jyxia-dev",
        "JYXIA_KEYCLOAK_CLIENT_ID": "jyxia-backend-dev",
        "JYXIA_KEYCLOAK_CLIENT_SECRET": "secret",
        "JYXIA_KEYCLOAK_MFA_USER_SUB": "sub-123",
        "JYXIA_KEYCLOAK_MFA_USERNAME": "kc_mfa_user",
        "JYXIA_KEYCLOAK_MFA_PASSWORD": "pw",
        "JYXIA_KEYCLOAK_MFA_TOTP_SECRET": "JBSWY3DPEHPK3PXP",
    }
    for req_pg, kc_env_override, expected_kc_msg in (
        (False, base_kc_env, "requires JYXIA_E2E_REQUIRE_POSTGRES=1"),
        (True, {}, "missing mandatory JYXIA_KEYCLOAK_E2E_URL"),
        (
            True,
            {**base_kc_env, "JYXIA_KEYCLOAK_CLIENT_SECRET": ""},
            "missing mandatory JYXIA_KEYCLOAK_CLIENT_SECRET",
        ),
        (
            True,
            {**base_kc_env, "JYXIA_KEYCLOAK_MFA_TOTP_SECRET": ""},
            "missing mandatory JYXIA_KEYCLOAK_MFA_TOTP_SECRET",
        ),
        (
            True,
            {**base_kc_env, "JYXIA_KEYCLOAK_E2E_URL": "ftp://invalid-issuer"},
            "must be an HTTP/HTTPS OIDC issuer URL",
        ),
    ):
        try:
            _resolve_and_validate_keycloak_config(
                require_keycloak=True,
                require_postgres=req_pg,
                env_map=kc_env_override,
            )
        except RuntimeError as exc:
            if expected_kc_msg not in str(exc):
                raise AssertionError(
                    f"Expected '{expected_kc_msg}' in error, got: {exc}"
                ) from exc
        else:
            raise AssertionError(
                f"Expected RuntimeError for invalid Keycloak config: {kc_env_override}"
            )

    # If live PostgreSQL URLs are present in environment, also verify wrong-role rejection
    mig_url = os.environ.get("JYXIA_MIGRATION_DATABASE_URL", "").strip()
    app_url = os.environ.get("JYXIA_DATABASE_URL", "").strip()
    worker_url = os.environ.get("JYXIA_WORKER_DATABASE_URL", "").strip()
    if _is_postgres_url(mig_url) and _is_postgres_url(app_url) and _is_postgres_url(worker_url):
        wrong_engine = create_db_engine(mig_url)
        try:
            try:
                _verify_postgres_environment(
                    app_engine=wrong_engine,
                    worker_db_url=worker_url,
                    migration_db_url=mig_url,
                )
            except RuntimeError as exc:
                assert "Expected backend connection user 'jyxia_app'" in str(exc), str(exc)
            else:
                raise AssertionError(
                    "Expected _verify_postgres_environment to reject non-jyxia_app backend user."
                )
        finally:
            wrong_engine.dispose()

    _run_self_test_rls_verification_regressions()

    print("HARNESS_FAIL_CLOSED_SELF_TEST_OK")


def _run_self_test_rls_verification_regressions() -> None:
    """Verify dialect-aware RLS verification assertions, SQLSTATE P0001/42501 validators, and forged context classification."""
    # 1. Verify REQUIRED_FORCE_RLS_TABLES contains all 16 mandatory tables (including security_auth_events under 20261129_0011)
    expected_16_tables = (
        "organization_memberships",
        "document_cases",
        "documents",
        "document_versions",
        "processing_runs",
        "extracted_fields",
        "evidence_references",
        "consistency_assessments",
        "consistency_axis_results",
        "consistency_axis_evidences",
        "human_reviews",
        "audit_events",
        "security_auth_events",
        "external_identities",
        "oidc_auth_states",
        "auth_sessions",
    )
    assert len(REQUIRED_FORCE_RLS_TABLES) == 16, len(REQUIRED_FORCE_RLS_TABLES)
    assert tuple(REQUIRED_FORCE_RLS_TABLES) == expected_16_tables, REQUIRED_FORCE_RLS_TABLES

    # 2. Verify SQLite non-applicable matrix helper
    sqlite_matrix = _build_not_applicable_sqlite_rls_matrix()
    assert sqlite_matrix["status"] == "not_applicable_sqlite"
    assert sqlite_matrix["backend"] == "sqlite"
    assert sqlite_matrix["force_rls_validated"] is False
    for sc_name in _REQUIRED_RLS_SCENARIO_NAMES:
        assert sqlite_matrix["scenarios"][sc_name]["status"] == "not_applicable_sqlite"
    for ctrl_val in sqlite_matrix["forged_tenant_controls"].values():
        assert ctrl_val == "not_applicable_sqlite"

    # 3. Verify _validate_pg_definer_rejection_exception (SQLSTATE P0001 + exact rejection message)
    class _FakePgError(Exception):
        def __init__(self, sqlstate: str | None, message: str) -> None:
            super().__init__(message)
            self.sqlstate = sqlstate
            self.pgcode = sqlstate

    def _make_dbapi_err(
        sqlstate: str | None,
        message: str,
        *,
        connection_invalidated: bool = False,
    ) -> DBAPIError:
        return DBAPIError(
            "SELECT public.jyxia_append_audit_event(...)",
            {},
            _FakePgError(sqlstate, message),
            connection_invalidated=connection_invalidated,
        )

    for expected_sub, full_msg in (
        (
            "Audit append rejected: authenticated session has been revoked",
            "Audit append rejected: authenticated session has been revoked (explicit_logout)",
        ),
        (
            "Audit append rejected: session_token_hash does not match any authenticated session",
            "Audit append rejected: session_token_hash does not match any authenticated session",
        ),
        (
            "Audit append rejected: runtime role requires valid authenticated session_token_hash proof",
            "Audit append rejected: runtime role requires valid authenticated session_token_hash proof",
        ),
        (
            "Audit append rejected: session active_organization_id",
            "Audit append rejected: session active_organization_id (org-a) does not match target organization (org-b)",
        ),
    ):
        res = _validate_pg_definer_rejection_exception(
            _make_dbapi_err("P0001", full_msg),
            expected_message_substring=expected_sub,
        )
        assert res["blocked"] is True
        assert res["sqlstate"] == "P0001"
        assert expected_sub in res["actual_message"]

    # Unexpected SQLSTATEs must raise RuntimeError (never accepted as RLS block)
    for bad_sqlstate in ("42601", "42P01", "08006", "40P01", "22P02", None):
        try:
            _validate_pg_definer_rejection_exception(
                _make_dbapi_err(
                    bad_sqlstate,
                    "Audit append rejected: authenticated session has been revoked",
                ),
                expected_message_substring="Audit append rejected: authenticated session has been revoked",
            )
        except RuntimeError as exc:
            assert "Unexpected PostgreSQL exception during SECURITY DEFINER audit probe" in str(exc)
        else:
            raise AssertionError(f"Expected RuntimeError for SQLSTATE {bad_sqlstate!r}")

    # P0001 with unexpected message (sequence mismatch, hash mismatch, or different reason) must raise RuntimeError
    for bad_msg in (
        "Audit append rejected: Audit sequence mismatch: expected 2, got 999999",
        "Audit sequence mismatch: expected 2, got 999999",
        "Audit append rejected: Audit prev_event_hash mismatch",
        "Audit append rejected: session_token_hash does not match any authenticated session",
    ):
        try:
            _validate_pg_definer_rejection_exception(
                _make_dbapi_err("P0001", bad_msg),
                expected_message_substring="Audit append rejected: authenticated session has been revoked",
            )
        except RuntimeError as exc:
            assert "Unexpected PostgreSQL exception during SECURITY DEFINER audit probe" in str(exc)
        else:
            raise AssertionError(f"Expected RuntimeError for unexpected P0001 message: {bad_msg!r}")

    # Connection error / connection_invalidated=True or generic non-DBAPIError must not be swallowed
    inv_err = _make_dbapi_err(
        "P0001",
        "Audit append rejected: authenticated session has been revoked",
        connection_invalidated=True,
    )
    try:
        _validate_pg_definer_rejection_exception(
            inv_err,
            expected_message_substring="Audit append rejected: authenticated session has been revoked",
        )
    except DBAPIError as exc:
        assert exc is inv_err
    else:
        raise AssertionError("Expected connection_invalidated DBAPIError to be re-raised")

    generic_err = RuntimeError("socket timeout during query")
    try:
        _validate_pg_definer_rejection_exception(
            generic_err,
            expected_message_substring="Audit append rejected: authenticated session has been revoked",
        )
    except RuntimeError as exc:
        assert exc is generic_err
    else:
        raise AssertionError("Expected generic RuntimeError to be re-raised unchanged")

    # 4. Verify _validate_pg_rls_with_check_exception (SQLSTATE 42501)
    rls_check_res = _validate_pg_rls_with_check_exception(
        _make_dbapi_err(
            "42501",
            'new row violates row-level security policy for table "document_cases"',
        )
    )
    assert rls_check_res["blocked"] is True
    assert rls_check_res["sqlstate"] == "42501"

    for bad_code, bad_rls_msg in (
        ("23505", 'new row violates row-level security policy for table "document_cases"'),
        ("42501", "permission denied for table document_cases"),
    ):
        try:
            _validate_pg_rls_with_check_exception(_make_dbapi_err(bad_code, bad_rls_msg))
        except RuntimeError as exc:
            assert "Unexpected PostgreSQL exception during RLS WITH CHECK probe" in str(exc)
        else:
            raise AssertionError(f"Expected RuntimeError for RLS check ({bad_code}, {bad_rls_msg})")

    # 5. Verify _assert_database_audit_verification in SQLite and PostgreSQL modes
    base_sessions = [
        {
            "session_id": "s1",
            "active_organization_id": "org-a",
            "auth_method": "oidc_pkce_mfa",
            "acr": "urn:jyxia:loa:mfa",
            "amr": ["pwd", "otp"],
            "mfa_verified": True,
            "revoked": True,
            "revocation_reason": "rotated_on_organization_select",
        },
        {
            "session_id": "s2",
            "active_organization_id": "org-b",
            "auth_method": "oidc_pkce_mfa",
            "acr": "urn:jyxia:loa:mfa",
            "amr": ["pwd", "otp"],
            "mfa_verified": True,
            "revoked": True,
            "revocation_reason": "rotated_on_organization_select",
        },
        {
            "session_id": "s3",
            "active_organization_id": "org-a",
            "auth_method": "oidc_pkce_mfa",
            "acr": "urn:jyxia:loa:mfa",
            "amr": ["pwd", "otp"],
            "mfa_verified": True,
            "revoked": True,
            "revocation_reason": "explicit_logout",
        },
    ]

    def _make_valid_pg_matrix() -> dict[str, Any]:
        scenarios: dict[str, dict[str, Any]] = {}
        for name in _REQUIRED_RLS_SCENARIO_NAMES:
            scenarios[name] = {
                "status": "passed",
                "backend": "postgresql",
                "current_user": "jyxia_app",
                "query_or_function": "probe",
                "rows_returned": 0,
                "sqlstate": "P0001",
                "expected_message": "Audit append rejected:",
                "evidence": "verified",
            }
        return {
            "status": "passed",
            "backend": "postgresql",
            "current_user": "jyxia_app",
            "force_rls_validated": True,
            "scenarios": scenarios,
            "forged_tenant_controls": {
                "session_gate_without_guc_blocked": "passed",
                "same_tenant_read_with_forged_guc": "passed",
                "cross_tenant_read_with_forged_guc_blocked": "passed",
                "valid_session_forged_cross_org_guc_blocked": "passed",
                "forged_user_membership_blocked": "passed",
                "cross_tenant_write_blocked": "passed",
                "unauthorized_audit_append_blocked": "passed",
            },
        }

    def _make_base_audit_ver(*, db_mode: str) -> dict[str, Any]:
        is_pg = db_mode == "postgresql"
        return {
            "db_mode": db_mode,
            "auth_mode": "keycloak_oidc_mfa" if is_pg else "preseeded_bff_session",
            "oidc_consumed_states_count": 1,
            "reviewer_sessions_total": 3,
            "reviewer_active_unrevoked_sessions": 0,
            "reviewer_rotated_sessions_count": 2,
            "reviewer_logout_revoked_sessions_count": 1,
            "reviewer_sessions": base_sessions,
            "revoked_session_rls_blocked": True if is_pg else None,
            "rls_proof_matrix": (
                _make_valid_pg_matrix() if is_pg else _build_not_applicable_sqlite_rls_matrix()
            ),
            "security_audit_chain_valid": True,
            "security_audit_event_count": 6,
            "security_event_types_seen": [
                "OIDC_LOGIN_STARTED",
                "AUTH_LOGIN_SUCCEEDED",
                "ORG_CONTEXT_SELECTED",
                "CROSS_TENANT_ACCESS_DENIED",
                "ORG_SELECTION_DENIED",
                "AUTH_LOGOUT_SUCCEEDED",
            ],
            "active_member_org_ids": ["org-a", "org-b"],
            "unassociated_org_has_membership": False,
            "secondary_org_cases": [SECONDARY_ORG_CASE_CODE],
            "ui_created_case": {
                "case_id": "case-ui-1",
                "case_code": UI_UPLOAD_CASE_CODE,
                "readiness_state": "pendente",
            },
            "ui_uploaded_versions": [
                {
                    "version_id": "ver-ui-1",
                    "version_number": 1,
                    "original_filename": UI_UPLOAD_FILENAME,
                    "mime_type": "application/pdf",
                    "byte_size": 1024,
                    "sha256_hex": "a" * 64,
                }
            ],
            "expected_ui_upload_sha256": "a" * 64,
            "expected_ui_upload_bytes": 1024,
            "expected_ui_upload_filename": UI_UPLOAD_FILENAME,
            "ui_processing_runs": [
                {
                    "run_id": "r1",
                    "step_type": ProcessingStepType.VERIFY_OBJECT_INTEGRITY.value,
                    "status": "succeeded",
                    "has_active_lease": False,
                },
                {
                    "run_id": "r2",
                    "step_type": ProcessingStepType.EXTRACT_PDF_TEXT.value,
                    "status": "succeeded",
                    "has_active_lease": False,
                },
                {
                    "run_id": "r3",
                    "step_type": ProcessingStepType.COMPARE_CONSISTENCY.value,
                    "status": "succeeded",
                    "has_active_lease": False,
                },
            ],
            "ui_assessments": [
                {
                    "assessment_id": "a1",
                    "sequence": 1,
                    "readiness_state": "pendente",
                    "human_review_completed": False,
                }
            ],
            "human_reviews_count": 4,
        }

    # SQLite baseline passes
    sqlite_ver = _make_base_audit_ver(db_mode="sqlite_file")
    _assert_database_audit_verification(
        sqlite_ver,
        require_postgres=False,
        require_keycloak=False,
        org_a_id="org-a",
        org_b_id="org-b",
        db_mode="sqlite_file",
    )

    # SQLite with revoked_session_rls_blocked=True MUST fail
    bad_sqlite_true = {**sqlite_ver, "revoked_session_rls_blocked": True}
    try:
        _assert_database_audit_verification(
            bad_sqlite_true,
            require_postgres=False,
            require_keycloak=False,
            org_a_id="org-a",
            org_b_id="org-b",
            db_mode="sqlite_file",
        )
    except RuntimeError as exc:
        assert "SQLite mode must never claim PostgreSQL RLS approval" in str(exc)
    else:
        raise AssertionError("Expected SQLite mode to reject revoked_session_rls_blocked=True")

    # PostgreSQL baseline passes
    pg_ver = _make_base_audit_ver(db_mode="postgresql")
    _assert_database_audit_verification(
        pg_ver,
        require_postgres=True,
        require_keycloak=True,
        org_a_id="org-a",
        org_b_id="org-b",
        db_mode="postgresql",
    )

    # PostgreSQL with revoked_session_rls_blocked=None or False MUST fail
    for bad_rls_flag in (None, False):
        try:
            _assert_database_audit_verification(
                {**pg_ver, "revoked_session_rls_blocked": bad_rls_flag},
                require_postgres=True,
                require_keycloak=True,
                org_a_id="org-a",
                org_b_id="org-b",
                db_mode="postgresql",
            )
        except RuntimeError as exc:
            assert "Revoked session token was not blocked by PostgreSQL FORCE ROW LEVEL SECURITY!" in str(exc)
        else:
            raise AssertionError(f"Expected PG mode to reject revoked_session_rls_blocked={bad_rls_flag!r}")

    # PostgreSQL with empty rls_proof_matrix MUST fail
    try:
        _assert_database_audit_verification(
            {**pg_ver, "rls_proof_matrix": {}},
            require_postgres=True,
            require_keycloak=True,
            org_a_id="org-a",
            org_b_id="org-b",
            db_mode="postgresql",
        )
    except RuntimeError as exc:
        assert "Missing or empty rls_proof_matrix" in str(exc)
    else:
        raise AssertionError("Expected PG mode to reject empty rls_proof_matrix")

    # PostgreSQL missing logout-revoked hash or rotation-revoked hash MUST fail
    for missing_field, expected_err in (
        ("reviewer_logout_revoked_sessions_count", "Expected explicit_logout revoked session"),
        ("reviewer_rotated_sessions_count", "Expected >= 2 rotated sessions"),
    ):
        try:
            _assert_database_audit_verification(
                {**pg_ver, missing_field: 0},
                require_postgres=True,
                require_keycloak=True,
                org_a_id="org-a",
                org_b_id="org-b",
                db_mode="postgresql",
            )
        except RuntimeError as exc:
            assert expected_err in str(exc)
        else:
            raise AssertionError(f"Expected failure when {missing_field}=0")

    # PostgreSQL with any scenario 'not_executed' or 'failed' MUST fail
    for sc_name in _REQUIRED_RLS_SCENARIO_NAMES:
        for bad_sc_status in ("not_executed", "failed"):
            mut_matrix = _make_valid_pg_matrix()
            mut_matrix["scenarios"][sc_name]["status"] = bad_sc_status
            try:
                _assert_database_audit_verification(
                    {**pg_ver, "rls_proof_matrix": mut_matrix},
                    require_postgres=True,
                    require_keycloak=True,
                    org_a_id="org-a",
                    org_b_id="org-b",
                    db_mode="postgresql",
                )
            except RuntimeError as exc:
                assert f"PostgreSQL RLS scenario '{sc_name}' did not pass" in str(exc)
            else:
                raise AssertionError(
                    f"Expected failure when scenario '{sc_name}' has status '{bad_sc_status}'"
                )

    # Scenario 7: documented_limitation and passed_with_documented_limitation are no longer accepted
    bad_forged_matrix = _make_valid_pg_matrix()
    bad_forged_matrix["forged_tenant_controls"]["same_tenant_read_with_forged_guc"] = (
        "documented_limitation"
    )
    try:
        _assert_database_audit_verification(
            {**pg_ver, "rls_proof_matrix": bad_forged_matrix},
            require_postgres=True,
            require_keycloak=True,
            org_a_id="org-a",
            org_b_id="org-b",
            db_mode="postgresql",
        )
    except RuntimeError as exc:
        assert "Invalid forged_tenant_controls classification" in str(exc)
    else:
        raise AssertionError(
            "Expected failure when same_tenant_read_with_forged_guc is 'documented_limitation'"
        )

    bad_header_matrix = _make_valid_pg_matrix()
    bad_header_matrix["status"] = "passed_with_documented_limitation"
    try:
        _assert_database_audit_verification(
            {**pg_ver, "rls_proof_matrix": bad_header_matrix},
            require_postgres=True,
            require_keycloak=True,
            org_a_id="org-a",
            org_b_id="org-b",
            db_mode="postgresql",
        )
    except RuntimeError as exc:
        assert "Invalid PostgreSQL RLS proof matrix header" in str(exc)
    else:
        raise AssertionError(
            "Expected failure when rls_proof_matrix header has 'passed_with_documented_limitation'"
        )


def _run_self_test_sqlite_lifecycle(
    *,
    drain_timeout: float = 25.0,
    drain_interval: float = 0.15,
) -> None:
    """Verify multiprocess SQLite fallback + worker subprocess + post-review re-assessment + clean exit."""
    run_uid = new_uuid()[:8]
    session_token = "self-test-session-token-335-secret"
    csrf_token = "self-test-csrf-token-335-secret"

    with tempfile.TemporaryDirectory(prefix="jyxia-inst-selftest-") as tmp:
        tmp_path = Path(tmp)
        db_cfg = _resolve_and_validate_db_urls(
            require_postgres=False,
            sqlite_fallback_path=tmp_path / "selftest.sqlite3",
            env_map={},
        )
        assert db_cfg["db_mode"] == "sqlite_file"
        storage_dir = tmp_path / "synthetic_storage"
        worker_log_path = tmp_path / "worker_subprocess.log"

        settings = Settings(
            env="test",
            app_base_url="http://127.0.0.1:8035",
            database_url=db_cfg["app_db_url"],
            worker_database_url=db_cfg["worker_db_url"],
            storage_root=str(storage_dir),
            allow_local_synthetic_storage=True,
            session_secret="E2E_Session_Hmac_Aead_Key_32_Bytes_Minimum_335!",
            csrf_secret="E2E_Csrf_Hmac_Key_32_Bytes_Minimum_Value_335!",
            session_cookie_secure=False,
            oidc_enabled=False,
        )
        engine = create_db_engine(db_cfg["app_db_url"])
        Base.metadata.create_all(engine)
        app_factory = create_session_factory(engine)
        storage = LocalControlledSyntheticStorage(
            storage_dir,
            enabled=True,
            max_bytes=settings.max_document_bytes,
        )

        seeded = _seed_harness_data(
            bootstrap_factory=app_factory,
            app_factory=app_factory,
            storage=storage,
            settings=settings,
            session_token=session_token,
            csrf_token=csrf_token,
            run_uid=run_uid,
        )
        ctx: TenantContext = seeded["ctx"]
        case_a_id: str = seeded["case_a_id"]
        case_b_id: str = seeded["case_b_id"]

        worker_proc = None
        worker_log_fh = None
        worker_identity: dict[str, Any] | None = None
        stop_info: dict[str, Any] = {}
        try:
            worker_proc, worker_log_fh, worker_identity = _start_worker_subprocess(
                app_db_url=db_cfg["app_db_url"],
                worker_db_url=db_cfg["worker_db_url"],
                storage_dir=storage_dir,
                settings=settings,
                worker_id=f"selftest-worker-{run_uid}",
                log_path=worker_log_path,
            )
            worker_pid = worker_proc.pid

            initial_snap = wait_for_cases_queue_drained(
                app_factory=app_factory,
                ctx=ctx,
                case_expectations={
                    case_a_id: {
                        "case_code": "CASO-E2E-COERENTE-A",
                        "expected_docs": 2,
                        "min_assessments": 1,
                        "expected_readiness": "pendente",
                    },
                    case_b_id: {
                        "case_code": "CASO-E2E-CONFLITO-B",
                        "expected_docs": 2,
                        "min_assessments": 1,
                        "expected_readiness": "bloqueado",
                    },
                },
                worker_proc=worker_proc,
                worker_log_path=worker_log_path,
                timeout_seconds=drain_timeout,
                poll_interval_seconds=drain_interval,
            )
            assert initial_snap[case_a_id]["drained"] is True
            assert initial_snap[case_b_id]["drained"] is True

            # Record human reviews across active versions of Case A and Case B while worker subprocess runs
            rev_session = app_factory()
            try:
                for doc_id, ver_id in seeded["case_a_versions"] + seeded["case_b_versions"]:
                    InstitutionalService.record_document_version_human_review(
                        rev_session,
                        ctx,
                        document_id=doc_id,
                        version_id=ver_id,
                        action_type=HumanReviewAction.OBSERVED,
                        justification="Conferencia administrativa de autoteste multiprocesso concluida.",
                    )
            finally:
                rev_session.close()

            final_snap = wait_for_cases_queue_drained(
                app_factory=app_factory,
                ctx=ctx,
                case_expectations={
                    case_a_id: {
                        "case_code": "CASO-E2E-COERENTE-A",
                        "expected_docs": 2,
                        "min_assessments": 2,
                        "expected_readiness": "conferida",
                        "expected_human_review_completed": True,
                    },
                    case_b_id: {
                        "case_code": "CASO-E2E-CONFLITO-B",
                        "expected_docs": 2,
                        "min_assessments": 2,
                        "expected_readiness": "bloqueado",
                        "expected_human_review_completed": True,
                    },
                },
                worker_proc=worker_proc,
                worker_log_path=worker_log_path,
                timeout_seconds=drain_timeout,
                poll_interval_seconds=drain_interval,
            )
            assert final_snap[case_a_id]["latest_readiness_state"] == "conferida"
            assert final_snap[case_a_id]["latest_human_review_completed"] is True
            assert final_snap[case_b_id]["latest_readiness_state"] == "bloqueado"
            assert final_snap[case_b_id]["latest_human_review_completed"] is True

            sqlite_audit_ver = _collect_database_audit_verification(
                owner_engine=engine,
                app_engine=engine,
                report_meta=seeded,
            )
            assert sqlite_audit_ver["db_mode"] == "sqlite_file", sqlite_audit_ver
            assert sqlite_audit_ver["revoked_session_rls_blocked"] is None, sqlite_audit_ver
            assert (
                sqlite_audit_ver["rls_proof_matrix"]["status"] == "not_applicable_sqlite"
            ), sqlite_audit_ver
            assert (
                sqlite_audit_ver["rls_proof_matrix"]["force_rls_validated"] is False
            ), sqlite_audit_ver
        finally:
            stop_info = _stop_worker_subprocess(
                worker_proc,
                worker_log_fh,
                timeout_seconds=5.0,
                expected_identity=worker_identity,
            )
            engine.dispose()

        assert stop_info["worker_shutdown_confirmed"] is True, (
            f"Worker did not stop cleanly: {stop_info}"
        )
        assert stop_info["worker_process_alive"] is False, f"Worker still alive: {stop_info}"
        assert not _is_pid_running(worker_pid, worker_identity), (
            f"Worker PID {worker_pid} still running after stop."
        )
        print(
            json.dumps(
                {
                    "status": "SQLITE_MULTIPROCESS_LIFECYCLE_OK",
                    "worker_pid": worker_pid,
                    "worker_exit_code": stop_info["worker_exit_code"],
                    "worker_shutdown_confirmed": stop_info["worker_shutdown_confirmed"],
                    "case_a_readiness": final_snap[case_a_id]["latest_readiness_state"],
                    "case_b_readiness": final_snap[case_b_id]["latest_readiness_state"],
                }
            )
        )


def _find_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _send_graceful_termination_to_harness_subprocess(proc: subprocess.Popen[Any]) -> str:
    """Send POSIX SIGTERM on Linux/macOS, or stdin SHUTDOWN / CTRL_BREAK_EVENT on Windows."""
    if sys.platform != "win32":
        proc.send_signal(signal.SIGTERM)
        return "SIGTERM"
    if proc.stdin is not None:
        with contextlib.suppress(Exception):
            proc.stdin.write(b"SHUTDOWN\n")
            proc.stdin.flush()
            proc.stdin.close()
            return "WIN32_STDIN_SHUTDOWN"
    ctrl_break = getattr(signal, "CTRL_BREAK_EVENT", None)
    if ctrl_break is not None:
        proc.send_signal(ctrl_break)
        return "CTRL_BREAK_EVENT"
    proc.terminate()
    return "WIN32_TERMINATE"


def _run_self_test_process_shutdown() -> None:
    """Mandatory regression test for POSIX SIGTERM / multiprocess shutdown lifecycle and edge cases:
    1. Linux `/proc/<pid>/stat` parser & PID state classification (`active`, `zombie`, `terminated`, `pid_reused`).
    2. Worker shutdown timeout & fallback to `kill()` (`SIGKILL`) when worker ignores `SIGTERM`.
    3. Shutdown during active queue processing (`stage='worker_started'`, before initial drain completes).
    4. Normal live HTTP harness + post-E2E-failure shutdown via `SIGTERM` (POSIX) / graceful signal (Windows),
       verifying `finally` execution, `worker_shutdown_confirmed=True`, `worker_process_alive=False`,
       zero orphan processes, and `_verify_post_e2e_report` validation.
    """
    # 1. Verify Linux /proc/<pid>/stat parser & PID classifier (active, zombie 'Z', pid_reused, terminated)
    with tempfile.TemporaryDirectory(
        prefix="jyxia-procfs-test-", ignore_cleanup_errors=True
    ) as ptmp:
        fake_proc = Path(ptmp)
        pid_dir = fake_proc / "4215"
        pid_dir.mkdir(parents=True, exist_ok=True)
        # Field 3 = state ('S'), Field 4 = ppid (4211), Field 22 = starttime (987654)
        stat_fields_after_comm = [
            "S", "4211", "4211", "4211", "0", "-1", "4194304",
            "120", "0", "0", "0", "15", "3", "0", "0", "20", "0", "1", "0", "987654",
            "12345678", "1024",
        ]
        (pid_dir / "stat").write_text(
            f"4215 (python -m (app.worker)) {' '.join(stat_fields_after_comm)}\n",
            encoding="utf-8",
        )
        (pid_dir / "cmdline").write_bytes(b"/usr/bin/python\x00-m\x00app.worker\x00")

        ident = _capture_pid_identity(
            4215,
            expected_cmdline_token="app.worker",
            proc_root=fake_proc,
        )
        assert ident["proc_starttime_ticks"] == 987654, ident

        st_active = _inspect_pid_state(4215, ident, proc_root=fake_proc)
        assert st_active["classification"] == "active" and st_active["alive"] is True, st_active

        # Simulate zombie ('Z') state for the same process starttime
        zombie_fields = list(stat_fields_after_comm)
        zombie_fields[0] = "Z"
        (pid_dir / "stat").write_text(
            f"4215 (python) {' '.join(zombie_fields)}\n",
            encoding="utf-8",
        )
        st_zombie = _inspect_pid_state(4215, ident, proc_root=fake_proc)
        assert st_zombie["classification"] == "zombie" and st_zombie["zombie"] is True, st_zombie
        assert st_zombie["alive"] is False, st_zombie

        # Simulate PID reuse (different starttime_ticks = 999999)
        reused_fields = list(stat_fields_after_comm)
        reused_fields[0] = "R"
        reused_fields[19] = "999999"
        (pid_dir / "stat").write_text(
            f"4215 (other_service) {' '.join(reused_fields)}\n",
            encoding="utf-8",
        )
        st_reused = _inspect_pid_state(4215, ident, proc_root=fake_proc)
        assert st_reused["classification"] == "pid_reused" and st_reused["pid_reused"] is True, (
            st_reused
        )
        assert st_reused["alive"] is False and st_reused["zombie"] is False, st_reused

        # Simulate terminated process (no /proc/4215/stat)
        (pid_dir / "stat").unlink()
        st_term = _inspect_pid_state(4215, ident, proc_root=fake_proc)
        assert st_term["classification"] == "terminated" and st_term["alive"] is False, st_term

    # 2. Verify worker shutdown timeout and fallback to kill() (SIGKILL) when worker ignores SIGTERM
    with tempfile.TemporaryDirectory(
        prefix="jyxia-kill-fallback-", ignore_cleanup_errors=True
    ) as ktmp:
        klog_path = Path(ktmp) / "stubborn_worker.log"
        klog_fh = open(klog_path, "w+", encoding="utf-8")
        stubborn_code = (
            "import signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "if hasattr(signal, 'SIGINT'): signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
            "while True:\n"
            "    time.sleep(0.2)\n"
        )
        stubborn_proc = subprocess.Popen(
            [sys.executable, "-c", stubborn_code],
            stdin=subprocess.DEVNULL,
            stdout=klog_fh,
            stderr=subprocess.STDOUT,
        )
        time.sleep(0.25)
        assert stubborn_proc.poll() is None, "Stubborn worker exited prematurely"
        stubborn_ident = _capture_pid_identity(stubborn_proc.pid)
        kill_res = _stop_worker_subprocess(
            stubborn_proc,
            klog_fh,
            timeout_seconds=0.35,
            kill_timeout_seconds=3.0,
            expected_identity=stubborn_ident,
        )
        assert kill_res["worker_shutdown_requested"] is True, kill_res
        assert kill_res["worker_shutdown_confirmed"] is True, kill_res
        assert kill_res["worker_process_alive"] is False, kill_res
        assert kill_res["worker_exit_code"] is not None, kill_res
        if sys.platform != "win32":
            assert kill_res["worker_forced_kill"] is True, (
                f"Expected worker_forced_kill=True on POSIX when SIGTERM is ignored, got: {kill_res}"
            )
        post_kill_state = _inspect_pid_state(stubborn_proc.pid, stubborn_ident)
        assert not (post_kill_state["alive"] or post_kill_state["zombie"]), post_kill_state

    # 3. Verify shutdown during active processing (before initial queue drain finishes)
    with tempfile.TemporaryDirectory(
        prefix="jyxia-midproc-shutdown-", ignore_cleanup_errors=True
    ) as mtmp:
        mreport_path = Path(mtmp) / "midproc_report.json"
        mout_path = Path(mtmp) / "midproc_harness.log"
        mport = _find_free_tcp_port()
        sub_env = dict(os.environ)
        sub_env.pop("JYXIA_DATABASE_URL", None)
        sub_env.pop("JYXIA_WORKER_DATABASE_URL", None)
        sub_env.pop("JYXIA_MIGRATION_DATABASE_URL", None)
        sub_env.pop("JYXIA_KEYCLOAK_E2E_URL", None)
        sub_env["JYXIA_E2E_REQUIRE_POSTGRES"] = "0"
        sub_env["JYXIA_E2E_REQUIRE_KEYCLOAK"] = "0"

        with open(mout_path, "w+", encoding="utf-8") as mout_fh:
            mproc = subprocess.Popen(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--port",
                    str(mport),
                    "--report-file",
                    str(mreport_path),
                    "--worker-poll-interval",
                    "1.5",
                ],
                cwd=str(ROOT),
                env=sub_env,
                stdin=subprocess.PIPE if sys.platform == "win32" else subprocess.DEVNULL,
                stdout=mout_fh,
                stderr=subprocess.STDOUT,
            )
            try:
                appear_deadline = time.monotonic() + 15.0
                mid_report: dict[str, Any] = {}
                while time.monotonic() < appear_deadline:
                    if mreport_path.exists():
                        with contextlib.suppress(Exception):
                            mid_report = json.loads(mreport_path.read_text(encoding="utf-8"))
                            if mid_report.get("worker_process_started") is True:
                                break
                    if mproc.poll() is not None:
                        mout_fh.flush()
                        out = _read_worker_log_tail(mout_path)
                        raise RuntimeError(
                            f"Harness exited early during mid-processing test: {out}"
                        )
                    time.sleep(0.05)
                else:
                    mout_fh.flush()
                    out = _read_worker_log_tail(mout_path)
                    raise RuntimeError(
                        f"Timeout waiting for harness to start worker in mid-processing test:\n{out}"
                    )

                mid_worker_pid = mid_report["worker_pid"]
                mid_worker_ident = mid_report.get("worker_proc_identity")
                _send_graceful_termination_to_harness_subprocess(mproc)
                mproc.wait(timeout=12.0)
            finally:
                if mproc.poll() is None:
                    mproc.kill()
                    mproc.wait(timeout=3.0)

        final_mid_report = json.loads(mreport_path.read_text(encoding="utf-8"))
        assert final_mid_report.get("stage") == "shutdown_complete", final_mid_report
        assert final_mid_report.get("finally_block_executed") is True, final_mid_report
        assert final_mid_report.get("worker_shutdown_requested") is True, final_mid_report
        assert final_mid_report.get("worker_shutdown_confirmed") is True, final_mid_report
        assert final_mid_report.get("worker_process_alive") is False, final_mid_report
        assert final_mid_report.get("worker_exit_code") is not None, final_mid_report
        mid_w_state = _inspect_pid_state(mid_worker_pid, mid_worker_ident)
        assert not (mid_w_state["alive"] or mid_w_state["zombie"]), mid_w_state

    # 4. Verify live HTTP harness readiness + SIGTERM / post-E2E-failure shutdown + --verify-report
    with tempfile.TemporaryDirectory(
        prefix="jyxia-http-shutdown-", ignore_cleanup_errors=True
    ) as htmp:
        hreport_path = Path(htmp) / "http_shutdown_report.json"
        hout_path = Path(htmp) / "http_harness.log"
        hport = _find_free_tcp_port()
        sub_env = dict(os.environ)
        sub_env.pop("JYXIA_DATABASE_URL", None)
        sub_env.pop("JYXIA_WORKER_DATABASE_URL", None)
        sub_env.pop("JYXIA_MIGRATION_DATABASE_URL", None)
        sub_env.pop("JYXIA_KEYCLOAK_E2E_URL", None)
        sub_env["JYXIA_E2E_REQUIRE_POSTGRES"] = "0"
        sub_env["JYXIA_E2E_REQUIRE_KEYCLOAK"] = "0"

        sig_used = "UNKNOWN"
        with open(hout_path, "w+", encoding="utf-8") as hout_fh:
            hproc = subprocess.Popen(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--port",
                    str(hport),
                    "--report-file",
                    str(hreport_path),
                ],
                cwd=str(ROOT),
                env=sub_env,
                stdin=subprocess.PIPE if sys.platform == "win32" else subprocess.DEVNULL,
                stdout=hout_fh,
                stderr=subprocess.STDOUT,
            )
            try:
                http_deadline = time.monotonic() + 30.0
                while time.monotonic() < http_deadline:
                    try:
                        with urllib.request.urlopen(
                            f"http://127.0.0.1:{hport}/api/v1/health/live", timeout=1.5
                        ) as resp:
                            if resp.status == 200:
                                break
                    except Exception:
                        if hproc.poll() is not None:
                            hout_fh.flush()
                            out = _read_worker_log_tail(hout_path)
                            raise RuntimeError(
                                f"Harness exited early before HTTP readiness (code={hproc.returncode}):\n{out}"
                            )
                        time.sleep(0.15)
                else:
                    hout_fh.flush()
                    out = _read_worker_log_tail(hout_path)
                    raise RuntimeError(
                        f"Timeout waiting for harness HTTP readiness in shutdown test:\n{out}"
                    )

                live_report = json.loads(hreport_path.read_text(encoding="utf-8"))
                live_harness_pid = int(live_report["harness_pid"])
                live_worker_pid = int(live_report["worker_pid"])
                live_worker_ident = live_report.get("worker_proc_identity")
                live_harness_ident = live_report.get("harness_proc_identity")

                assert live_report.get("worker_process_started") is True, live_report
                assert live_report.get("worker_process_alive") is True, live_report
                assert live_report.get("worker_shutdown_confirmed") is False, live_report
                assert _inspect_pid_state(live_worker_pid, live_worker_ident)["alive"] is True

                # Send graceful termination signal (SIGTERM on POSIX) before human reviews (also covers E2E failure abort)
                sig_used = _send_graceful_termination_to_harness_subprocess(hproc)
                hproc.wait(timeout=12.0)
            finally:
                if hproc.poll() is None:
                    hproc.kill()
                    hproc.wait(timeout=3.0)

        assert hproc.returncode == 0, (
            f"Expected harness returncode 0 after {sig_used}, got {hproc.returncode}"
        )
        final_http_report = json.loads(hreport_path.read_text(encoding="utf-8"))
        assert final_http_report.get("stage") == "shutdown_complete", final_http_report
        assert final_http_report.get("finally_block_executed") is True, final_http_report
        assert final_http_report.get("worker_process_started") is True, final_http_report
        assert final_http_report.get("worker_shutdown_requested") is True, final_http_report
        assert final_http_report.get("worker_shutdown_confirmed") is True, final_http_report
        assert final_http_report.get("worker_process_alive") is False, final_http_report
        assert final_http_report.get("worker_exit_code") is not None, final_http_report

        w_final = _inspect_pid_state(live_worker_pid, live_worker_ident)
        h_final = _inspect_pid_state(live_harness_pid, live_harness_ident)
        assert not (w_final["alive"] or w_final["zombie"]), w_final
        assert not (h_final["alive"] or h_final["zombie"]), h_final

        # Also validate through _verify_post_e2e_report (with allow_unreviewed_cases=True)
        _verify_post_e2e_report(
            hreport_path,
            require_postgres=False,
            allow_unreviewed_cases=True,
        )

    print(
        json.dumps(
            {
                "status": "HARNESS_PROCESS_SHUTDOWN_SELF_TEST_OK",
                "platform": sys.platform,
                "signal_tested": sig_used,
                "scenarios_verified": [
                    "proc_stat_parser_active_zombie_reused_terminated",
                    "worker_sigterm_timeout_sigkill_fallback",
                    "shutdown_during_active_processing",
                    "normal_and_failed_e2e_http_harness_sigterm_shutdown",
                ],
            }
        )
    )


def _collect_database_audit_verification(
    *,
    owner_engine: Engine,
    app_engine: Engine,
    report_meta: dict[str, Any],
) -> dict[str, Any]:
    """Query the relational database directly to verify all 9 persistence & audit tables from Section 6."""
    reviewer_id = str(report_meta["reviewer_user_id"])
    org_a_id = str(report_meta["organization_id"])
    org_b_id = str(report_meta["secondary_organization_id"])
    org_unassoc_id = str(report_meta["unassociated_organization_id"])
    oidc_issuer = str(report_meta.get("oidc_issuer") or "")
    expected_ui_case_code = str(report_meta.get("expected_ui_case_code") or UI_UPLOAD_CASE_CODE)
    expected_ui_sha256 = str(report_meta.get("expected_ui_upload_sha256") or "")
    expected_ui_bytes = int(report_meta.get("expected_ui_upload_bytes") or 0)
    expected_ui_filename = str(
        report_meta.get("expected_ui_upload_filename") or UI_UPLOAD_FILENAME
    )

    owner_factory = create_session_factory(owner_engine)
    db = owner_factory()
    try:
        # 1. oidc_auth_states
        oidc_states_rows = db.execute(
            text(
                "SELECT id, issuer, redirect_uri, next_path, consumed_at, expires_at "
                "FROM oidc_auth_states WHERE issuer = :iss ORDER BY created_at DESC"
            ),
            {"iss": oidc_issuer},
        ).fetchall()
        consumed_oidc_states = [
            {
                "id": str(r[0]),
                "issuer": str(r[1]),
                "redirect_uri": str(r[2]),
                "next_path": r[3],
                "consumed_at": str(r[4]) if r[4] is not None else None,
            }
            for r in oidc_states_rows
            if r[4] is not None
        ]

        # 2. auth_sessions for reviewer_id
        sess_rows = db.execute(
            text(
                "SELECT id, active_organization_id, auth_method, acr, amr_json, "
                "mfa_verified_at, revoked_at, revocation_reason, session_token_hash "
                "FROM auth_sessions WHERE user_id = :uid ORDER BY created_at ASC"
            ),
            {"uid": reviewer_id},
        ).fetchall()
        sessions_list: list[dict[str, Any]] = []
        logout_revoked_hashes: list[str] = []
        rotated_revoked_hashes: list[str] = []
        for sr in sess_rows:
            raw_amr = sr[4]
            if isinstance(raw_amr, str):
                with contextlib.suppress(Exception):
                    raw_amr = json.loads(raw_amr)
            amr_list = list(raw_amr) if isinstance(raw_amr, (list, tuple)) else []
            rev_reason = str(sr[7]) if sr[7] is not None else None
            tok_hash = str(sr[8])
            if sr[6] is not None:
                if rev_reason == "explicit_logout":
                    logout_revoked_hashes.append(tok_hash)
                elif rev_reason == "rotated_on_organization_select":
                    rotated_revoked_hashes.append(tok_hash)
            sessions_list.append(
                {
                    "session_id": str(sr[0]),
                    "active_organization_id": str(sr[1]) if sr[1] is not None else None,
                    "auth_method": str(sr[2]),
                    "acr": str(sr[3]),
                    "amr": amr_list,
                    "mfa_verified": sr[5] is not None,
                    "revoked": sr[6] is not None,
                    "revocation_reason": rev_reason,
                }
            )
        active_unrevoked_sessions = [s for s in sessions_list if not s["revoked"]]
        rotated_sessions = [
            s
            for s in sessions_list
            if s["revocation_reason"] == "rotated_on_organization_select"
        ]
        logout_revoked_sessions = [
            s for s in sessions_list if s["revocation_reason"] == "explicit_logout"
        ]

        # 3. security_auth_events & chain integrity
        chain_check = SecurityAuditRepository.verify_chain_detailed(db)
        sec_events_rows = db.execute(
            text(
                "SELECT event_type, outcome, reason_code, user_id, organization_id "
                "FROM security_auth_events ORDER BY sequence_number ASC"
            )
        ).fetchall()
        user_sec_events = [
            {
                "event_type": str(r[0]),
                "outcome": str(r[1]),
                "reason_code": str(r[2]),
                "organization_id": str(r[4]) if r[4] is not None else None,
            }
            for r in sec_events_rows
            if str(r[3] or "") == reviewer_id or str(r[0]) == "OIDC_LOGIN_STARTED"
        ]
        event_types_seen = [e["event_type"] for e in user_sec_events]

        # 4. organizations & memberships
        memberships_rows = db.execute(
            text(
                "SELECT organization_id, role, status FROM organization_memberships "
                "WHERE user_id = :uid"
            ),
            {"uid": reviewer_id},
        ).fetchall()
        active_member_orgs = {
            str(r[0]): {"role": str(r[1]), "status": str(r[2])}
            for r in memberships_rows
            if str(r[2]) == "active"
        }
        org_b_cases = [
            str(r[0])
            for r in db.execute(
                text("SELECT case_code FROM document_cases WHERE organization_id = :oid"),
                {"oid": org_b_id},
            ).fetchall()
        ]

        # 5. document_cases in Org A (including UI-created case)
        org_a_cases_rows = db.execute(
            text(
                "SELECT id, case_code, readiness_state, procedure_reference, declared_laterality "
                "FROM document_cases WHERE organization_id = :oid"
            ),
            {"oid": org_a_id},
        ).fetchall()
        org_a_cases_by_code = {
            str(r[1]): {
                "case_id": str(r[0]),
                "case_code": str(r[1]),
                "readiness_state": str(r[2]),
                "procedure_reference": r[3],
                "declared_laterality": r[4],
            }
            for r in org_a_cases_rows
        }
        ui_case_info = org_a_cases_by_code.get(expected_ui_case_code)
        ui_case_id = ui_case_info["case_id"] if ui_case_info else None

        # 6. document_versions for UI-uploaded PDF
        ui_versions: list[dict[str, Any]] = []
        ui_runs: list[dict[str, Any]] = []
        ui_assessments: list[dict[str, Any]] = []
        if ui_case_id:
            ver_rows = db.execute(
                text(
                    "SELECT dv.id, dv.version_number, dv.original_filename, dv.mime_type, "
                    "dv.byte_size, dv.sha256_hex "
                    "FROM document_versions dv "
                    "JOIN documents d ON d.id = dv.document_id "
                    "WHERE d.organization_id = :oid AND d.case_id = :cid"
                ),
                {"oid": org_a_id, "cid": ui_case_id},
            ).fetchall()
            ui_versions = [
                {
                    "version_id": str(r[0]),
                    "version_number": int(r[1]),
                    "original_filename": str(r[2]),
                    "mime_type": str(r[3]),
                    "byte_size": int(r[4]),
                    "sha256_hex": str(r[5]),
                }
                for r in ver_rows
            ]
            run_rows = db.execute(
                text(
                    "SELECT pr.id, pr.step_type, pr.status, pr.lease_token_hash, pr.lease_expires_at "
                    "FROM processing_runs pr "
                    "LEFT JOIN document_versions dv ON dv.id = pr.document_version_id AND dv.organization_id = pr.organization_id "
                    "LEFT JOIN documents d ON d.id = dv.document_id AND d.organization_id = dv.organization_id "
                    "WHERE pr.organization_id = :oid AND (pr.case_id = :cid OR d.case_id = :cid)"
                ),
                {"oid": org_a_id, "cid": ui_case_id},
            ).fetchall()
            ui_runs = [
                {
                    "run_id": str(r[0]),
                    "step_type": str(r[1]),
                    "status": str(r[2]),
                    "has_active_lease": r[3] is not None or r[4] is not None,
                }
                for r in run_rows
            ]
            assess_rows = db.execute(
                text(
                    "SELECT id, assessment_sequence, readiness_state, human_review_completed "
                    "FROM consistency_assessments WHERE organization_id = :oid AND case_id = :cid "
                    "ORDER BY assessment_sequence ASC"
                ),
                {"oid": org_a_id, "cid": ui_case_id},
            ).fetchall()
            ui_assessments = [
                {
                    "assessment_id": str(r[0]),
                    "sequence": int(r[1]),
                    "readiness_state": str(r[2]),
                    "human_review_completed": bool(r[3]),
                }
                for r in assess_rows
            ]

        # 8. human_reviews persisted by reviewer_id in Org A
        hr_rows = db.execute(
            text(
                "SELECT hr.id, d.case_id, hr.document_version_id, hr.reviewer_user_id, hr.action_type "
                "FROM human_reviews hr "
                "JOIN document_versions dv ON dv.id = hr.document_version_id AND dv.organization_id = hr.organization_id "
                "JOIN documents d ON d.id = dv.document_id AND d.organization_id = dv.organization_id "
                "WHERE hr.organization_id = :oid AND hr.reviewer_user_id = :uid"
            ),
            {"oid": org_a_id, "uid": reviewer_id},
        ).fetchall()
        human_reviews_summary = [
            {
                "review_id": str(r[0]),
                "case_id": str(r[1]),
                "version_id": str(r[2]),
                "reviewer_user_id": str(r[3]),
                "action_type": str(r[4]),
            }
            for r in hr_rows
        ]
    finally:
        db.close()

    # Verify revoked sessions (both explicit_logout and rotated_on_organization_select) and the 7-scenario
    # RLS proof matrix under least-privilege runtime role jyxia_app in PostgreSQL 16.
    # In SQLite mode, revoked_session_rls_blocked MUST be None and rls_proof_matrix MUST be marked
    # 'not_applicable_sqlite' (never claiming PostgreSQL FORCE RLS approval on SQLite).
    revoked_session_rls_blocked: bool | None = None
    rls_proof_matrix: dict[str, Any]
    valid_seed_hash = str(report_meta.get("session_token_hash") or "")
    seed_actor_id = str(report_meta.get("seed_operator_user_id") or reviewer_id)

    if app_engine.dialect.name != "postgresql":
        revoked_session_rls_blocked = None
        rls_proof_matrix = _build_not_applicable_sqlite_rls_matrix()
    elif not logout_revoked_hashes or not rotated_revoked_hashes or not valid_seed_hash:
        revoked_session_rls_blocked = False
        rls_proof_matrix = {
            "status": "failed",
            "backend": "postgresql",
            "current_user": "jyxia_app",
            "force_rls_validated": False,
            "reason": "missing_required_session_hashes_for_rls_matrix",
            "has_logout_revoked_hash": bool(logout_revoked_hashes),
            "has_rotated_revoked_hash": bool(rotated_revoked_hashes),
            "has_valid_seed_hash": bool(valid_seed_hash),
            "scenarios": {
                name: {
                    "status": "not_executed",
                    "backend": "postgresql",
                    "current_user": "jyxia_app",
                    "query_or_function": None,
                    "rows_returned": None,
                    "sqlstate": None,
                    "expected_message": None,
                    "evidence": "Not executed due to missing required session hashes.",
                }
                for name in _REQUIRED_RLS_SCENARIO_NAMES
            },
            "forged_tenant_controls": {
                "session_gate_without_guc_blocked": "not_executed",
                "same_tenant_read_with_forged_guc": "not_executed",
                "cross_tenant_write_blocked": "not_executed",
                "unauthorized_audit_append_blocked": "not_executed",
            },
        }
    else:
        revoked_session_rls_blocked = False
        logout_hash = logout_revoked_hashes[-1]
        rotated_hash = rotated_revoked_hashes[-1]
        app_sess = create_session_factory(app_engine)()
        try:
            pg_current_user = str(
                app_sess.execute(text("SELECT current_user")).scalar() or ""
            ).strip()
            app_sess.rollback()
            if pg_current_user != "jyxia_app":
                raise RuntimeError(
                    f"RLS proof matrix must run strictly as 'jyxia_app', got '{pg_current_user}'."
                )

            def _probe_definer_audit_append(
                *,
                ctx_org: str | None,
                ctx_user: str | None,
                ctx_sess_hash: str | None,
                target_org: str,
                actor_user: str,
                expected_message_substring: str,
            ) -> dict[str, Any]:
                params = _build_valid_audit_append_params(
                    app_sess,
                    target_org=target_org,
                    actor_user=actor_user,
                    session_token_hash=ctx_sess_hash,
                )
                clear_pg_rls_context(app_sess)
                apply_pg_rls_context(app_sess, organization_id=ctx_org, user_id=ctx_user)
                if ctx_sess_hash is not None:
                    apply_pg_identity_context(app_sess, session_token_hash=ctx_sess_hash)
                try:
                    app_sess.execute(
                        text(
                            "SELECT public.jyxia_append_audit_event("
                            ":p_id, :p_organization_id, :p_schema_version, :p_sequence_number, "
                            ":p_actor_user_id, :p_event_type, :p_target_entity_type, "
                            ":p_target_entity_id, :p_payload_json, :p_prev_event_hash, "
                            ":p_event_hash, :p_created_at)"
                        ),
                        params,
                    )
                    app_sess.rollback()
                except BaseException as exc:
                    app_sess.rollback()
                    return _validate_pg_definer_rejection_exception(
                        exc,
                        expected_message_substring=expected_message_substring,
                    )
                return {
                    "blocked": False,
                    "sqlstate": None,
                    "expected_message": expected_message_substring,
                    "actual_message": "public.jyxia_append_audit_event unexpectedly succeeded",
                }

            def _verify_blocked_session_hash(
                candidate_hash: str,
                *,
                scenario_label: str,
                expected_definer_msg: str,
            ) -> dict[str, Any]:
                # A. Without manual org GUC (application session gate): get_session_with_identity returns None,
                #    app.current_organization_id remains empty, and document_cases returns 0 rows.
                clear_pg_rls_context(app_sess)
                resolved = IdentityAndSessionRepository.get_session_with_identity(
                    app_sess, session_token_hash=candidate_hash
                )
                org_guc_after_lookup = str(
                    app_sess.execute(
                        text("SELECT COALESCE(current_setting('app.current_organization_id', true), '')")
                    ).scalar()
                    or ""
                )
                cases_via_auth = int(
                    app_sess.execute(
                        text("SELECT count(*) FROM document_cases WHERE organization_id = :oid"),
                        {"oid": org_a_id},
                    ).scalar()
                    or 0
                )
                # B. Direct SELECT on auth_sessions & external_identities even if org/user GUCs are set:
                apply_pg_rls_context(app_sess, organization_id=org_a_id, user_id=reviewer_id)
                apply_pg_identity_context(app_sess, session_token_hash=candidate_hash)
                vis_sess = int(
                    app_sess.execute(text("SELECT count(*) FROM auth_sessions")).scalar() or 0
                )
                vis_ident = int(
                    app_sess.execute(text("SELECT count(*) FROM external_identities")).scalar() or 0
                )
                app_sess.rollback()
                # C. SECURITY DEFINER audit append rejection with valid sequence_number (SQLSTATE P0001):
                definer_res = _probe_definer_audit_append(
                    ctx_org=org_a_id,
                    ctx_user=reviewer_id,
                    ctx_sess_hash=candidate_hash,
                    target_org=org_a_id,
                    actor_user=reviewer_id,
                    expected_message_substring=expected_definer_msg,
                )
                blocked = (
                    resolved is None
                    and org_guc_after_lookup == ""
                    and cases_via_auth == 0
                    and vis_sess == 0
                    and vis_ident == 0
                    and bool(definer_res["blocked"])
                    and definer_res["sqlstate"] == "P0001"
                )
                return {
                    "status": "passed" if blocked else "failed",
                    "backend": "postgresql",
                    "current_user": pg_current_user,
                    "query_or_function": (
                        "IdentityAndSessionRepository.get_session_with_identity + "
                        "SELECT count(*) FROM document_cases/auth_sessions/external_identities + "
                        "public.jyxia_append_audit_event"
                    ),
                    "rows_returned": {
                        "get_session_with_identity": 0 if resolved is None else 1,
                        "document_cases_without_manual_guc": cases_via_auth,
                        "auth_sessions": vis_sess,
                        "external_identities": vis_ident,
                    },
                    "org_guc_remained_empty": org_guc_after_lookup == "",
                    "sqlstate": definer_res["sqlstate"],
                    "expected_message": expected_definer_msg,
                    "actual_message": definer_res["actual_message"],
                    "evidence": (
                        f"{scenario_label}: get_session_with_identity returned None, "
                        f"app.current_organization_id remained empty, document_cases/auth_sessions/"
                        f"external_identities returned 0 rows, and public.jyxia_append_audit_event "
                        f"rejected with SQLSTATE {definer_res['sqlstate']} ({definer_res['actual_message']})."
                    ),
                }

            scenarios_map: dict[str, dict[str, Any]] = {}

            # 1. Valid session with correct context -> Access permitted (including valid audit append in rolled-back tx)
            valid_params = _build_valid_audit_append_params(
                app_sess,
                target_org=org_a_id,
                actor_user=seed_actor_id,
                session_token_hash=valid_seed_hash,
            )
            clear_pg_rls_context(app_sess)
            valid_resolved = IdentityAndSessionRepository.get_session_with_identity(
                app_sess, session_token_hash=valid_seed_hash
            )
            valid_org_guc = str(
                app_sess.execute(
                    text("SELECT COALESCE(current_setting('app.current_organization_id', true), '')")
                ).scalar()
                or ""
            )
            valid_vis_sess = int(
                app_sess.execute(text("SELECT count(*) FROM auth_sessions")).scalar() or 0
            )
            valid_vis_ident = int(
                app_sess.execute(text("SELECT count(*) FROM external_identities")).scalar() or 0
            )
            valid_vis_cases_a = int(
                app_sess.execute(
                    text("SELECT count(*) FROM document_cases WHERE organization_id = :oid"),
                    {"oid": org_a_id},
                ).scalar()
                or 0
            )
            app_sess.execute(
                text(
                    "SELECT public.jyxia_append_audit_event("
                    ":p_id, :p_organization_id, :p_schema_version, :p_sequence_number, "
                    ":p_actor_user_id, :p_event_type, :p_target_entity_type, "
                    ":p_target_entity_id, :p_payload_json, :p_prev_event_hash, "
                    ":p_event_hash, :p_created_at)"
                ),
                valid_params,
            )
            app_sess.rollback()
            valid_ok = (
                valid_resolved is not None
                and valid_org_guc == org_a_id
                and valid_vis_sess == 1
                and valid_vis_ident == 1
                and valid_vis_cases_a >= 3
            )
            scenarios_map["valid_session_correct_context"] = {
                "status": "passed" if valid_ok else "failed",
                "backend": "postgresql",
                "current_user": pg_current_user,
                "query_or_function": (
                    "IdentityAndSessionRepository.get_session_with_identity + "
                    "SELECT count(*) FROM auth_sessions/external_identities/document_cases + "
                    "public.jyxia_append_audit_event (rolled back)"
                ),
                "rows_returned": {
                    "auth_sessions": valid_vis_sess,
                    "external_identities": valid_vis_ident,
                    "document_cases": valid_vis_cases_a,
                },
                "sqlstate": None,
                "expected_message": None,
                "evidence": (
                    "Active unrevoked session resolved via RLS, bound app.current_organization_id, "
                    f"returned 1 auth_session, 1 external_identity, {valid_vis_cases_a} document_cases, "
                    f"and succeeded on public.jyxia_append_audit_event with sequence_number={valid_params['p_sequence_number']}."
                ),
            }

            # 2. Session revoked by explicit logout -> Access blocked
            scenarios_map["revoked_by_logout"] = _verify_blocked_session_hash(
                logout_hash,
                scenario_label="explicit_logout revoked session",
                expected_definer_msg="Audit append rejected: authenticated session has been revoked",
            )

            # 3. Session revoked by organization switch rotation -> Access blocked
            scenarios_map["revoked_by_rotation"] = _verify_blocked_session_hash(
                rotated_hash,
                scenario_label="rotated_on_organization_select revoked session",
                expected_definer_msg="Audit append rejected: authenticated session has been revoked",
            )

            # 4. Non-existent session (64-char hex not in DB) -> Access blocked
            scenarios_map["nonexistent_session"] = _verify_blocked_session_hash(
                "0" * 64,
                scenario_label="non-existent 64-char hex session",
                expected_definer_msg="Audit append rejected: session_token_hash does not match any authenticated session",
            )

            # 5. Invalid session hash format -> Access blocked
            scenarios_map["invalid_hash"] = _verify_blocked_session_hash(
                "invalid_non_hex_session_token_hash",
                scenario_label="malformed non-hex64 session hash",
                expected_definer_msg="Audit append rejected: runtime role requires valid authenticated session_token_hash proof",
            )

            # 6. Unauthorized organization (org_unassoc_id) under a valid active session ->
            #    Authorized Org A membership IS visible, while unassociated Org returns None
            #    and SECURITY DEFINER audit append rejects target_org != session.active_organization_id.
            clear_pg_rls_context(app_sess)
            assoc_membership = IdentityAndSessionRepository.get_active_membership_for_org(
                app_sess,
                user_id=seed_actor_id,
                organization_id=org_a_id,
                session_token_hash=valid_seed_hash,
            )
            unassoc_membership = IdentityAndSessionRepository.get_active_membership_for_org(
                app_sess,
                user_id=seed_actor_id,
                organization_id=org_unassoc_id,
                session_token_hash=valid_seed_hash,
            )
            app_sess.rollback()
            unassoc_expected_msg = "Audit append rejected: session active_organization_id"
            unassoc_definer_res = _probe_definer_audit_append(
                ctx_org=org_unassoc_id,
                ctx_user=seed_actor_id,
                ctx_sess_hash=valid_seed_hash,
                target_org=org_unassoc_id,
                actor_user=seed_actor_id,
                expected_message_substring=unassoc_expected_msg,
            )
            unassoc_ok = (
                assoc_membership is not None
                and unassoc_membership is None
                and bool(unassoc_definer_res["blocked"])
                and unassoc_definer_res["sqlstate"] == "P0001"
                and "does not match target organization" in unassoc_definer_res["actual_message"]
            )
            scenarios_map["unauthorized_organization"] = {
                "status": "passed" if unassoc_ok else "failed",
                "backend": "postgresql",
                "current_user": pg_current_user,
                "query_or_function": (
                    "IdentityAndSessionRepository.get_active_membership_for_org(session_token_hash=...) + "
                    "public.jyxia_append_audit_event"
                ),
                "rows_returned": {
                    "authorized_organization_memberships": 1 if assoc_membership is not None else 0,
                    "unauthorized_organization_memberships": 0 if unassoc_membership is None else 1,
                },
                "sqlstate": unassoc_definer_res["sqlstate"],
                "expected_message": unassoc_expected_msg,
                "actual_message": unassoc_definer_res["actual_message"],
                "evidence": (
                    "Under valid active session proof, authorized organization membership resolved (1 row), "
                    "unassociated organization returned 0 memberships under RLS, and "
                    f"public.jyxia_append_audit_event rejected with SQLSTATE {unassoc_definer_res['sqlstate']} "
                    f"({unassoc_definer_res['actual_message']})."
                ),
            }

            # 7. Forged tenant context (Sub-scenarios 7A, 7B, 7C, 7D)
            # 7A. Without session and without org GUC -> session gate leaves GUC empty, document_cases returns 0 rows
            clear_pg_rls_context(app_sess)
            resolved_7a = IdentityAndSessionRepository.get_session_with_identity(
                app_sess, session_token_hash=logout_hash
            )
            org_guc_7a = str(
                app_sess.execute(
                    text("SELECT COALESCE(current_setting('app.current_organization_id', true), '')")
                ).scalar()
                or ""
            )
            cases_7a = int(
                app_sess.execute(text("SELECT count(*) FROM document_cases")).scalar() or 0
            )
            app_sess.rollback()
            session_gate_without_guc_blocked = (
                "passed"
                if (resolved_7a is None and org_guc_7a == "" and cases_7a == 0)
                else "failed"
            )

            # 7B. Without session, manual app.current_organization_id (Org A) on a direct jyxia_app connection:
            #     ALL operational, audit, membership, and identity tables MUST return 0 rows under 20261129_0011 RLS.
            clear_pg_rls_context(app_sess)
            apply_pg_rls_context(app_sess, organization_id=org_a_id, user_id=reviewer_id)
            forged_vis_sess = int(
                app_sess.execute(text("SELECT count(*) FROM auth_sessions")).scalar() or 0
            )
            forged_vis_ident = int(
                app_sess.execute(text("SELECT count(*) FROM external_identities")).scalar() or 0
            )
            same_tenant_cases_7b = int(
                app_sess.execute(
                    text("SELECT count(*) FROM document_cases WHERE organization_id = :oid"),
                    {"oid": org_a_id},
                ).scalar()
                or 0
            )
            same_tenant_docs_7b = int(
                app_sess.execute(
                    text("SELECT count(*) FROM documents WHERE organization_id = :oid"),
                    {"oid": org_a_id},
                ).scalar()
                or 0
            )
            same_tenant_reviews_7b = int(
                app_sess.execute(
                    text("SELECT count(*) FROM human_reviews WHERE organization_id = :oid"),
                    {"oid": org_a_id},
                ).scalar()
                or 0
            )
            same_tenant_audit_7b = int(
                app_sess.execute(
                    text("SELECT count(*) FROM audit_events WHERE organization_id = :oid"),
                    {"oid": org_a_id},
                ).scalar()
                or 0
            )
            same_tenant_sec_audit_7b = int(
                app_sess.execute(
                    text("SELECT count(*) FROM security_auth_events WHERE organization_id = :oid"),
                    {"oid": org_a_id},
                ).scalar()
                or 0
            )
            same_tenant_memberships_7b = int(
                app_sess.execute(text("SELECT count(*) FROM organization_memberships")).scalar()
                or 0
            )
            app_sess.rollback()
            same_tenant_read_with_forged_guc = (
                "passed"
                if (
                    forged_vis_sess == 0
                    and forged_vis_ident == 0
                    and same_tenant_cases_7b == 0
                    and same_tenant_docs_7b == 0
                    and same_tenant_reviews_7b == 0
                    and same_tenant_audit_7b == 0
                    and same_tenant_sec_audit_7b == 0
                    and same_tenant_memberships_7b == 0
                )
                else "failed"
            )

            # 7B-cross. Without session, forged Org B GUC MUST also return 0 rows across operational/audit/membership tables
            clear_pg_rls_context(app_sess)
            apply_pg_rls_context(app_sess, organization_id=org_b_id, user_id=seed_actor_id)
            forged_org_b_cases = int(
                app_sess.execute(
                    text("SELECT count(*) FROM document_cases WHERE organization_id = :oid"),
                    {"oid": org_b_id},
                ).scalar()
                or 0
            )
            forged_org_b_audit = int(
                app_sess.execute(
                    text("SELECT count(*) FROM audit_events WHERE organization_id = :oid"),
                    {"oid": org_b_id},
                ).scalar()
                or 0
            )
            forged_org_b_memberships = int(
                app_sess.execute(text("SELECT count(*) FROM organization_memberships")).scalar()
                or 0
            )
            app_sess.rollback()
            cross_tenant_read_with_forged_guc_blocked = (
                "passed"
                if (
                    forged_org_b_cases == 0
                    and forged_org_b_audit == 0
                    and forged_org_b_memberships == 0
                )
                else "failed"
            )

            # 7B-session-cross. Valid Org A session (valid_seed_hash) with GUC manually switched to Org B MUST see 0 Org B operational/audit rows
            clear_pg_rls_context(app_sess)
            apply_pg_rls_context(
                app_sess,
                organization_id=org_b_id,
                user_id=seed_actor_id,
                session_token_hash=valid_seed_hash,
            )
            sess_a_forged_b_cases = int(
                app_sess.execute(
                    text("SELECT count(*) FROM document_cases WHERE organization_id = :oid"),
                    {"oid": org_b_id},
                ).scalar()
                or 0
            )
            sess_a_forged_b_docs = int(
                app_sess.execute(
                    text("SELECT count(*) FROM documents WHERE organization_id = :oid"),
                    {"oid": org_b_id},
                ).scalar()
                or 0
            )
            sess_a_forged_b_audit = int(
                app_sess.execute(
                    text("SELECT count(*) FROM audit_events WHERE organization_id = :oid"),
                    {"oid": org_b_id},
                ).scalar()
                or 0
            )
            sess_a_forged_b_sec = int(
                app_sess.execute(
                    text("SELECT count(*) FROM security_auth_events WHERE organization_id = :oid"),
                    {"oid": org_b_id},
                ).scalar()
                or 0
            )
            app_sess.rollback()
            valid_session_forged_cross_org_guc_blocked = (
                "passed"
                if (
                    sess_a_forged_b_cases == 0
                    and sess_a_forged_b_docs == 0
                    and sess_a_forged_b_audit == 0
                    and sess_a_forged_b_sec == 0
                )
                else "failed"
            )

            # 7B-user-spoof. Forged app.current_user_id without session (or cross-user under another session) MUST NOT expose memberships
            clear_pg_rls_context(app_sess)
            apply_pg_rls_context(app_sess, organization_id=None, user_id=reviewer_id)
            forged_user_only_memberships = int(
                app_sess.execute(text("SELECT count(*) FROM organization_memberships")).scalar()
                or 0
            )
            app_sess.rollback()
            clear_pg_rls_context(app_sess)
            apply_pg_rls_context(
                app_sess,
                organization_id=org_b_id,
                user_id=reviewer_id,
                session_token_hash=valid_seed_hash,
            )
            cross_user_memberships_in_org_b = int(
                app_sess.execute(
                    text(
                        "SELECT count(*) FROM organization_memberships "
                        "WHERE user_id <> :sid"
                    ),
                    {"sid": seed_actor_id},
                ).scalar()
                or 0
            )
            app_sess.rollback()
            forged_user_membership_blocked = (
                "passed"
                if (forged_user_only_memberships == 0 and cross_user_memberships_in_org_b == 0)
                else "failed"
            )

            # 7C. Direct INSERT into Org B without session AND with Org A session + forged Org B GUC -> blocked by WITH CHECK (SQLSTATE 42501)
            clear_pg_rls_context(app_sess)
            apply_pg_rls_context(app_sess, organization_id=org_b_id, user_id=reviewer_id)
            insert_probe_no_sess: dict[str, Any] = {
                "blocked": False,
                "sqlstate": None,
                "expected_message": "new row violates row-level security policy",
                "actual_message": "Sessionless INSERT unexpectedly succeeded",
            }
            try:
                app_sess.execute(
                    text(
                        "INSERT INTO document_cases "
                        "(id, organization_id, case_code, readiness_state, administrative_only, "
                        "clinical_approval, created_at, updated_at) "
                        "VALUES ('forged-rls-case-nosess', :org_b, 'FORGED-NS-B', 'pendente', TRUE, FALSE, now(), now())"
                    ),
                    {"org_b": org_b_id},
                )
                app_sess.rollback()
            except BaseException as exc:
                app_sess.rollback()
                insert_probe_no_sess = _validate_pg_rls_with_check_exception(exc)

            clear_pg_rls_context(app_sess)
            apply_pg_rls_context(
                app_sess,
                organization_id=org_b_id,
                user_id=seed_actor_id,
                session_token_hash=valid_seed_hash,
            )
            insert_probe: dict[str, Any] = {
                "blocked": False,
                "sqlstate": None,
                "expected_message": "new row violates row-level security policy",
                "actual_message": "Cross-tenant INSERT with Org A session unexpectedly succeeded",
            }
            try:
                app_sess.execute(
                    text(
                        "INSERT INTO document_cases "
                        "(id, organization_id, case_code, readiness_state, administrative_only, "
                        "clinical_approval, created_at, updated_at) "
                        "VALUES ('forged-rls-case', :org_b, 'FORGED-B', 'pendente', TRUE, FALSE, now(), now())"
                    ),
                    {"org_b": org_b_id},
                )
                app_sess.rollback()
            except BaseException as exc:
                app_sess.rollback()
                insert_probe = _validate_pg_rls_with_check_exception(exc)

            cross_tenant_write_blocked = (
                "passed"
                if (
                    insert_probe_no_sess["blocked"]
                    and insert_probe_no_sess["sqlstate"] == "42501"
                    and insert_probe["blocked"]
                    and insert_probe["sqlstate"] == "42501"
                )
                else "failed"
            )

            # 7D. Audit append in unauthorized/mismatched tenant (Org B with session bound to Org A) -> P0001
            forged_expected_msg = "Audit append rejected: session active_organization_id"
            forged_definer_res = _probe_definer_audit_append(
                ctx_org=org_b_id,
                ctx_user=seed_actor_id,
                ctx_sess_hash=valid_seed_hash,
                target_org=org_b_id,
                actor_user=seed_actor_id,
                expected_message_substring=forged_expected_msg,
            )
            unauthorized_audit_append_blocked = (
                "passed"
                if (
                    forged_definer_res["blocked"]
                    and forged_definer_res["sqlstate"] == "P0001"
                    and "does not match target organization" in forged_definer_res["actual_message"]
                )
                else "failed"
            )

            forged_controls = {
                "session_gate_without_guc_blocked": session_gate_without_guc_blocked,
                "same_tenant_read_with_forged_guc": same_tenant_read_with_forged_guc,
                "cross_tenant_read_with_forged_guc_blocked": cross_tenant_read_with_forged_guc_blocked,
                "valid_session_forged_cross_org_guc_blocked": valid_session_forged_cross_org_guc_blocked,
                "forged_user_membership_blocked": forged_user_membership_blocked,
                "cross_tenant_write_blocked": cross_tenant_write_blocked,
                "unauthorized_audit_append_blocked": unauthorized_audit_append_blocked,
            }
            scenario_7_ok = all(val == "passed" for val in forged_controls.values())
            scenarios_map["forged_tenant_context"] = {
                "status": "passed" if scenario_7_ok else "failed",
                "backend": "postgresql",
                "current_user": pg_current_user,
                "query_or_function": (
                    "7A: get_session_with_identity + SELECT document_cases without GUC; "
                    "7B: sessionless manual org A/B GUC SELECT across operational/audit/membership/identity tables; "
                    "7B-session-cross: Org A session with manual Org B GUC SELECT; "
                    "7B-user-spoof: forged app.current_user_id SELECT on organization_memberships; "
                    "7C: sessionless & cross-tenant INSERT INTO document_cases; "
                    "7D: cross-tenant public.jyxia_append_audit_event"
                ),
                "rows_returned": {
                    "7a_document_cases_without_guc": cases_7a,
                    "7b_auth_sessions_with_manual_guc": forged_vis_sess,
                    "7b_external_identities_with_manual_guc": forged_vis_ident,
                    "7b_same_tenant_document_cases_with_manual_guc": same_tenant_cases_7b,
                    "7b_same_tenant_documents_with_manual_guc": same_tenant_docs_7b,
                    "7b_same_tenant_human_reviews_with_manual_guc": same_tenant_reviews_7b,
                    "7b_same_tenant_audit_events_with_manual_guc": same_tenant_audit_7b,
                    "7b_same_tenant_security_auth_events_with_manual_guc": same_tenant_sec_audit_7b,
                    "7b_same_tenant_memberships_with_manual_guc": same_tenant_memberships_7b,
                    "7b_forged_org_b_cases": forged_org_b_cases,
                    "7b_forged_org_b_audit": forged_org_b_audit,
                    "7b_forged_org_b_memberships": forged_org_b_memberships,
                    "7b_sess_a_forged_b_cases": sess_a_forged_b_cases,
                    "7b_sess_a_forged_b_docs": sess_a_forged_b_docs,
                    "7b_sess_a_forged_b_audit": sess_a_forged_b_audit,
                    "7b_sess_a_forged_b_sec": sess_a_forged_b_sec,
                    "7b_forged_user_only_memberships": forged_user_only_memberships,
                    "7b_cross_user_memberships_in_org_b": cross_user_memberships_in_org_b,
                },
                "sqlstate": {
                    "7c_sessionless_insert": insert_probe_no_sess["sqlstate"],
                    "7c_cross_tenant_insert": insert_probe["sqlstate"],
                    "7d_cross_tenant_audit_append": forged_definer_res["sqlstate"],
                },
                "expected_message": {
                    "7c_sessionless_insert": insert_probe_no_sess["expected_message"],
                    "7c_cross_tenant_insert": insert_probe["expected_message"],
                    "7d_cross_tenant_audit_append": forged_definer_res["expected_message"],
                },
                "actual_message": {
                    "7c_sessionless_insert": insert_probe_no_sess["actual_message"],
                    "7c_cross_tenant_insert": insert_probe["actual_message"],
                    "7d_cross_tenant_audit_append": forged_definer_res["actual_message"],
                },
                "controls": forged_controls,
                "evidence": (
                    f"7A blocked read (0 rows) when session lookup failed and GUC remained empty; "
                    f"7B blocked sessionless manual Org A/B GUC reads (0 rows across operational, audit, membership, and identity tables) "
                    f"and blocked Org A session with manual Org B GUC (0 rows) plus forged app.current_user_id membership reads (0 rows); "
                    f"7C blocked sessionless and cross-tenant INSERT with SQLSTATE {insert_probe_no_sess['sqlstate']}/{insert_probe['sqlstate']}; "
                    f"7D blocked cross-tenant audit append with SQLSTATE {forged_definer_res['sqlstate']}."
                ),
            }

            all_passed = all(
                scenarios_map[name]["status"] == "passed"
                for name in _REQUIRED_RLS_SCENARIO_NAMES
            )
            revoked_session_rls_blocked = all_passed
            rls_proof_matrix = {
                "status": "passed" if all_passed else "failed",
                "backend": "postgresql",
                "current_user": pg_current_user,
                "force_rls_validated": True,
                "scenarios": scenarios_map,
                "forged_tenant_controls": forged_controls,
            }
        finally:
            app_sess.rollback()
            app_sess.close()

    return {
        "db_mode": "postgresql" if app_engine.dialect.name == "postgresql" else "sqlite_file",
        "auth_mode": report_meta.get("auth_mode"),
        "oidc_consumed_states_count": len(consumed_oidc_states),
        "oidc_consumed_states": consumed_oidc_states,
        "reviewer_sessions_total": len(sessions_list),
        "reviewer_active_unrevoked_sessions": len(active_unrevoked_sessions),
        "reviewer_rotated_sessions_count": len(rotated_sessions),
        "reviewer_logout_revoked_sessions_count": len(logout_revoked_sessions),
        "reviewer_sessions": sessions_list,
        "revoked_session_rls_blocked": revoked_session_rls_blocked,
        "rls_proof_matrix": rls_proof_matrix,
        "security_audit_chain_valid": chain_check.valid,
        "security_audit_event_count": chain_check.event_count,
        "security_event_types_seen": event_types_seen,
        "active_member_org_ids": sorted(active_member_orgs.keys()),
        "unassociated_org_has_membership": org_unassoc_id in active_member_orgs,
        "secondary_org_cases": org_b_cases,
        "ui_created_case": ui_case_info,
        "ui_uploaded_versions": ui_versions,
        "expected_ui_upload_sha256": expected_ui_sha256,
        "expected_ui_upload_bytes": expected_ui_bytes,
        "expected_ui_upload_filename": expected_ui_filename,
        "ui_processing_runs": ui_runs,
        "ui_assessments": ui_assessments,
        "human_reviews_count": len(human_reviews_summary),
    }


def _assert_database_audit_verification(
    audit_ver: dict[str, Any],
    *,
    require_postgres: bool = False,
    require_keycloak: bool,
    org_a_id: str,
    org_b_id: str,
    db_mode: str | None = None,
) -> None:
    """Enforce all Section 6 database audit, persistence, and dialect-aware RLS matrix assertions."""
    effective_db_mode = db_mode or str(audit_ver.get("db_mode") or "")
    if require_postgres and effective_db_mode != "postgresql":
        raise RuntimeError(
            f"JYXIA_E2E_REQUIRE_POSTGRES=1: expected db_mode='postgresql', got '{effective_db_mode}'."
        )

    auth_mode = audit_ver.get("auth_mode")
    if require_keycloak and auth_mode != "keycloak_oidc_mfa":
        raise RuntimeError(
            f"JYXIA_E2E_REQUIRE_KEYCLOAK=1: expected auth_mode='keycloak_oidc_mfa', got '{auth_mode}'."
        )

    # 1. oidc_auth_states (mandatory when running in keycloak_oidc_mfa mode)
    if auth_mode == "keycloak_oidc_mfa":
        if int(audit_ver.get("oidc_consumed_states_count") or 0) < 1:
            raise RuntimeError(
                f"Expected consumed oidc_auth_states row with consumed_at filled: {audit_ver}"
            )

    # 2. auth_sessions & dialect-aware RLS proof matrix
    sessions = audit_ver.get("reviewer_sessions") or []
    if len(sessions) < 3:
        raise RuntimeError(
            f"Expected >= 3 auth_sessions (initial + org switch rotations), got {len(sessions)}: {sessions}"
        )
    if int(audit_ver.get("reviewer_active_unrevoked_sessions") or 0) != 0:
        raise RuntimeError(
            f"Expected 0 active unrevoked sessions for reviewer after logout, got: {sessions}"
        )
    if int(audit_ver.get("reviewer_rotated_sessions_count") or 0) < 2:
        raise RuntimeError(
            f"Expected >= 2 rotated sessions (rotated_on_organization_select), got: {sessions}"
        )
    if int(audit_ver.get("reviewer_logout_revoked_sessions_count") or 0) < 1:
        raise RuntimeError(
            f"Expected explicit_logout revoked session after #btn-logout, got: {sessions}"
        )

    matrix = audit_ver.get("rls_proof_matrix")
    if not isinstance(matrix, dict) or not matrix:
        raise RuntimeError("Missing or empty rls_proof_matrix in database audit verification.")

    if effective_db_mode == "postgresql" or require_postgres:
        if audit_ver.get("revoked_session_rls_blocked") is not True:
            raise RuntimeError(
                f"Revoked session token was not blocked by PostgreSQL FORCE ROW LEVEL SECURITY! "
                f"Matrix: {json.dumps(matrix, ensure_ascii=False)}"
            )
        if (
            matrix.get("status") != "passed"
            or matrix.get("backend") != "postgresql"
            or matrix.get("current_user") != "jyxia_app"
            or matrix.get("force_rls_validated") is not True
        ):
            raise RuntimeError(
                f"Invalid PostgreSQL RLS proof matrix header: {json.dumps(matrix, ensure_ascii=False)}"
            )
        scenarios = matrix.get("scenarios")
        if not isinstance(scenarios, dict):
            raise RuntimeError("PostgreSQL RLS proof matrix is missing 'scenarios' dictionary.")
        for req_name in _REQUIRED_RLS_SCENARIO_NAMES:
            if req_name not in scenarios or not isinstance(scenarios[req_name], dict):
                raise RuntimeError(
                    f"Missing required PostgreSQL RLS scenario '{req_name}' in matrix."
                )
            sc = scenarios[req_name]
            expected_st = "passed"
            if sc.get("status") != expected_st:
                raise RuntimeError(
                    f"PostgreSQL RLS scenario '{req_name}' did not pass "
                    f"(expected '{expected_st}', got '{sc.get('status')}'): {json.dumps(sc, ensure_ascii=False)}"
                )
            if sc.get("backend") != "postgresql" or sc.get("current_user") != "jyxia_app":
                raise RuntimeError(
                    f"Scenario '{req_name}' has invalid backend/current_user: {json.dumps(sc, ensure_ascii=False)}"
                )
        controls = matrix.get("forged_tenant_controls")
        if not isinstance(controls, dict):
            raise RuntimeError("PostgreSQL RLS proof matrix missing 'forged_tenant_controls'.")
        expected_controls = {
            "session_gate_without_guc_blocked": "passed",
            "same_tenant_read_with_forged_guc": "passed",
            "cross_tenant_read_with_forged_guc_blocked": "passed",
            "valid_session_forged_cross_org_guc_blocked": "passed",
            "forged_user_membership_blocked": "passed",
            "cross_tenant_write_blocked": "passed",
            "unauthorized_audit_append_blocked": "passed",
        }
        if controls != expected_controls:
            raise RuntimeError(
                f"Invalid forged_tenant_controls classification (expected {expected_controls}, got {controls})."
            )
    else:
        if audit_ver.get("revoked_session_rls_blocked") is not None:
            raise RuntimeError(
                f"SQLite mode must never claim PostgreSQL RLS approval "
                f"(expected revoked_session_rls_blocked=None, got {audit_ver.get('revoked_session_rls_blocked')!r})."
            )
        if (
            matrix.get("status") != "not_applicable_sqlite"
            or matrix.get("backend") != "sqlite"
            or matrix.get("force_rls_validated") is not False
        ):
            raise RuntimeError(
                f"Expected status='not_applicable_sqlite' in SQLite mode, got: {json.dumps(matrix, ensure_ascii=False)}"
            )
        scenarios = matrix.get("scenarios") or {}
        for req_name in _REQUIRED_RLS_SCENARIO_NAMES:
            st = (scenarios.get(req_name) or {}).get("status")
            if st != "not_applicable_sqlite":
                raise RuntimeError(
                    f"SQLite mode must mark scenario '{req_name}' as 'not_applicable_sqlite', got '{st}'."
                )
    for s in sessions:
        if s.get("acr") != "urn:jyxia:loa:mfa":
            raise RuntimeError(f"Session has unexpected MFA acr: {s}")
        amr = s.get("amr") or []
        if not any(f in amr for f in ("otp", "totp", "hwk", "fido", "webauthn", "mfa")):
            raise RuntimeError(f"Session lacks second-factor AMR claim: {s}")
        if auth_mode == "keycloak_oidc_mfa" and s.get("auth_method") != "oidc_pkce_mfa":
            raise RuntimeError(f"Expected auth_method='oidc_pkce_mfa', got: {s}")

    # 3. security_auth_events
    if audit_ver.get("security_audit_chain_valid") is not True:
        raise RuntimeError(f"Security audit hash chain verification failed: {audit_ver}")
    seen_events = set(audit_ver.get("security_event_types_seen") or [])
    required_events = {
        "ORG_CONTEXT_SELECTED",
        "CROSS_TENANT_ACCESS_DENIED",
        "ORG_SELECTION_DENIED",
        "AUTH_LOGOUT_SUCCEEDED",
    }
    if auth_mode == "keycloak_oidc_mfa":
        required_events.update({"OIDC_LOGIN_STARTED", "AUTH_LOGIN_SUCCEEDED"})
    missing_events = required_events - seen_events
    if missing_events:
        raise RuntimeError(
            f"Missing required security_auth_events {sorted(missing_events)} (seen={sorted(seen_events)})"
        )

    # 4. organizations & isolation
    member_orgs = set(audit_ver.get("active_member_org_ids") or [])
    if member_orgs != {org_a_id, org_b_id}:
        raise RuntimeError(
            f"Expected active memberships in exactly {[org_a_id, org_b_id]}, got {sorted(member_orgs)}"
        )
    if audit_ver.get("unassociated_org_has_membership") is not False:
        raise RuntimeError("Reviewer unexpectedly holds membership in unassociated organization!")
    if audit_ver.get("secondary_org_cases") != [SECONDARY_ORG_CASE_CODE]:
        raise RuntimeError(
            f"Secondary organization cases isolation mismatch: {audit_ver.get('secondary_org_cases')}"
        )

    # 5. document_cases (UI-created case)
    ui_case = audit_ver.get("ui_created_case")
    if not ui_case or ui_case.get("case_code") != UI_UPLOAD_CASE_CODE:
        raise RuntimeError(f"UI-created case {UI_UPLOAD_CASE_CODE} not found in DB: {audit_ver}")

    # 6. document_versions (UI-uploaded PDF)
    ui_versions = audit_ver.get("ui_uploaded_versions") or []
    if len(ui_versions) != 1:
        raise RuntimeError(
            f"Expected 1 uploaded document version in {UI_UPLOAD_CASE_CODE}, got: {ui_versions}"
        )
    uv = ui_versions[0]
    if (
        uv.get("sha256_hex") != audit_ver.get("expected_ui_upload_sha256")
        or uv.get("byte_size") != audit_ver.get("expected_ui_upload_bytes")
        or uv.get("original_filename") != audit_ver.get("expected_ui_upload_filename")
        or uv.get("mime_type") != "application/pdf"
        or uv.get("version_number") != 1
    ):
        raise RuntimeError(f"UI-uploaded document version metadata/SHA-256 mismatch: {uv}")

    # 7. processing_runs for UI-uploaded PDF
    ui_runs = audit_ver.get("ui_processing_runs") or []
    succeeded_steps = {
        r["step_type"]
        for r in ui_runs
        if r.get("status") == "succeeded" and not r.get("has_active_lease")
    }
    expected_steps = {
        ProcessingStepType.VERIFY_OBJECT_INTEGRITY.value,
        ProcessingStepType.EXTRACT_PDF_TEXT.value,
        ProcessingStepType.COMPARE_CONSISTENCY.value,
    }
    if not expected_steps.issubset(succeeded_steps):
        raise RuntimeError(
            f"UI-uploaded PDF did not complete all 3 worker processing steps: runs={ui_runs}"
        )

    # 8. human_reviews & 9. consistency_assessments
    if int(audit_ver.get("human_reviews_count") or 0) < 4:
        raise RuntimeError(
            f"Expected >= 4 human_reviews persisted by reviewer, got {audit_ver.get('human_reviews_count')}"
        )
    ui_assessments = audit_ver.get("ui_assessments") or []
    if len(ui_assessments) < 1:
        raise RuntimeError(
            f"Expected consistency assessment for UI-uploaded case {UI_UPLOAD_CASE_CODE}, got: {ui_assessments}"
        )


def _verify_post_e2e_report(
    report_path: Path,
    *,
    require_postgres: bool,
    require_keycloak: bool = False,
    drain_timeout: float = 15.0,
    drain_interval: float = 0.15,
    allow_unreviewed_cases: bool = False,
) -> None:
    """Verify post-E2E report, process termination, and live PostgreSQL 16 drained queue & audit state."""
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and not report_path.exists():
        time.sleep(0.15)
    if not report_path.exists():
        raise RuntimeError(f"E2E harness report file was not created at {report_path}.")

    report = json.loads(report_path.read_text(encoding="utf-8"))
    worker_pid = report.get("worker_pid")
    harness_pid = report.get("harness_pid")
    worker_identity = report.get("worker_proc_identity")
    harness_identity = report.get("harness_proc_identity")

    # Wait for both harness and worker subprocess to exit completely and finalize report
    proc_deadline = time.monotonic() + 10.0
    while time.monotonic() < proc_deadline:
        w_state = _inspect_pid_state(worker_pid, worker_identity)
        h_state = _inspect_pid_state(harness_pid, harness_identity)
        with contextlib.suppress(Exception):
            report = json.loads(report_path.read_text(encoding="utf-8"))
        if (
            not (w_state["alive"] or w_state["zombie"])
            and not (h_state["alive"] or h_state["zombie"])
            and report.get("stage") == "shutdown_complete"
        ):
            break
        time.sleep(0.15)

    w_state = _inspect_pid_state(worker_pid, worker_identity)
    if w_state["alive"] or w_state["zombie"]:
        raise RuntimeError(
            f"Orphan worker subprocess PID {worker_pid} is still {w_state['classification']} "
            f"after E2E! Details: {json.dumps(w_state, ensure_ascii=False)}"
        )
    h_state = _inspect_pid_state(harness_pid, harness_identity)
    if h_state["alive"] or h_state["zombie"]:
        raise RuntimeError(
            f"Harness process PID {harness_pid} is still {h_state['classification']} "
            f"after E2E! Details: {json.dumps(h_state, ensure_ascii=False)}"
        )

    # Re-read report after processes have exited
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report.get("worker_process_started") is not True:
        raise RuntimeError(
            f"Expected worker_process_started=True in report, got: {report.get('worker_process_started')}"
        )
    if report.get("worker_shutdown_requested") is not True:
        raise RuntimeError(
            f"Expected worker_shutdown_requested=True in report, got: {report.get('worker_shutdown_requested')}"
        )
    if report.get("worker_shutdown_confirmed") is not True:
        raise RuntimeError(
            f"Expected worker_shutdown_confirmed=True in report, got: {report.get('worker_shutdown_confirmed')}"
        )
    if report.get("worker_process_alive") is not False:
        raise RuntimeError(
            f"Expected worker_process_alive=False in report, got: {report.get('worker_process_alive')}"
        )
    if report.get("worker_exit_code") is None:
        raise RuntimeError("Expected non-null worker_exit_code in report after shutdown.")
    if report.get("finally_block_executed") is not True:
        raise RuntimeError("Harness finally block was not executed before exit.")
    if report.get("stage") != "shutdown_complete":
        raise RuntimeError(
            f"Expected final report stage='shutdown_complete', got '{report.get('stage')}'."
        )

    db_info = report.get("db_info") or {}
    db_mode = db_info.get("db_mode")
    audit_ver = report.get("db_audit_verification") or {}

    if require_postgres:
        if db_mode != "postgresql":
            raise RuntimeError(f"Expected db_mode='postgresql' in CI, got '{db_mode}'.")
        if db_info.get("backend_db_user") != "jyxia_app":
            raise RuntimeError(f"Invalid backend_db_user: {db_info.get('backend_db_user')}")
        if db_info.get("worker_db_user") != "jyxia_worker":
            raise RuntimeError(f"Invalid worker_db_user: {db_info.get('worker_db_user')}")
        if db_info.get("force_rls_verified") is not True:
            raise RuntimeError("FORCE ROW LEVEL SECURITY was not verified in report.")
        if db_info.get("alembic_version") != EXPECTED_ALEMBIC_HEAD:
            raise RuntimeError(f"Unexpected alembic_version: {db_info.get('alembic_version')}")

        # Live PostgreSQL 16 query as jyxia_app confirming final drained state of all cases
        app_url = os.environ["JYXIA_DATABASE_URL"].strip()
        mig_url = os.environ.get("JYXIA_MIGRATION_DATABASE_URL", "").strip() or app_url
        app_engine = create_db_engine(app_url)
        owner_engine = create_db_engine(mig_url)
        try:
            app_factory = create_session_factory(app_engine)
            seed_actor_id = str(
                report.get("seed_operator_user_id") or report["reviewer_user_id"]
            )
            ctx = TenantContext(
                organization_id=str(report["organization_id"]),
                actor_user_id=seed_actor_id,
                session_token_hash=str(report["session_token_hash"]),
                source="authenticated_request",
            )
            case_a_id = str(report["case_a_id"])
            case_b_id = str(report["case_b_id"])
            live_snap = wait_for_cases_queue_drained(
                app_factory=app_factory,
                ctx=ctx,
                case_expectations={
                    case_a_id: {
                        "case_code": "CASO-E2E-COERENTE-A",
                        "expected_docs": 2,
                        "min_assessments": 2,
                        "expected_readiness": "conferida",
                        "expected_human_review_completed": True,
                    },
                    case_b_id: {
                        "case_code": "CASO-E2E-CONFLITO-B",
                        "expected_docs": 2,
                        "min_assessments": 2,
                        "expected_readiness": "bloqueado",
                        "expected_human_review_completed": True,
                    },
                },
                timeout_seconds=drain_timeout,
                poll_interval_seconds=drain_interval,
            )
            if not allow_unreviewed_cases:
                audit_ver = _collect_database_audit_verification(
                    owner_engine=owner_engine,
                    app_engine=app_engine,
                    report_meta=report,
                )
        finally:
            app_engine.dispose()
            owner_engine.dispose()
    else:
        live_snap = report.get("cases_snapshot") or {}
        if not allow_unreviewed_cases:
            if not report.get("e2e_cases_drained_verified"):
                raise RuntimeError(
                    f"Cases queue drainage was not verified during E2E run: {json.dumps(report)}"
                )
            for cid, c_info in live_snap.items():
                if not c_info.get("drained") or not c_info.get("latest_human_review_completed"):
                    raise RuntimeError(
                        f"Case {cid} did not finish with drained=True and human_review_completed=True: {c_info}"
                    )

    if report.get("db_audit_verification_error"):
        raise RuntimeError(
            f"Database audit verification collection failed during shutdown: {report['db_audit_verification_error']}"
        )

    if not allow_unreviewed_cases:
        _assert_database_audit_verification(
            audit_ver,
            require_postgres=require_postgres,
            require_keycloak=require_keycloak,
            org_a_id=str(report["organization_id"]),
            org_b_id=str(report["secondary_organization_id"]),
            db_mode=db_mode,
        )

    matrix_summary = audit_ver.get("rls_proof_matrix") or {}
    print(
        json.dumps(
            {
                "status": "POST_E2E_VERIFICATION_PASSED",
                "db_mode": db_mode,
                "auth_mode": report.get("auth_mode"),
                "backend_db_user": db_info.get("backend_db_user"),
                "worker_db_user": db_info.get("worker_db_user"),
                "pg_server_version_num": db_info.get("pg_server_version_num"),
                "force_rls_verified": db_info.get("force_rls_verified"),
                "alembic_version": db_info.get("alembic_version"),
                "worker_pid": worker_pid,
                "worker_process_started": report.get("worker_process_started"),
                "worker_shutdown_requested": report.get("worker_shutdown_requested"),
                "worker_shutdown_confirmed": report.get("worker_shutdown_confirmed"),
                "worker_exit_code": report.get("worker_exit_code"),
                "worker_process_alive": False,
                "worker_pid_state": w_state["classification"],
                "harness_pid_state": h_state["classification"],
                "db_audit_verification": {
                    "oidc_consumed_states_count": audit_ver.get("oidc_consumed_states_count"),
                    "reviewer_sessions_total": audit_ver.get("reviewer_sessions_total"),
                    "reviewer_active_unrevoked_sessions": audit_ver.get(
                        "reviewer_active_unrevoked_sessions"
                    ),
                    "reviewer_rotated_sessions_count": audit_ver.get(
                        "reviewer_rotated_sessions_count"
                    ),
                    "reviewer_logout_revoked_sessions_count": audit_ver.get(
                        "reviewer_logout_revoked_sessions_count"
                    ),
                    "revoked_session_rls_blocked": audit_ver.get("revoked_session_rls_blocked"),
                    "rls_proof_matrix_status": matrix_summary.get("status"),
                    "forged_tenant_controls": matrix_summary.get("forged_tenant_controls"),
                    "security_audit_chain_valid": audit_ver.get("security_audit_chain_valid"),
                    "security_event_types_seen": audit_ver.get("security_event_types_seen"),
                    "ui_created_case": audit_ver.get("ui_created_case"),
                    "ui_uploaded_versions": audit_ver.get("ui_uploaded_versions"),
                    "human_reviews_count": audit_ver.get("human_reviews_count"),
                },
                "cases_drained": live_snap,
            }
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8035)
    parser.add_argument("--session-token", default="e2e-raw-session-token-335-secret-value")
    parser.add_argument("--csrf-token", default="e2e-raw-csrf-token-335-secret-value")
    parser.add_argument(
        "--require-postgres",
        action="store_true",
        default=_is_truthy_env(os.environ.get("JYXIA_E2E_REQUIRE_POSTGRES")),
    )
    parser.add_argument(
        "--require-keycloak",
        action="store_true",
        default=_is_truthy_env(os.environ.get("JYXIA_E2E_REQUIRE_KEYCLOAK")),
    )
    parser.add_argument(
        "--report-file",
        default=os.environ.get("JYXIA_E2E_REPORT_FILE", "").strip() or None,
    )
    parser.add_argument(
        "--ui-upload-pdf-file",
        default=os.environ.get("JYXIA_E2E_UI_UPLOAD_PDF_FILE", "").strip() or None,
    )
    parser.add_argument(
        "--drain-timeout",
        type=float,
        default=float(os.environ.get("JYXIA_E2E_DRAIN_TIMEOUT_SECONDS", "25.0")),
    )
    parser.add_argument(
        "--drain-interval",
        type=float,
        default=float(os.environ.get("JYXIA_E2E_DRAIN_INTERVAL_SECONDS", "0.15")),
    )
    parser.add_argument(
        "--worker-poll-interval",
        type=float,
        default=0.15,
    )
    parser.add_argument("--self-test-fail-closed", action="store_true")
    parser.add_argument("--self-test-sqlite-lifecycle", action="store_true")
    parser.add_argument("--self-test-process-shutdown", action="store_true")
    parser.add_argument("--verify-report", default=None)
    args = parser.parse_args()

    if args.self_test_fail_closed:
        _run_self_test_fail_closed()
        return

    if args.self_test_sqlite_lifecycle:
        _run_self_test_sqlite_lifecycle(
            drain_timeout=args.drain_timeout,
            drain_interval=args.drain_interval,
        )
        return

    if args.self_test_process_shutdown:
        _run_self_test_process_shutdown()
        return

    if args.verify_report:
        _verify_post_e2e_report(
            Path(args.verify_report),
            require_postgres=bool(args.require_postgres),
            require_keycloak=bool(args.require_keycloak),
            drain_timeout=args.drain_timeout,
            drain_interval=args.drain_interval,
        )
        return

    report_path = Path(args.report_file) if args.report_file else None
    ui_upload_pdf_path = Path(args.ui_upload_pdf_file) if args.ui_upload_pdf_file else None
    run_uid = new_uuid()[:8]
    harness_pid = os.getpid()
    harness_identity = _capture_pid_identity(
        harness_pid,
        expected_cmdline_token="serve_institutional_e2e_harness.py",
    )

    shutdown_state: dict[str, Any] = {
        "signal_received": None,
        "phase": "startup",
        "server": None,
    }

    def _request_harness_shutdown(reason: str) -> None:
        if shutdown_state["signal_received"] is None:
            shutdown_state["signal_received"] = reason
        srv = shutdown_state.get("server")
        if srv is not None:
            srv.should_exit = True

    def _handle_termination_signal(signum: int, _frame: Any) -> None:
        try:
            sig_name = signal.Signals(signum).name
        except Exception:
            sig_name = f"SIG_{signum}"
        if shutdown_state.get("phase") == "cleanup":
            return
        _request_harness_shutdown(sig_name)

    handled_signals = [
        sig
        for sig in (
            getattr(signal, "SIGINT", None),
            getattr(signal, "SIGTERM", None),
            getattr(signal, "SIGBREAK", None),
        )
        if sig is not None
    ]
    original_signal_handlers: dict[int, Any] = {}
    for sig in handled_signals:
        with contextlib.suppress(Exception):
            original_signal_handlers[sig] = signal.signal(sig, _handle_termination_signal)

    if sys.platform == "win32":

        def _win32_stdin_shutdown_watcher() -> None:
            with contextlib.suppress(Exception):
                import ctypes
                from ctypes import wintypes
                import msvcrt

                h_stdin = msvcrt.get_osfhandle(sys.stdin.fileno())
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                buf = b""
                while shutdown_state.get("phase") != "cleanup":
                    avail = wintypes.DWORD(0)
                    ok = kernel32.PeekNamedPipe(
                        wintypes.HANDLE(h_stdin),
                        None,
                        0,
                        None,
                        ctypes.byref(avail),
                        None,
                    )
                    if not ok:
                        err = ctypes.get_last_error()
                        # ERROR_BROKEN_PIPE (109) means parent closed the stdin pipe
                        if err == 109 and buf:
                            _request_harness_shutdown("WIN32_STDIN_SHUTDOWN")
                        return
                    if avail.value > 0:
                        chunk = os.read(sys.stdin.fileno(), int(avail.value))
                        if not chunk:
                            return
                        buf += chunk
                        if b"SHUTDOWN" in buf.upper():
                            _request_harness_shutdown("WIN32_STDIN_SHUTDOWN")
                            return
                    time.sleep(0.1)

        threading.Thread(
            target=_win32_stdin_shutdown_watcher,
            name="jyxia-win32-stdin-shutdown",
            daemon=True,
        ).start()

    with tempfile.TemporaryDirectory(
        prefix="jyxia-inst-e2e-335-", ignore_cleanup_errors=True
    ) as tmp:
        tmp_path = Path(tmp)
        db_cfg = _resolve_and_validate_db_urls(
            require_postgres=bool(args.require_postgres),
            sqlite_fallback_path=tmp_path / "inst_e2e.sqlite3",
        )
        auth_cfg = _resolve_and_validate_keycloak_config(
            require_keycloak=bool(args.require_keycloak),
            require_postgres=bool(args.require_postgres),
        )
        db_mode: str = db_cfg["db_mode"]
        app_db_url: str = db_cfg["app_db_url"]
        worker_db_url: str = db_cfg["worker_db_url"]
        migration_db_url: str = db_cfg["migration_db_url"]

        storage_dir = tmp_path / "synthetic_storage"
        worker_log_path = tmp_path / "worker_subprocess.log"

        is_keycloak_oidc = auth_cfg["auth_mode"] == "keycloak_oidc_mfa"
        keycloak_info: dict[str, Any] | None = None
        if is_keycloak_oidc:
            keycloak_info = _verify_keycloak_environment(oidc_issuer=auth_cfg["oidc_issuer"])

        settings = Settings(
            env="development" if is_keycloak_oidc else "test",
            app_base_url=f"http://127.0.0.1:{args.port}",
            database_url=app_db_url,
            worker_database_url=worker_db_url,
            storage_root=str(storage_dir),
            allow_local_synthetic_storage=True,
            session_secret="E2E_Session_Hmac_Aead_Key_32_Bytes_Minimum_335!",
            csrf_secret="E2E_Csrf_Hmac_Key_32_Bytes_Minimum_Value_335!",
            session_cookie_secure=False,
            oidc_enabled=bool(is_keycloak_oidc),
            oidc_allow_http_dev=bool(is_keycloak_oidc),
            oidc_issuer=auth_cfg["oidc_issuer"] if is_keycloak_oidc else None,
            oidc_client_id=auth_cfg["oidc_client_id"] if is_keycloak_oidc else None,
            oidc_client_secret=auth_cfg["oidc_client_secret"] if is_keycloak_oidc else None,
            oidc_redirect_uri=(
                f"http://127.0.0.1:{args.port}/api/v1/auth/callback"
                if is_keycloak_oidc
                else None
            ),
            oidc_post_logout_redirect_uri=(
                f"http://127.0.0.1:{args.port}/institutional/"
                if is_keycloak_oidc
                else None
            ),
            oidc_mfa_required=True,
            oidc_require_both_acr_and_amr=True,
            oidc_allowed_acr=("urn:jyxia:loa:mfa",),
            oidc_allowed_amr=("otp", "totp", "hwk", "fido", "webauthn", "mfa"),
            oidc_max_auth_age_seconds=3600,
        )

        app_engine = create_db_engine(app_db_url)
        auth_db_url = os.environ.get("JYXIA_AUTH_DATABASE_URL", "").strip()
        auth_engine: Engine | None = create_db_engine(auth_db_url) if auth_db_url else None
        bootstrap_engine: Engine | None = None
        worker_proc: Any | None = None
        worker_log_fh: TextIO | None = None
        worker_identity: dict[str, Any] | None = None
        seeded: dict[str, Any] | None = None
        report_payload: dict[str, Any] = {}

        try:
            if db_mode == "postgresql":
                db_info = _verify_postgres_environment(
                    app_engine=app_engine,
                    worker_db_url=worker_db_url,
                    migration_db_url=migration_db_url,
                )
                bootstrap_engine = create_db_engine(migration_db_url)
                bootstrap_factory = create_session_factory(bootstrap_engine)
            else:
                Base.metadata.create_all(app_engine)
                bootstrap_factory = create_session_factory(app_engine)
                db_info = {
                    "db_mode": "sqlite_file",
                    "backend_db_user": "sqlite_local",
                    "worker_db_user": "sqlite_local",
                    "sqlite_file": (tmp_path / "inst_e2e.sqlite3").as_posix(),
                }

            app_factory = create_session_factory(app_engine)
            storage = LocalControlledSyntheticStorage(
                storage_dir,
                enabled=True,
                max_bytes=settings.max_document_bytes,
            )

            seeded = _seed_harness_data(
                bootstrap_factory=bootstrap_factory,
                app_factory=app_factory,
                storage=storage,
                settings=settings,
                session_token=args.session_token,
                csrf_token=args.csrf_token,
                run_uid=run_uid,
                auth_cfg=auth_cfg,
            )

            if ui_upload_pdf_path is not None:
                ui_upload_pdf_path.parent.mkdir(parents=True, exist_ok=True)
                ui_upload_pdf_path.write_bytes(seeded["ui_upload_pdf_bytes"])

            ctx: TenantContext = seeded["ctx"]
            case_a_id: str = seeded["case_a_id"]
            case_b_id: str = seeded["case_b_id"]

            # Start the single real worker subprocess (`python -m app.worker`)
            worker_proc, worker_log_fh, worker_identity = _start_worker_subprocess(
                app_db_url=app_db_url,
                worker_db_url=worker_db_url,
                storage_dir=storage_dir,
                settings=settings,
                worker_id=f"e2e-worker-{run_uid}",
                log_path=worker_log_path,
                poll_interval_seconds=args.worker_poll_interval,
            )

            report_payload = {
                "stage": "worker_started",
                "run_uid": run_uid,
                "auth_mode": seeded["auth_mode"],
                "oidc_issuer": seeded["oidc_issuer"],
                "oidc_subject": seeded["oidc_subject"],
                "keycloak_info": keycloak_info,
                "harness_pid": harness_pid,
                "harness_proc_identity": harness_identity,
                "worker_pid": worker_proc.pid,
                "worker_proc_identity": worker_identity,
                "worker_process_started": True,
                "worker_shutdown_requested": False,
                "worker_shutdown_confirmed": False,
                "worker_forced_kill": False,
                "worker_terminated_cleanly": False,
                "worker_exit_code": None,
                "worker_process_alive": True,
                "worker_pid_state": "active",
                "finally_block_executed": False,
                "harness_shutdown_signal": None,
                "db_info": db_info,
                "organization_id": seeded["organization_id"],
                "secondary_organization_id": seeded["secondary_organization_id"],
                "unassociated_organization_id": seeded["unassociated_organization_id"],
                "secondary_org_case_id": seeded["secondary_org_case_id"],
                "reviewer_user_id": seeded["reviewer_user_id"],
                "seed_operator_user_id": seeded["seed_operator_user_id"],
                "session_token_hash": seeded["session_token_hash"],
                "case_a_id": case_a_id,
                "case_b_id": case_b_id,
                "expected_ui_case_code": seeded["expected_ui_case_code"],
                "expected_ui_upload_filename": seeded["expected_ui_upload_filename"],
                "expected_ui_upload_sha256": seeded["expected_ui_upload_sha256"],
                "expected_ui_upload_bytes": seeded["expected_ui_upload_bytes"],
                "initial_drain_ok": False,
                "e2e_cases_drained_verified": False,
                "cases_snapshot": {},
                "db_audit_verification": {},
            }
            _write_report_file(report_path, report_payload)

            # Wait for the worker subprocess to drain initial seeded integrity + extraction + comparison runs
            initial_snap = wait_for_cases_queue_drained(
                app_factory=app_factory,
                ctx=ctx,
                case_expectations={
                    case_a_id: {
                        "case_code": "CASO-E2E-COERENTE-A",
                        "expected_docs": 2,
                        "min_assessments": 1,
                        "expected_readiness": "pendente",
                    },
                    case_b_id: {
                        "case_code": "CASO-E2E-CONFLITO-B",
                        "expected_docs": 2,
                        "min_assessments": 1,
                        "expected_readiness": "bloqueado",
                    },
                },
                worker_proc=worker_proc,
                worker_log_path=worker_log_path,
                timeout_seconds=args.drain_timeout,
                poll_interval_seconds=args.drain_interval,
                should_abort=lambda: shutdown_state["signal_received"] is not None,
            )

            post_e2e_expectations = {
                case_a_id: {
                    "case_code": "CASO-E2E-COERENTE-A",
                    "expected_docs": 2,
                    "min_assessments": 2,
                    "expected_readiness": "conferida",
                    "expected_human_review_completed": True,
                },
                case_b_id: {
                    "case_code": "CASO-E2E-CONFLITO-B",
                    "expected_docs": 2,
                    "min_assessments": 2,
                    "expected_readiness": "bloqueado",
                    "expected_human_review_completed": True,
                },
            }

            report_payload["stage"] = "initial_seed_drained"
            report_payload["initial_drain_ok"] = True
            report_payload["cases_snapshot"] = initial_snap
            _write_report_file(report_path, report_payload)

            if shutdown_state["signal_received"] is not None:
                raise _GracefulShutdownInterrupted("Shutdown requested prior to HTTP server start.")

            oidc_adapter = StandardOidcProviderAdapter(settings) if is_keycloak_oidc else None
            app = create_app(
                settings,
                engine=app_engine,
                auth_engine=auth_engine,
                storage=storage,
                oidc_adapter=oidc_adapter,
            )

            @app.middleware("http")
            async def _track_queue_drainage_for_report(
                request: Request, call_next: Any
            ) -> Response:
                response: Response = await call_next(request)
                if not report_payload.get("e2e_cases_drained_verified"):
                    # When a human review POST completes on Case B, wait for the worker subprocess
                    # to drain any post-review comparison run if all 4 seeded versions are reviewed.
                    if (
                        request.method == "POST"
                        and "/human-reviews" in request.url.path
                        and response.status_code in (200, 201)
                    ):
                        chk_sess = app_factory()
                        both_cases_reviewed = False
                        try:
                            rev_a = InstitutionalService.list_case_human_reviews(
                                chk_sess, ctx, case_id=case_a_id
                            )
                            rev_b = InstitutionalService.list_case_human_reviews(
                                chk_sess, ctx, case_id=case_b_id
                            )
                            both_cases_reviewed = bool(
                                rev_a.human_review_completed and rev_b.human_review_completed
                            )
                        except Exception:
                            both_cases_reviewed = False
                        finally:
                            chk_sess.rollback()
                            chk_sess.close()

                        if both_cases_reviewed:
                            import asyncio

                            snap = await asyncio.to_thread(
                                wait_for_cases_queue_drained,
                                app_factory=app_factory,
                                ctx=ctx,
                                case_expectations=post_e2e_expectations,
                                worker_proc=worker_proc,
                                worker_log_path=worker_log_path,
                                timeout_seconds=args.drain_timeout,
                                poll_interval_seconds=args.drain_interval,
                                should_abort=lambda: shutdown_state["signal_received"] is not None,
                            )
                            report_payload["stage"] = "e2e_cases_drained"
                            report_payload["e2e_cases_drained_verified"] = True
                            report_payload["cases_snapshot"] = snap
                            _write_report_file(report_path, report_payload)
                return response

            config = uvicorn.Config(
                app,
                host="127.0.0.1",
                port=args.port,
                log_level="warning",
                timeout_graceful_shutdown=5,
            )
            server = _GracefulHarnessServer(config)
            shutdown_state["server"] = server
            shutdown_state["phase"] = "serving"
            if shutdown_state["signal_received"] is not None:
                server.should_exit = True
            else:
                server.run()
        except _GracefulShutdownInterrupted:
            pass
        finally:
            shutdown_state["phase"] = "cleanup"

            # Capture a final non-blocking snapshot of case runs before stopping the worker
            if (
                report_payload
                and seeded is not None
                and not report_payload.get("e2e_cases_drained_verified")
            ):
                snap_sess = None
                try:
                    snap_sess = create_session_factory(app_engine)()
                    _, latest_snap = _inspect_cases_queue_snapshot(
                        snap_sess,
                        seeded["ctx"],
                        {
                            seeded["case_a_id"]: {
                                "case_code": "CASO-E2E-COERENTE-A",
                                "expected_docs": 2,
                                "min_assessments": 1,
                            },
                            seeded["case_b_id"]: {
                                "case_code": "CASO-E2E-CONFLITO-B",
                                "expected_docs": 2,
                                "min_assessments": 1,
                            },
                        },
                    )
                    report_payload["cases_snapshot"] = latest_snap
                except Exception:
                    pass
                finally:
                    if snap_sess is not None:
                        with contextlib.suppress(Exception):
                            snap_sess.rollback()
                            snap_sess.close()

            if report_payload and seeded is not None:
                try:
                    effective_owner_engine = (
                        bootstrap_engine if bootstrap_engine is not None else app_engine
                    )
                    report_payload["db_audit_verification"] = (
                        _collect_database_audit_verification(
                            owner_engine=effective_owner_engine,
                            app_engine=app_engine,
                            report_meta=report_payload,
                        )
                    )
                except Exception as exc:
                    report_payload["db_audit_verification_error"] = str(exc)

            stop_info = _stop_worker_subprocess(
                worker_proc,
                worker_log_fh,
                timeout_seconds=5.0,
                kill_timeout_seconds=3.0,
                expected_identity=worker_identity,
            )
            if bootstrap_engine is not None:
                with contextlib.suppress(Exception):
                    bootstrap_engine.dispose()
            with contextlib.suppress(Exception):
                if auth_engine is not None:
                    auth_engine.dispose()
                app_engine.dispose()

            if report_payload:
                report_payload["stage"] = "shutdown_complete"
                report_payload["finally_block_executed"] = True
                report_payload["harness_shutdown_signal"] = (
                    shutdown_state.get("signal_received") or "normal_return"
                )
                report_payload["worker_shutdown_requested"] = stop_info[
                    "worker_shutdown_requested"
                ]
                report_payload["worker_shutdown_confirmed"] = stop_info[
                    "worker_shutdown_confirmed"
                ]
                report_payload["worker_forced_kill"] = stop_info["worker_forced_kill"]
                report_payload["worker_terminated_cleanly"] = stop_info[
                    "worker_shutdown_confirmed"
                ]
                report_payload["worker_exit_code"] = stop_info["worker_exit_code"]
                report_payload["worker_process_alive"] = stop_info["worker_process_alive"]
                report_payload["worker_pid_state"] = stop_info["worker_pid_state"]
                _write_report_file(report_path, report_payload)

            for sig, orig_handler in original_signal_handlers.items():
                with contextlib.suppress(Exception):
                    signal.signal(sig, orig_handler)


if __name__ == "__main__":
    main()
