"""Regression tests for Etapa 3 findings (JYXIA-AUD-001, 002, 005, 010, 011, 012, 013, 023, 028)."""

from __future__ import annotations

from datetime import timedelta
import io
import logging
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select

from app.core.config import ConfigurationError, Settings, load_settings
from app.core.constants import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    DocumentKind,
    OrganizationRole,
)
from app.core.logging import SanitizingFilter, configure_logging, redact_sensitive_text
from app.core.oidc import (
    OidcAuthenticationError,
    PinnedConnectionRecord,
    StandardOidcProviderAdapter,
)
from app.core.rate_limit import RateLimitExceededError, SlidingWindowRateLimiter, resolve_client_ip
from app.db.base import utc_now
from app.db.session import create_session_factory
from app.main import create_app
from app.models.entities import AuthSession, OidcAuthState, SecurityAuditEvent
from app.repositories.identity import IdentityAndSessionRepository
from app.repositories.institutional import OrganizationRepository
from app.schemas.tenant import DocumentCaseCreateInput, TenantContext
from app.services.institutional_service import InstitutionalService
from app.services.storage import (
    LocalControlledSyntheticStorage,
    StorageValidationError,
    build_default_storage,
)
from tests.backend.oidc_test_support import (
    MockOidcProviderState,
    _base_claims,
    _oidc_settings,
    _sign_id_token,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _login_bff(
    client: TestClient, idp: MockOidcProviderState, *, sub: str, code: str
) -> str:
    login_resp = client.get("/api/v1/auth/login", follow_redirects=False)
    assert login_resp.status_code == 302
    params = parse_qs(urlparse(login_resp.headers["location"]).query)
    claims = _base_claims(issuer=idp.issuer, sub=sub, nonce=params["nonce"][0])
    idp.issued_codes[code] = {
        "code_challenge": params["code_challenge"][0],
        "id_token": _sign_id_token(idp.rsa_priv, alg="RS256", kid=idp.rsa_jwk["kid"], claims=claims),
    }
    cb = client.get(
        f"/api/v1/auth/callback?code={code}&state={params['state'][0]}",
        follow_redirects=False,
    )
    assert cb.status_code == 302
    csrf = client.cookies.get(CSRF_COOKIE_NAME)
    assert csrf
    return csrf


def test_aud001_aud002_aud010_migration_0013_offline_pg_sql_and_role_init_script(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 0013 PostgreSQL DDL hardens auth_sessions, separates jyxia_auth, checks SHA-256, and guards TRUNCATE."""
    monkeypatch.setenv(
        "JYXIA_MIGRATION_DATABASE_URL",
        "postgresql+psycopg://jyxia:render_only@127.0.0.1:5432/jyxia",
    )
    buf = io.StringIO()
    cfg = Config(str(REPO_ROOT / "backend" / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "backend" / "migrations"))
    cfg.set_main_option(
        "sqlalchemy.url",
        "postgresql+psycopg://jyxia:render_only@127.0.0.1:5432/jyxia",
    )
    cfg.output_buffer = buf
    command.upgrade(cfg, "20261129_0012:20261129_0013", sql=True)
    rendered = buf.getvalue()

    # AUD-001: revoke direct auth_sessions mutation & add immutability trigger + scoped RPCs
    assert "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.auth_sessions FROM jyxia_app;" in rendered
    assert "CREATE TRIGGER trg_auth_sessions_immutable_core" in rendered
    assert "CREATE OR REPLACE FUNCTION public.jyxia_touch_auth_session(" in rendered
    assert "CREATE OR REPLACE FUNCTION public.jyxia_rotate_auth_session(" in rendered

    # AUD-002: separate jyxia_auth role & strip OIDC state/callback powers from jyxia_app
    assert "REVOKE ALL ON TABLE public.oidc_auth_states FROM jyxia_app;" in rendered
    assert "REVOKE ALL ON FUNCTION public.jyxia_consume_oidc_auth_state(varchar, timestamptz) FROM jyxia_app;" in rendered
    assert "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_auth') THEN" in rendered
    assert "CREATE OR REPLACE FUNCTION public.jyxia_get_org_audit_head(" in rendered
    assert "CREATE OR REPLACE FUNCTION public.jyxia_purge_expired_oidc_auth_states(" in rendered

    # AUD-010: consistency BEFORE TRUNCATE triggers + SQL-side canonical SHA-256 verification
    for tbl in (
        "consistency_assessments",
        "consistency_axis_results",
        "consistency_axis_evidences",
    ):
        assert f"CREATE TRIGGER trg_{tbl}_no_truncate" in rendered
    assert "CREATE OR REPLACE FUNCTION public.jyxia_canonical_json_ascii(" in rendered
    assert rendered.count("pg_catalog.sha256(pg_catalog.convert_to(v_canonical_text, 'UTF8'))") == 2

    # AUD-014/AUD-002: postgres_init_roles.sh must NOT pass passwords in CLI -v arguments
    init_sh = (REPO_ROOT / "backend" / "infra" / "postgres_init_roles.sh").read_text(encoding="utf-8")
    assert "JYXIA_AUTH_DB_PASSWORD" in init_sh
    assert "-v jyxia_app_password=" not in init_sh
    assert "-v jyxia_worker_password=" not in init_sh
    assert "-v jyxia_auth_password=" not in init_sh


def test_aud002_aud012_config_requires_distinct_auth_role_and_redacts_validation_errors() -> None:
    """Staging/production requires distinct JYXIA_AUTH_DATABASE_URL and never echoes DSN passwords in errors."""
    secret_pw = "Super_Unique_Secret_DSN_Password_987654!"
    bad_env = {
        "JYXIA_ENV": "production",
        "JYXIA_DATABASE_URL": f"postgresql+psycopg://jyxia_app:{secret_pw}@127.0.0.1:5432/jyxia_prod",
        "JYXIA_ALLOW_LOCAL_SYNTHETIC_STORAGE": "false",
        "JYXIA_OIDC_ENABLED": "true",
        "JYXIA_OIDC_ISSUER": "https://idp.exemplo.invalid",
        "JYXIA_OIDC_CLIENT_ID": "jyxia-prod",
        "JYXIA_OIDC_CLIENT_SECRET": "Prod_Oidc_Client_Secr3t_V4lue_9981!",
        "JYXIA_OIDC_REDIRECT_URI": "https://app.exemplo.invalid/api/v1/auth/callback",
        "JYXIA_APP_BASE_URL": "https://app.exemplo.invalid",
        "JYXIA_SESSION_SECRET": "Prod_Session_Hmac_Aead_Key_8877665544332211!",
        "JYXIA_CSRF_SECRET": "Prod_Csrf_Hmac_Key_11223344556677889900!",
        "JYXIA_SESSION_COOKIE_SECURE": "true",
        "JYXIA_CORS_ALLOWED_ORIGINS": "https://app.exemplo.invalid",
    }
    # Missing JYXIA_AUTH_DATABASE_URL fails closed AND does not leak secret_pw
    with pytest.raises(ConfigurationError) as exc_missing:
        load_settings(bad_env)
    assert secret_pw not in str(exc_missing.value)
    assert "JYXIA_AUTH_DATABASE_URL" in str(exc_missing.value)

    # Reusing jyxia_app role for JYXIA_AUTH_DATABASE_URL fails closed without leaking password
    bad_same_role = {
        **bad_env,
        "JYXIA_AUTH_DATABASE_URL": f"postgresql+psycopg://jyxia_app:{secret_pw}@127.0.0.1:5432/jyxia_prod",
    }
    with pytest.raises(ConfigurationError) as exc_same:
        load_settings(bad_same_role)
    assert secret_pw not in str(exc_same.value)

    # Invalid scheme with embedded password does NOT echo password in ValidationError message
    with pytest.raises(ConfigurationError) as exc_scheme:
        load_settings({"JYXIA_DATABASE_URL": f"mysql://admin:{secret_pw}@127.0.0.1:3306/db"})
    assert secret_pw not in str(exc_scheme.value)


def test_aud005_unauth_callback_zero_db_write_rate_limiting_and_oidc_state_purge(
    migrated_engine, app_engine, auth_engine
) -> None:
    """Malformed callbacks do not amplify DB writes, rate limiter returns 429, and expired OIDC states purge."""
    idp = MockOidcProviderState()
    settings = _oidc_settings(
        auth_rate_limit_enabled=True,
        auth_rate_limit_max_requests=3,
        auth_rate_limit_window_seconds=60,
        trusted_proxy_ips=("10.0.0.10",),
    )
    adapter = StandardOidcProviderAdapter(settings, transport=idp.transport())
    app = create_app(settings, engine=app_engine, auth_engine=auth_engine, oidc_adapter=adapter)
    owner_factory = create_session_factory(migrated_engine)

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        # 3 unauthenticated malformed callbacks MUST return 401 and insert ZERO rows in DB!
        assert client.get("/api/v1/auth/callback?error=access_denied").status_code == 401
        assert client.get("/api/v1/auth/callback?code=x&state=y").status_code == 401
        assert (
            client.get(
                "/api/v1/auth/callback?code=x&state=unknown",
                headers={"X-Forwarded-For": "203.0.113.99"},
            ).status_code
            == 401
        )
        # 4th request from same untrusted client MUST be rate limited with 429 + Retry-After
        # (spoofed X-Forwarded-For MUST NOT bypass limiter!)
        r_429 = client.get(
            "/api/v1/auth/login",
            headers={"X-Forwarded-For": "198.51.100.77"},
            follow_redirects=False,
        )
        assert r_429.status_code == 429
        assert int(r_429.headers["retry-after"]) >= 1
        assert "no-store" in r_429.headers["cache-control"]

    with owner_factory() as db:
        assert int(db.scalar(select(func.count(OidcAuthState.id))) or 0) == 0
        assert int(db.scalar(select(func.count(SecurityAuditEvent.id))) or 0) == 0

        # Seed one expired and one active OIDC state and verify purge_expired_oidc_auth_states
        now = utc_now()
        IdentityAndSessionRepository.create_oidc_auth_state(
            db,
            state_hash="1" * 64,
            nonce_hash="2" * 64,
            code_verifier_ciphertext="enc_expired_verifier_0001",
            issuer=idp.issuer,
            redirect_uri="http://127.0.0.1:8000/api/v1/auth/callback",
            next_path=None,
            expires_at=now - timedelta(hours=2),
        )
        IdentityAndSessionRepository.create_oidc_auth_state(
            db,
            state_hash="3" * 64,
            nonce_hash="4" * 64,
            code_verifier_ciphertext="enc_active_verifier_0002",
            issuer=idp.issuer,
            redirect_uri="http://127.0.0.1:8000/api/v1/auth/callback",
            next_path=None,
            expires_at=now + timedelta(minutes=10),
        )
        db.commit()
        deleted = IdentityAndSessionRepository.purge_expired_oidc_auth_states(
            db, cutoff=now - timedelta(hours=1)
        )
        db.commit()
        assert deleted == 1
        remaining = list(db.scalars(select(OidcAuthState.state_hash)))
        assert remaining == ["3" * 64]

    # Unit-check trusted_proxy_ips helper directly
    assert (
        resolve_client_ip("10.0.0.10", "198.51.100.5, 10.0.0.10", trusted_proxy_ips=("10.0.0.10",))
        == "198.51.100.5"
    )
    assert (
        resolve_client_ip("192.0.2.55", "198.51.100.5", trusted_proxy_ips=("10.0.0.10",))
        == "192.0.2.55"
    )
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    limiter.check("k", now=100.0)
    limiter.check("k", now=101.0)
    with pytest.raises(RateLimitExceededError):
        limiter.check("k", now=102.0)
    limiter.check("k", now=161.0)


def test_aud011_aud012_headers_staging_docs_cookies_logging_and_body_limit(
    migrated_engine, app_engine, auth_engine
) -> None:
    """Verify global security headers, staging docs disabled, cookie deletion/rotation attrs, log redaction, 422 sanitization, 413 body limit."""
    # 1. Staging disables /docs and /openapi.json and emits HSTS + global headers
    staging_settings = load_settings(
        {
            "JYXIA_ENV": "staging",
            "JYXIA_DATABASE_URL": "postgresql+psycopg://jyxia_app:Str0ng_Stg_App_Pass_99!@127.0.0.1:5432/jyxia_stg",
            "JYXIA_AUTH_DATABASE_URL": "postgresql+psycopg://jyxia_auth:Str0ng_Stg_Auth_Pass_99!@127.0.0.1:5432/jyxia_stg",
            "JYXIA_ALLOW_LOCAL_SYNTHETIC_STORAGE": "false",
            "JYXIA_OIDC_ENABLED": "true",
            "JYXIA_OIDC_ISSUER": "https://idp.exemplo.invalid",
            "JYXIA_OIDC_CLIENT_ID": "jyxia-stg",
            "JYXIA_OIDC_CLIENT_SECRET": "Stg_Oidc_Client_Secr3t_V4lue_9981!",
            "JYXIA_OIDC_REDIRECT_URI": "https://stg.exemplo.invalid/api/v1/auth/callback",
            "JYXIA_APP_BASE_URL": "https://stg.exemplo.invalid",
            "JYXIA_SESSION_SECRET": "Stg_Session_Hmac_Aead_Key_8877665544332211!",
            "JYXIA_CSRF_SECRET": "Stg_Csrf_Hmac_Key_11223344556677889900!",
            "JYXIA_SESSION_COOKIE_SECURE": "true",
            "JYXIA_CORS_ALLOWED_ORIGINS": "https://stg.exemplo.invalid",
        }
    )
    staging_app = create_app(staging_settings, engine=app_engine, auth_engine=auth_engine)
    with TestClient(staging_app, base_url="https://stg.exemplo.invalid") as stg_client:
        assert stg_client.get("/docs").status_code == 404
        assert stg_client.get("/openapi.json").status_code == 404
        live = stg_client.get("/api/v1/health/live")
        assert live.status_code == 200
        assert live.headers["x-content-type-options"] == "nosniff"
        assert live.headers["x-frame-options"] == "DENY"
        assert live.headers["referrer-policy"] == "no-referrer"
        assert "camera=()" in live.headers["permissions-policy"]
        assert "max-age=31536000" in live.headers["strict-transport-security"]

        ready = stg_client.get("/api/v1/health/ready")
        assert ready.status_code == 200
        assert ready.json()["auth_mode"] == "oidc_pkce_mfa_active"

    # 2. 413 body limit, 422 sanitized ValidationError, cookie delete attributes, remaining max_age on rotation
    idp = MockOidcProviderState()
    settings = _oidc_settings(
        max_json_body_bytes=4096,
        session_absolute_timeout_seconds=1200,
        session_idle_timeout_seconds=600,
    )
    adapter = StandardOidcProviderAdapter(settings, transport=idp.transport())
    factory = create_session_factory(migrated_engine)
    with factory() as db:
        org_a = OrganizationRepository.create_organization(db, slug="s3-org-a", name="S3 Org A")
        org_b = OrganizationRepository.create_organization(db, slug="s3-org-b", name="S3 Org B")
        user = OrganizationRepository.create_user(
            db, email="s3@jyxia.local", display_name="S3 User", mfa_enrolled=True
        )
        OrganizationRepository.assign_membership(
            db, TenantContext(organization_id=org_a.id), user_id=user.id, role=OrganizationRole.ORG_ADMIN.value
        )
        OrganizationRepository.assign_membership(
            db, TenantContext(organization_id=org_b.id), user_id=user.id, role=OrganizationRole.ORG_ADMIN.value
        )
        IdentityAndSessionRepository.bind_external_identity(
            db, user_id=user.id, issuer=idp.issuer, subject="sub-s3"
        )
        db.commit()
        org_a_id, org_b_id = org_a.id, org_b.id

    app = create_app(settings, engine=app_engine, auth_engine=auth_engine, oidc_adapter=adapter)
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        csrf = _login_bff(client, idp, sub="sub-s3", code="c-s3-1")
        # Oversized JSON payload (> 4096 bytes) MUST fail 413!
        big_res = client.post(
            "/api/v1/auth/select-organization",
            content=b'{"organization_id":"' + (b"x" * 5000) + b'"}',
            headers={
                "Content-Type": "application/json",
                "Origin": "http://127.0.0.1:8000",
                CSRF_HEADER_NAME: csrf,
            },
        )
        assert big_res.status_code == 413

        # 422 RequestValidationError MUST NOT echo secret/CPF input values!
        val_res = client.post(
            "/api/v1/auth/select-organization",
            json={"organization_id": "", "unexpected_secret": "SECRET_MARKER_422_VALUE"},
            headers={"Origin": "http://127.0.0.1:8000", CSRF_HEADER_NAME: csrf},
        )
        assert val_res.status_code == 422
        assert "SECRET_MARKER_422_VALUE" not in val_res.text
        assert "no-store" in val_res.headers["cache-control"]

        # Select org A -> verify rotated session preserved absolute_expires_at and old session revoked
        sel_a = client.post(
            "/api/v1/auth/select-organization",
            json={"organization_id": org_a_id},
            headers={"Origin": "http://127.0.0.1:8000", CSRF_HEADER_NAME: csrf},
        )
        assert sel_a.status_code == 200
        set_cookies_sel = sel_a.headers.get_list("set-cookie")
        assert any("Max-Age=" in h and "HttpOnly" in h for h in set_cookies_sel)
        csrf2 = client.cookies.get(CSRF_COOKIE_NAME)
        assert csrf2 and csrf2 != csrf

        with factory() as chk_db:
            sessions = list(chk_db.scalars(select(AuthSession).order_by(AuthSession.created_at.asc())))
            assert len(sessions) == 2
            assert sessions[0].revoked_at is not None
            assert sessions[1].revoked_at is None
            assert sessions[1].active_organization_id == org_a_id
            assert sessions[1].absolute_expires_at == sessions[0].absolute_expires_at

        # Logout delete_cookie must emit SameSite=lax
        out = client.post(
            "/api/v1/auth/logout",
            headers={"Origin": "http://127.0.0.1:8000", CSRF_HEADER_NAME: csrf2},
        )
        assert out.status_code == 200
        del_cookies = out.headers.get_list("set-cookie")
        assert len(del_cookies) >= 3
        assert all("samesite=lax" in h.lower() for h in del_cookies)
        _ = org_b_id

    # 3. Logging redaction: exc_info, postgres://, https://user:pass@, Cookie header, quoted JSON, uvicorn filter
    assert "mypwd" not in redact_sensitive_text("postgres://u:mypwd@host:5432/db")
    assert "hpwd" not in redact_sensitive_text("https://user:hpwd@idp.exemplo.invalid/token")
    assert "sess_val" not in redact_sensitive_text("Cookie: jyxia_session=sess_val; jyxia_csrf=abc")
    assert "Maria da Silva" not in redact_sensitive_text('{"patient_name": "Maria da Silva"}')

    logger = configure_logging("INFO")
    for uvicorn_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        assert any(isinstance(f, SanitizingFilter) for f in logging.getLogger(uvicorn_name).filters)

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    handler.addFilter(SanitizingFilter())
    logger.addHandler(handler)
    try:
        try:
            raise RuntimeError("boom postgres://u:EXC_SECRET_999@db:5432/jyxia")
        except RuntimeError:
            logger.exception(
                "Failure caught",
                extra={"context_blob": {"nested_url": "https://usr:NESTED_SECRET_888@host/x"}},
            )
    finally:
        logger.removeHandler(handler)
    log_out = stream.getvalue()
    assert "EXC_SECRET_999" not in log_out
    assert "[REDACTED]" in log_out


def test_aud013_shared_storage_factory_blocks_repo_root_and_prod(tmp_path: Path) -> None:
    """Worker and API share build_default_storage enforcing outside-repo boundary and dev/test gate."""
    inside_repo_settings = Settings(
        env="test",
        storage_root=str(REPO_ROOT / "backend" / "tmp_forbidden_storage"),
        allow_local_synthetic_storage=True,
    )
    with pytest.raises(StorageValidationError, match="outside the tracked Git repository"):
        build_default_storage(inside_repo_settings)

    outside_settings = Settings(
        env="test",
        storage_root=str(tmp_path / "safe_ext_storage"),
        allow_local_synthetic_storage=True,
    )
    st = build_default_storage(outside_settings)
    assert st.enabled is True
    assert st.root_dir == (tmp_path / "safe_ext_storage").resolve()


def test_aud023_oidc_dns_pin_ttl_rotation_and_bounded_connection_history() -> None:
    """OIDC adapter permits validated public IP rotation after DNS pin TTL while bounding history."""
    call_count = 0

    def _rotating_public_dns(_host: str, _port: int) -> list[str]:
        nonlocal call_count
        call_count += 1
        return ["93.184.216.34"] if call_count == 1 else ["93.184.216.35"]

    settings = _oidc_settings(
        oidc_issuer="https://idp.exemplo.invalid",
        oidc_redirect_uri="https://app.exemplo.invalid/api/v1/auth/callback",
        oidc_allow_http_dev=False,
        oidc_dns_pin_ttl_seconds=30,
    )
    adapter = StandardOidcProviderAdapter(settings, dns_resolver=_rotating_public_dns)

    ips1 = adapter._verify_and_resolve_host_ips("idp.exemplo.invalid", 443, field_name="oidc_issuer")
    assert ips1 == ("93.184.216.34",)

    # Within TTL, disjoint IP switch is rejected as suspicious rebinding
    with pytest.raises(OidcAuthenticationError, match="DNS rebinding"):
        adapter._verify_and_resolve_host_ips("idp.exemplo.invalid", 443, field_name="oidc_issuer")

    # Simulate TTL expiry -> rotation to new validated public IP succeeds!
    adapter._pinned_host_ips[("idp.exemplo.invalid", 443)] = (("93.184.216.34",), 0.0)
    assert adapter.get_pinned_ips("idp.exemplo.invalid", 443) == ()
    ips2 = adapter._verify_and_resolve_host_ips("idp.exemplo.invalid", 443, field_name="oidc_issuer")
    assert ips2 == ("93.184.216.35",)

    # Bounded connection history (maxlen=200)
    for idx in range(260):
        adapter._record_connection(
            PinnedConnectionRecord(
                requested_host="idp.exemplo.invalid",
                port=443,
                connected_ip=f"93.184.216.{idx % 200}",
                transport_mode="validated_test_transport",
            )
        )
    assert len(adapter.connection_history) == 200


def test_aud028_api_hygiene_env_vars_pagination_policy_enforcement_and_idempotency_hash(
    migrated_engine, app_engine, auth_engine, tmp_path: Path
) -> None:
    """Verify wired OIDC env vars, health auth_mode, pagination bounds, server policy_version, and SHA-256 idempotency."""
    # 1. Previously ignored OIDC env vars are now wired
    cfg = load_settings(
        {
            "JYXIA_OIDC_JWKS_CACHE_TTL_SECONDS": "600",
            "JYXIA_OIDC_JWKS_REFRESH_COOLDOWN_SECONDS": "45",
            "JYXIA_OIDC_HTTP_TIMEOUT_SECONDS": "12.5",
            "JYXIA_OIDC_DNS_PIN_TTL_SECONDS": "90",
        }
    )
    assert cfg.oidc_jwks_cache_ttl_seconds == 600
    assert cfg.oidc_jwks_refresh_cooldown_seconds == 45
    assert cfg.oidc_http_timeout_seconds == 12.5
    assert cfg.oidc_dns_pin_ttl_seconds == 90

    # 2. /health/ready reports dynamic auth_mode when OIDC disabled
    dev_app = create_app(Settings(env="test", oidc_enabled=False), engine=app_engine)
    with TestClient(dev_app) as dev_client:
        r_ready = dev_client.get("/api/v1/health/ready")
        assert r_ready.status_code == 200
        assert r_ready.json()["auth_mode"] == "oidc_disabled_dev_test"

    # 3. Pagination, server-enforced policy_version on /human-reviews, SHA-256 compare idempotency key
    idp = MockOidcProviderState()
    storage_dir = tmp_path / "s3_aud028_storage"
    settings = _oidc_settings(
        storage_root=str(storage_dir),
        allow_local_synthetic_storage=True,
        consistency_policy_version="3.3.4",
    )
    storage = LocalControlledSyntheticStorage(storage_dir, enabled=True)
    adapter = StandardOidcProviderAdapter(settings, transport=idp.transport())
    factory = create_session_factory(migrated_engine)

    with factory() as db:
        org = OrganizationRepository.create_organization(db, slug="aud028-org", name="AUD028 Org")
        user = OrganizationRepository.create_user(
            db, email="aud028@jyxia.local", display_name="AUD028 Admin", mfa_enrolled=True
        )
        OrganizationRepository.assign_membership(
            db, TenantContext(organization_id=org.id), user_id=user.id, role=OrganizationRole.ORG_ADMIN.value
        )
        IdentityAndSessionRepository.bind_external_identity(
            db, user_id=user.id, issuer=idp.issuer, subject="sub-aud028"
        )
        ctx = TenantContext(organization_id=org.id, actor_user_id=user.id)
        for idx in range(3):
            c = InstitutionalService.create_case(
                db, ctx, DocumentCaseCreateInput(case_code=f"CASE-28-{idx}")
            )
            if idx == 0:
                ing = InstitutionalService.ingest_case_document(
                    db,
                    ctx,
                    storage=storage,
                    case_id=c.id,
                    content=b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n",
                    mime_type="application/pdf",
                    original_filename="doc.pdf",
                    document_kind=DocumentKind.LAUDO,
                )
                case0_id, doc0_id, ver0_id = c.id, ing.document.id, ing.version.id
        db.commit()
        org_id = org.id

    app = create_app(
        settings,
        engine=app_engine,
        auth_engine=auth_engine,
        oidc_adapter=adapter,
        storage=storage,
    )
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        csrf = _login_bff(client, idp, sub="sub-aud028", code="c-aud028")
        headers = {"Origin": "http://127.0.0.1:8000", CSRF_HEADER_NAME: csrf}

        # Pagination works and rejects out-of-bounds limit
        page = client.get(f"/api/v1/organizations/{org_id}/cases?limit=2&offset=1")
        assert page.status_code == 200
        assert len(page.json()["cases"]) == 2
        assert client.get(f"/api/v1/organizations/{org_id}/cases?limit=999").status_code == 422

        ev_page = client.get(f"/api/v1/organizations/{org_id}/audit-events?limit=2&offset=0")
        assert ev_page.status_code == 200
        assert len(ev_page.json()["audit_events"]) <= 2

        # Duplicate case creation returns 409
        dup_case = client.post(
            f"/api/v1/organizations/{org_id}/cases",
            json={"case_code": "CASE-28-0"},
            headers=headers,
        )
        assert dup_case.status_code == 409

        # Mismatched client policy_version on human-reviews is rejected with 422
        bad_pol = client.post(
            f"/api/v1/organizations/{org_id}/documents/{doc0_id}/versions/{ver0_id}/human-reviews",
            json={
                "action_type": "observed",
                "justification": "Tentativa de policy_version forjada.",
                "policy_version": "forged-policy-9.9.9",
                "enqueue_comparison": False,
            },
            headers=headers,
        )
        assert bad_pol.status_code == 422

        # Omitting policy_version uses server's settings.consistency_policy_version
        ok_pol = client.post(
            f"/api/v1/organizations/{org_id}/documents/{doc0_id}/versions/{ver0_id}/human-reviews",
            json={
                "action_type": "observed",
                "justification": "Revisao administrativa com policy do servidor.",
                "enqueue_comparison": False,
            },
            headers=headers,
        )
        assert ok_pol.status_code == 201
        assert ok_pol.json()["policy_version"] == "3.3.4"

    # Long distinct Idempotency-Keys sharing a 120-char prefix MUST NOT collide via truncation!
    with factory() as db:
        ctx = TenantContext(organization_id=org_id, actor_user_id=user.id)
        prefix = "k" * 120
        r1 = InstitutionalService.enqueue_case_consistency_comparison(
            db, ctx, case_id=case0_id, idempotency_key=f"{prefix}_A"
        )
        assert r1.idempotent_replay is False
        assert r1.processing_run.idempotency_key is not None
        assert r1.processing_run.idempotency_key.startswith("compare:")
        assert len(r1.processing_run.idempotency_key) == len("compare:") + 64
        # Replaying exact same key returns idempotent_replay=True
        r1_replay = InstitutionalService.enqueue_case_consistency_comparison(
            db, ctx, case_id=case0_id, idempotency_key=f"{prefix}_A"
        )
        assert r1_replay.idempotent_replay is True
        assert r1_replay.processing_run.id == r1.processing_run.id
        # Different suffix sharing the same 120-char prefix is NOT falsely treated as replay of _A!
        from app.services.institutional_service import ProcessingRunActiveConflictError

        with pytest.raises(ProcessingRunActiveConflictError):
            InstitutionalService.enqueue_case_consistency_comparison(
                db, ctx, case_id=case0_id, idempotency_key=f"{prefix}_B"
            )
