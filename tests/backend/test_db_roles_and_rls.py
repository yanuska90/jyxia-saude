"""Tests for security_auth_events triggers, PostgreSQL role separation, and real RLS enforcement."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os

import pytest
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.core.constants import (
    CaseReadinessState,
    MembershipStatus,
    OrganizationRole,
    SecurityAuditOutcome,
)
from app.db.base import utc_now
from app.db.session import (
    apply_pg_identity_context,
    apply_pg_rls_context,
    clear_pg_rls_context,
    create_session_factory,
)
from app.repositories.identity import IdentityAndSessionRepository, SecurityAuditRepository
from app.repositories.institutional import AuditEventRepository, CaseAndDocumentRepository, OrganizationRepository
from app.schemas.tenant import TenantContext


def _extract_pg_sqlstate(exc: BaseException) -> str | None:
    orig = getattr(exc, "orig", exc)
    code = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    return str(code) if code is not None else None


def _assert_pg_sqlstate(exc: BaseException, expected: str | tuple[str, ...], context: str) -> None:
    allowed = (expected,) if isinstance(expected, str) else expected
    actual = _extract_pg_sqlstate(exc)
    assert actual in allowed, (
        f"{context}: expected PostgreSQL SQLSTATE in {allowed}, got {actual!r} ({exc!r})"
    )


def test_security_audit_events_append_only_triggers_block_sql_mutation(migrated_engine) -> None:
    factory = create_session_factory(migrated_engine)
    SecurityAuditRepository.append_event_atomic(
        factory,
        event_type="TEST_LEDGER_INIT",
        outcome=SecurityAuditOutcome.SUCCESS,
        reason_code="initial_event",
        payload_json={"step": 1},
    )
    session = factory()
    try:
        with pytest.raises(SQLAlchemyError) as upd_exc:
            session.execute(text("UPDATE security_auth_events SET reason_code = 'tampered'"))
        assert "append-only" in str(upd_exc.value).lower()
        if migrated_engine.dialect.name == "postgresql":
            _assert_pg_sqlstate(upd_exc.value, "P0001", "security_auth_events UPDATE trigger")
        session.rollback()

        with pytest.raises(SQLAlchemyError) as del_exc:
            session.execute(text("DELETE FROM security_auth_events"))
        assert "append-only" in str(del_exc.value).lower()
        if migrated_engine.dialect.name == "postgresql":
            _assert_pg_sqlstate(del_exc.value, "P0001", "security_auth_events DELETE trigger")
        session.rollback()

        assert SecurityAuditRepository.verify_chain(session)
    finally:
        session.close()


@pytest.mark.skipif(
    not os.environ.get("JYXIA_TEST_APP_DATABASE_URL", "").strip(),
    reason="PostgreSQL runtime role jyxia_app (JYXIA_TEST_APP_DATABASE_URL) required for real PG RLS checks.",
)
def test_postgresql_runtime_role_rls_security_definer_and_truncate_protection(
    migrated_engine, app_engine, auth_engine
) -> None:
    # Seed Org A & Org B via privileged migration owner connection
    owner_factory = create_session_factory(migrated_engine)
    owner_db = owner_factory()
    try:
        org_a = OrganizationRepository.create_organization(owner_db, slug="rls-a", name="RLS Org A")
        org_b = OrganizationRepository.create_organization(owner_db, slug="rls-b", name="RLS Org B")
        user_a = OrganizationRepository.create_user(
            owner_db, email="rls.a@jyxia.local", display_name="RLS User A", mfa_enrolled=True
        )
        user_a2 = OrganizationRepository.create_user(
            owner_db, email="rls.a2@jyxia.local", display_name="RLS User A2", mfa_enrolled=True
        )
        user_b = OrganizationRepository.create_user(
            owner_db, email="rls.b@jyxia.local", display_name="RLS User B", mfa_enrolled=True
        )
        user_susp = OrganizationRepository.create_user(
            owner_db, email="rls.susp@jyxia.local", display_name="RLS User Suspended", mfa_enrolled=True
        )
        OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_a.id),
            user_id=user_a.id,
            role=OrganizationRole.ORG_ADMIN.value,
        )
        # User A also holds an active membership in Org B to test Teste 8 (organization switch spoofing)
        OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_b.id),
            user_id=user_a.id,
            role=OrganizationRole.READ_ONLY.value,
        )
        OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_a.id),
            user_id=user_a2.id,
            role=OrganizationRole.DOCUMENT_REVIEWER.value,
        )
        OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_b.id),
            user_id=user_b.id,
            role=OrganizationRole.ORG_ADMIN.value,
        )
        m_susp = OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_a.id),
            user_id=user_susp.id,
            role=OrganizationRole.READ_ONLY.value,
        )
        m_susp.status = MembershipStatus.SUSPENDED.value

        now_utc = datetime.now(timezone.utc)
        ext_a = IdentityAndSessionRepository.bind_external_identity(
            owner_db,
            user_id=user_a.id,
            issuer="https://idp.jyxia.local/realms/rls",
            subject="sub-rls-a",
            email_at_binding=user_a.email,
        )
        ext_a2 = IdentityAndSessionRepository.bind_external_identity(
            owner_db,
            user_id=user_a2.id,
            issuer="https://idp.jyxia.local/realms/rls",
            subject="sub-rls-a2",
            email_at_binding=user_a2.email,
        )
        ext_b = IdentityAndSessionRepository.bind_external_identity(
            owner_db,
            user_id=user_b.id,
            issuer="https://idp.jyxia.local/realms/rls",
            subject="sub-rls-b",
            email_at_binding=user_b.email,
        )
        ext_susp = IdentityAndSessionRepository.bind_external_identity(
            owner_db,
            user_id=user_susp.id,
            issuer="https://idp.jyxia.local/realms/rls",
            subject="sub-rls-susp",
            email_at_binding=user_susp.email,
        )
        sess_a = IdentityAndSessionRepository.create_auth_session(
            owner_db,
            user_id=user_a.id,
            external_identity_id=ext_a.id,
            active_organization_id=org_a.id,
            session_token_hash="a" * 64,
            csrf_token_hash="c" * 64,
            auth_method="oidc_pkce_mfa",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now_utc,
            oidc_auth_time=now_utc,
            idle_expires_at=now_utc + timedelta(minutes=30),
            absolute_expires_at=now_utc + timedelta(hours=8),
            now=now_utc,
        )
        IdentityAndSessionRepository.create_auth_session(
            owner_db,
            user_id=user_a2.id,
            external_identity_id=ext_a2.id,
            active_organization_id=org_a.id,
            session_token_hash="2" * 64,
            csrf_token_hash="e" * 64,
            auth_method="oidc_pkce_mfa",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now_utc,
            oidc_auth_time=now_utc,
            idle_expires_at=now_utc + timedelta(minutes=30),
            absolute_expires_at=now_utc + timedelta(hours=8),
            now=now_utc,
        )
        IdentityAndSessionRepository.create_auth_session(
            owner_db,
            user_id=user_b.id,
            external_identity_id=ext_b.id,
            active_organization_id=org_b.id,
            session_token_hash="b" * 64,
            csrf_token_hash="d" * 64,
            auth_method="oidc_pkce_mfa",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now_utc,
            oidc_auth_time=now_utc,
            idle_expires_at=now_utc + timedelta(minutes=30),
            absolute_expires_at=now_utc + timedelta(hours=8),
            now=now_utc,
        )
        # Revoked session for User A (Teste 7 & Bloco B)
        sess_revoked = IdentityAndSessionRepository.create_auth_session(
            owner_db,
            user_id=user_a.id,
            external_identity_id=ext_a.id,
            active_organization_id=org_a.id,
            session_token_hash="9" * 64,
            csrf_token_hash="9" * 64,
            auth_method="oidc_pkce_mfa",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now_utc,
            oidc_auth_time=now_utc,
            idle_expires_at=now_utc + timedelta(minutes=30),
            absolute_expires_at=now_utc + timedelta(hours=8),
            now=now_utc,
        )
        sess_revoked.revoked_at = now_utc
        sess_revoked.revocation_reason = "revoked_for_test"

        # Expired session for User A (Teste 6 & Bloco B)
        IdentityAndSessionRepository.create_auth_session(
            owner_db,
            user_id=user_a.id,
            external_identity_id=ext_a.id,
            active_organization_id=org_a.id,
            session_token_hash="8" * 64,
            csrf_token_hash="8" * 64,
            auth_method="oidc_pkce_mfa",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now_utc - timedelta(minutes=40),
            oidc_auth_time=now_utc - timedelta(minutes=40),
            idle_expires_at=now_utc - timedelta(minutes=5),
            absolute_expires_at=now_utc + timedelta(hours=4),
            now=now_utc - timedelta(minutes=40),
        )
        # Active session for User with SUSPENDED membership in Org A (Teste 9)
        sess_susp = IdentityAndSessionRepository.create_auth_session(
            owner_db,
            user_id=user_susp.id,
            external_identity_id=ext_susp.id,
            active_organization_id=org_a.id,
            session_token_hash="7" * 64,
            csrf_token_hash="7" * 64,
            auth_method="oidc_pkce_mfa",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now_utc,
            oidc_auth_time=now_utc,
            idle_expires_at=now_utc + timedelta(minutes=30),
            absolute_expires_at=now_utc + timedelta(hours=8),
            now=now_utc,
        )

        # Active, consumed, and expired OIDC auth states (Bloco B)
        IdentityAndSessionRepository.create_oidc_auth_state(
            owner_db,
            state_hash="1" * 64,
            nonce_hash="2" * 64,
            code_verifier_ciphertext="cipher_rls_state_a_00000000",
            issuer="https://idp.jyxia.local/realms/rls",
            redirect_uri="http://127.0.0.1:8000/api/v1/auth/callback",
            next_path="/",
            expires_at=now_utc + timedelta(minutes=10),
        )
        state_consumed = IdentityAndSessionRepository.create_oidc_auth_state(
            owner_db,
            state_hash="3" * 64,
            nonce_hash="4" * 64,
            code_verifier_ciphertext="cipher_rls_state_b_00000000",
            issuer="https://idp.jyxia.local/realms/rls",
            redirect_uri="http://127.0.0.1:8000/api/v1/auth/callback",
            next_path="/",
            expires_at=now_utc + timedelta(minutes=10),
        )
        state_consumed.consumed_at = now_utc
        IdentityAndSessionRepository.create_oidc_auth_state(
            owner_db,
            state_hash="5" * 64,
            nonce_hash="6" * 64,
            code_verifier_ciphertext="cipher_rls_state_expired_0000",
            issuer="https://idp.jyxia.local/realms/rls",
            redirect_uri="http://127.0.0.1:8000/api/v1/auth/callback",
            next_path="/",
            expires_at=now_utc - timedelta(minutes=5),
        )

        case_a = CaseAndDocumentRepository.create_case(
            owner_db,
            TenantContext(organization_id=org_a.id),
            case_code="RLS-A-1",
            external_reference=None,
            procedure_reference=None,
            declared_laterality=None,
            readiness_state=CaseReadinessState.PENDENTE.value,
        )
        case_b = CaseAndDocumentRepository.create_case(
            owner_db,
            TenantContext(organization_id=org_b.id),
            case_code="RLS-B-1",
            external_reference=None,
            procedure_reference=None,
            declared_laterality=None,
            readiness_state=CaseReadinessState.PENDENTE.value,
        )
        seed_ev_a = AuditEventRepository.append_event(
            owner_db,
            TenantContext(organization_id=org_a.id, actor_user_id=user_a.id),
            event_type="RLS_SEED_A",
            target_entity_type="organization",
            target_entity_id=org_a.id,
            payload_json={"seed": True},
        )
        AuditEventRepository.append_event(
            owner_db,
            TenantContext(organization_id=org_b.id, actor_user_id=user_b.id),
            event_type="RLS_SEED_B",
            target_entity_type="organization",
            target_entity_id=org_b.id,
            payload_json={"seed": True},
        )
        owner_db.commit()
        org_a_id = str(org_a.id)
        org_b_id = str(org_b.id)
        user_a_id = str(user_a.id)
        user_a2_id = str(user_a2.id)
        user_b_id = str(user_b.id)
        user_susp_id = str(user_susp.id)
        ext_b_id = str(ext_b.id)
        sess_a_id = str(sess_a.id)
        sess_susp_id = str(sess_susp.id)
        case_a_id = str(case_a.id)
        case_b_id = str(case_b.id)
        seed_ev_a_hash = str(seed_ev_a.event_hash)

        # Verify BEFORE TRUNCATE trigger blocks even migration owner when trigger is enabled
        with pytest.raises(SQLAlchemyError) as exc_tr_a:
            owner_db.execute(text("TRUNCATE TABLE audit_events"))
        _assert_pg_sqlstate(exc_tr_a.value, "P0001", "TRUNCATE audit_events trigger")
        assert "append-only" in str(exc_tr_a.value).lower()
        owner_db.rollback()
        with pytest.raises(SQLAlchemyError) as exc_tr_s:
            owner_db.execute(text("TRUNCATE TABLE security_auth_events"))
        _assert_pg_sqlstate(exc_tr_s.value, "P0001", "TRUNCATE security_auth_events trigger")
        assert "append-only" in str(exc_tr_s.value).lower()
        owner_db.rollback()
    finally:
        owner_db.close()

    # Now connect STRICTLY as least-privilege runtime role `jyxia_app`
    app_factory = create_session_factory(app_engine)
    app_db = app_factory()
    try:
        role_row = app_db.execute(
            text(
                "SELECT current_user, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls "
                "FROM pg_roles WHERE rolname = current_user"
            )
        ).first()
        assert role_row is not None
        assert role_row[0] == "jyxia_app"
        assert role_row[1] is False  # NOSUPERUSER
        assert role_row[2] is False  # NOCREATEDB
        assert role_row[3] is False  # NOCREATEROLE
        assert role_row[4] is False  # NOBYPASSRLS

        # 0. Verify ENABLE ROW LEVEL SECURITY and FORCE ROW LEVEL SECURITY in pg_class (all 16 protected tables)
        force_rls_tables = (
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
        for tbl in force_rls_tables:
            rls_flags = app_db.execute(
                text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = :t"),
                {"t": tbl},
            ).first()
            assert rls_flags == (True, True), f"Expected ENABLE + FORCE RLS on {tbl}, got {rls_flags}"

        # 1. Without context, runtime role MUST see 0 tenant/session/identity rows and be denied oidc_auth_states
        clear_pg_rls_context(app_db)
        for protected_tbl in (
            "document_cases",
            "audit_events",
            "organization_memberships",
            "auth_sessions",
            "external_identities",
            "security_auth_events",
        ):
            assert app_db.execute(text(f"SELECT count(*) FROM {protected_tbl}")).scalar() == 0

        # JYXIA-AUD-002: jyxia_app MUST have zero table privilege on oidc_auth_states
        with pytest.raises(SQLAlchemyError) as exc_app_oidc:
            app_db.execute(text("SELECT count(*) FROM oidc_auth_states"))
        _assert_pg_sqlstate(exc_app_oidc.value, "42501", "jyxia_app denied SELECT on oidc_auth_states")
        app_db.rollback()

        # 2. Bloco B (ACH-09) + 20261129_0011/0013: Setting ONLY app.current_user_id and app.current_organization_id
        #    without active session proof MUST NOT expose operational, audit, membership, or identity rows!
        #    And direct UPDATE on auth_sessions / external_identities MUST be rejected with 42501 (AUD-001/002)!
        for forged_org, forged_user in (
            (org_a_id, user_a_id),
            (org_a_id, user_a2_id),
            (org_b_id, user_b_id),
        ):
            clear_pg_rls_context(app_db)
            apply_pg_rls_context(app_db, organization_id=forged_org, user_id=forged_user)
            assert app_db.execute(text("SELECT count(*) FROM document_cases")).scalar() == 0
            assert app_db.execute(text("SELECT count(*) FROM audit_events")).scalar() == 0
            assert app_db.execute(text("SELECT count(*) FROM security_auth_events")).scalar() == 0
            assert app_db.execute(text("SELECT count(*) FROM organization_memberships")).scalar() == 0
            assert app_db.execute(text("SELECT count(*) FROM auth_sessions")).scalar() == 0
            assert app_db.execute(text("SELECT count(*) FROM external_identities")).scalar() == 0
            with pytest.raises(SQLAlchemyError) as exc_upd_sess:
                app_db.execute(text("UPDATE auth_sessions SET revocation_reason = 'guc-spoof'"))
            _assert_pg_sqlstate(exc_upd_sess.value, "42501", "jyxia_app denied UPDATE auth_sessions")
            app_db.rollback()
            apply_pg_rls_context(app_db, organization_id=forged_org, user_id=forged_user)
            with pytest.raises(SQLAlchemyError) as exc_upd_ext:
                app_db.execute(text("UPDATE external_identities SET updated_at = now()"))
            _assert_pg_sqlstate(exc_upd_ext.value, "42501", "jyxia_app denied UPDATE external_identities")
            app_db.rollback()

        # Random, revoked, or expired session_token_hash MUST see 0 auth_sessions and 0 external_identities
        for bad_sess_hash in ("f" * 64, "9" * 64, "8" * 64):
            clear_pg_rls_context(app_db)
            apply_pg_rls_context(app_db, organization_id=org_a_id, user_id=user_a_id)
            apply_pg_identity_context(app_db, session_token_hash=bad_sess_hash)
            assert app_db.execute(text("SELECT count(*) FROM auth_sessions")).scalar() == 0
            assert app_db.execute(text("SELECT count(*) FROM external_identities")).scalar() == 0
            with pytest.raises(SQLAlchemyError) as exc_upd_bad:
                app_db.execute(
                    text("UPDATE auth_sessions SET last_seen_at = now() WHERE session_token_hash = :h"),
                    {"h": bad_sess_hash},
                )
            _assert_pg_sqlstate(exc_upd_bad.value, "42501", "jyxia_app denied direct auth_sessions touch")
            app_db.rollback()

        # JYXIA-AUD-002: jyxia_app CANNOT query or update oidc_auth_states even with a state hash
        for bad_state_hash in ("f" * 64, "3" * 64, "5" * 64):
            clear_pg_rls_context(app_db)
            apply_pg_identity_context(app_db, oidc_state_hash=bad_state_hash)
            with pytest.raises(SQLAlchemyError) as exc_sel_state:
                app_db.execute(text("SELECT count(*) FROM oidc_auth_states"))
            _assert_pg_sqlstate(exc_sel_state.value, "42501", "jyxia_app denied oidc_auth_states SELECT")
            app_db.rollback()
            with pytest.raises(SQLAlchemyError) as exc_upd_state:
                app_db.execute(
                    text("UPDATE oidc_auth_states SET consumed_at = now() WHERE state_hash = :h"),
                    {"h": bad_state_hash},
                )
            _assert_pg_sqlstate(exc_upd_state.value, "42501", "jyxia_app denied oidc_auth_states UPDATE")
            app_db.rollback()

        # Attempting to forge an INSERT into auth_sessions for another user (User B) as jyxia_app MUST fail
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(app_db, organization_id=org_b_id, user_id=user_b_id)
        apply_pg_identity_context(app_db, session_token_hash="f" * 64)
        with pytest.raises(SQLAlchemyError) as exc_forged_sess:
            app_db.execute(
                text(
                    "INSERT INTO auth_sessions "
                    "(id, user_id, external_identity_id, active_organization_id, session_token_hash, csrf_token_hash, "
                    "auth_method, acr, amr_json, mfa_verified_at, oidc_auth_time, idle_expires_at, absolute_expires_at, "
                    "last_seen_at, created_at) "
                    "VALUES ('forged-sess', :ub, :ext_b, :org_b, repeat('f', 64), repeat('f', 64), "
                    "'oidc_pkce_mfa', 'urn:jyxia:loa:mfa', '[\"pwd\",\"otp\"]'::jsonb, now(), now(), "
                    "now() + interval '30 minutes', now() + interval '8 hours', now(), now())"
                ),
                {"ub": user_b_id, "ext_b": ext_b_id, "org_b": org_b_id},
            )
        _assert_pg_sqlstate(exc_forged_sess.value, "42501", "forged auth_sessions INSERT")
        app_db.rollback()

        # With valid active session_token_hash ("a" * 64) + active OIDC state_hash ("1" * 64),
        # runtime sees ONLY User A's active session, ONLY User A's external identity, and ONLY state "1"*64
        # even if app.current_user_id is maliciously pointed to User B!
        apply_pg_rls_context(app_db, organization_id=org_a_id, user_id=user_b_id)
        apply_pg_identity_context(
            app_db,
            session_token_hash="a" * 64,
            oidc_state_hash="1" * 64,
        )
        visible_cases = app_db.execute(text("SELECT case_code FROM document_cases")).scalars().all()
        assert visible_cases == ["RLS-A-1"]
        visible_audits = app_db.execute(text("SELECT event_type FROM audit_events")).scalars().all()
        assert visible_audits == ["RLS_SEED_A"]
        visible_sessions = app_db.execute(text("SELECT id, user_id FROM auth_sessions")).all()
        assert visible_sessions == [(sess_a_id, user_a_id)]
        assert (
            app_db.execute(
                text("SELECT count(*) FROM auth_sessions WHERE user_id = :ub"), {"ub": user_b_id}
            ).scalar()
            == 0
        )
        visible_identities = app_db.execute(text("SELECT subject FROM external_identities")).scalars().all()
        assert visible_identities == ["sub-rls-a"]
        assert (
            app_db.execute(
                text("SELECT count(*) FROM external_identities WHERE user_id = :ub"), {"ub": user_b_id}
            ).scalar()
            == 0
        )
        apply_pg_rls_context(
            app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash="a" * 64
        )

        # 3. Cross-tenant INSERT, UPDATE, and DELETE protections under RLS
        with pytest.raises(SQLAlchemyError) as exc_ins_b:
            app_db.execute(
                text(
                    "INSERT INTO document_cases "
                    "(id, organization_id, case_code, readiness_state, administrative_only, clinical_approval, created_at, updated_at) "
                    "VALUES ('bad-rls-id', :org_b, 'ROGUE-B', 'pendente', TRUE, FALSE, now(), now())"
                ),
                {"org_b": org_b_id},
            )
        _assert_pg_sqlstate(exc_ins_b.value, "42501", "cross-tenant document_cases INSERT")
        app_db.rollback()

        # Re-bind Org A context after rollback and verify cross-tenant UPDATE & DELETE fail closed
        apply_pg_rls_context(
            app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash="a" * 64
        )
        upd_b_res = app_db.execute(
            text("UPDATE document_cases SET case_code = 'TAMPERED-B' WHERE id = :cb"),
            {"cb": case_b_id},
        )
        assert upd_b_res.rowcount == 0
        with pytest.raises(SQLAlchemyError) as exc_upd_org:
            app_db.execute(
                text("UPDATE document_cases SET organization_id = :org_b WHERE id = :ca"),
                {"org_b": org_b_id, "ca": case_a_id},
            )
        _assert_pg_sqlstate(exc_upd_org.value, "42501", "cross-tenant document_cases org_id UPDATE")
        app_db.rollback()

        apply_pg_rls_context(
            app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash="a" * 64
        )
        with pytest.raises(SQLAlchemyError) as exc_del_b:
            app_db.execute(text("DELETE FROM document_cases WHERE id = :cb"), {"cb": case_b_id})
        _assert_pg_sqlstate(exc_del_b.value, "42501", "DELETE document_cases Org B denied")
        app_db.rollback()
        apply_pg_rls_context(
            app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash="a" * 64
        )
        with pytest.raises(SQLAlchemyError) as exc_del_a:
            app_db.execute(text("DELETE FROM document_cases WHERE id = :ca"), {"ca": case_a_id})
        _assert_pg_sqlstate(exc_del_a.value, "42501", "DELETE document_cases Org A denied")
        app_db.rollback()

        # 4. Physical connection reuse across Tenant A -> No Context -> Tenant B (zero context leakage)
        pid_tx1 = app_db.execute(text("SELECT pg_backend_pid()")).scalar()
        apply_pg_rls_context(
            app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash="a" * 64
        )
        assert app_db.execute(text("SELECT case_code FROM document_cases")).scalars().all() == ["RLS-A-1"]
        app_db.commit()

        pid_tx2 = app_db.execute(text("SELECT pg_backend_pid()")).scalar()
        assert pid_tx2 == pid_tx1
        assert app_db.execute(text("SELECT count(*) FROM document_cases")).scalar() == 0
        assert app_db.execute(text("SELECT count(*) FROM auth_sessions")).scalar() == 0
        assert app_db.execute(text("SELECT count(*) FROM external_identities")).scalar() == 0
        app_db.rollback()

        pid_tx3 = app_db.execute(text("SELECT pg_backend_pid()")).scalar()
        assert pid_tx3 == pid_tx1
        apply_pg_rls_context(app_db, organization_id=org_b_id, user_id=user_b_id)
        apply_pg_identity_context(app_db, session_token_hash="b" * 64)
        assert app_db.execute(text("SELECT case_code FROM document_cases")).scalars().all() == ["RLS-B-1"]
        assert app_db.execute(text("SELECT user_id FROM auth_sessions")).scalars().all() == [user_b_id]
        assert app_db.execute(text("SELECT subject FROM external_identities")).scalars().all() == ["sub-rls-b"]
        app_db.commit()

        # 5. Runtime CANNOT run DDL, direct INSERT/UPDATE/DELETE/TRUNCATE on audit tables, or disable triggers/RLS
        apply_pg_rls_context(
            app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash="a" * 64
        )
        for forbidden_sql in (
            "CREATE TABLE rogue_table (id int)",
            "INSERT INTO audit_events (id, organization_id, schema_version, sequence_number, event_type, target_entity_type, target_entity_id, payload_json, prev_event_hash, event_hash, created_at) VALUES ('x', :org_a, 'jyxia.audit.v1', 99, 'X', 'org', 'x', '{}'::jsonb, repeat('0', 64), repeat('1', 64), now())",
            "DELETE FROM audit_events",
            "TRUNCATE TABLE audit_events",
            "DELETE FROM security_auth_events",
            "ALTER TABLE audit_events DISABLE TRIGGER ALL",
            "ALTER TABLE document_cases DISABLE ROW LEVEL SECURITY",
            "SET ROLE jyxia",
        ):
            with pytest.raises(SQLAlchemyError) as exc_forb:
                app_db.execute(text(forbidden_sql), {"org_a": org_a_id})
            _assert_pg_sqlstate(exc_forb.value, ("42501", "P0001"), f"forbidden SQL: {forbidden_sql[:40]}")
            app_db.rollback()
            apply_pg_rls_context(
                app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash="a" * 64
            )

        # 6. Bloco A (ACH-03): All 11 mandatory SECURITY DEFINER spoofing and session-proof tests as jyxia_app
        def _try_raw_audit_definer(
            *,
            ctx_org: str | None,
            ctx_user: str | None,
            ctx_sess_hash: str | None,
            p_org: str,
            p_actor: str | None,
            p_schema: str = "jyxia.audit.v1",
            p_seq: int = 2,
            p_prev_hash: str = seed_ev_a_hash,
            p_ev_hash: str = "e" * 64,
        ) -> None:
            clear_pg_rls_context(app_db)
            apply_pg_rls_context(app_db, organization_id=ctx_org, user_id=ctx_user)
            if ctx_sess_hash is not None:
                apply_pg_identity_context(app_db, session_token_hash=ctx_sess_hash)
            app_db.execute(
                text(
                    "SELECT public.jyxia_append_audit_event("
                    "'bad-ev-id', :p_org, :p_schema, :p_seq, :p_actor, 'FORGED_EVENT', "
                    "'organization', :p_org, :p_payload, :p_prev, :p_hash, now())"
                ),
                {
                    "p_org": p_org,
                    "p_schema": p_schema,
                    "p_seq": p_seq,
                    "p_actor": p_actor,
                    "p_payload": '{"ok":true}',
                    "p_prev": p_prev_hash,
                    "p_hash": p_ev_hash,
                },
            )

        def _try_raw_security_definer(
            *,
            ctx_org: str | None,
            ctx_user: str | None,
            ctx_sess_hash: str | None,
            p_org: str | None,
            p_user: str | None,
            p_session_id: str | None = sess_a_id,
            p_event_type: str = "FORGED_SEC",
        ) -> None:
            clear_pg_rls_context(app_db)
            apply_pg_rls_context(app_db, organization_id=ctx_org, user_id=ctx_user)
            if ctx_sess_hash is not None:
                apply_pg_identity_context(app_db, session_token_hash=ctx_sess_hash)
            app_db.execute(
                text(
                    "SELECT public.jyxia_append_security_event("
                    "'bad-sec-id', 'jyxia.sec_audit.v1', 1, :p_ev_type, 'denied', "
                    ":p_u, :p_o, NULL, NULL, :p_sid, NULL, 'forged_reason', '{}', "
                    "repeat('0', 64), repeat('a', 64), now())"
                ),
                {"p_ev_type": p_event_type, "p_u": p_user, "p_o": p_org, "p_sid": p_session_id},
            )

        for bad_audit_kwargs in (
            # Teste 2 — Falsificação de usuário (session belongs to User A, GUC & param point to User A2 in same Org A)
            {"ctx_org": org_a_id, "ctx_user": user_a2_id, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_actor": user_a2_id},
            # Teste 3 — Falsificação de organização (session belongs to Org A, GUC or param points to Org B)
            {"ctx_org": org_b_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_b_id, "p_actor": user_a_id},
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_b_id, "p_actor": user_a_id},
            # Teste 4 — Sessão arbitrária (random/chosen session hash)
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "f" * 64, "p_org": org_a_id, "p_actor": user_a_id},
            # Teste 5 — Sessão de outra pessoa sem possuir o token (coherent GUCs for User A2 in Org A, missing or wrong session hash)
            {"ctx_org": org_a_id, "ctx_user": user_a2_id, "ctx_sess_hash": None, "p_org": org_a_id, "p_actor": user_a2_id},
            # Teste 6 — Sessão expirada (User A's expired session "8"*64)
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "8" * 64, "p_org": org_a_id, "p_actor": user_a_id},
            # Teste 7 — Sessão revogada (User A's revoked session "9"*64)
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "9" * 64, "p_org": org_a_id, "p_actor": user_a_id},
            # Teste 8 — Troca de organização (User A is active member of Org B too, but session "a"*64 is bound to Org A)
            {"ctx_org": org_b_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_b_id, "p_actor": user_a_id},
            # Teste 9 — Membership suspensa (User Susp has active session "7"*64 in Org A, but membership in Org A is 'suspended')
            {"ctx_org": org_a_id, "ctx_user": user_susp_id, "ctx_sess_hash": "7" * 64, "p_org": org_a_id, "p_actor": user_susp_id},
            # Teste 11 — Usuário ativo de outra organização (coherent GUCs & params for User B in Org B, without User B's session token)
            {"ctx_org": org_b_id, "ctx_user": user_b_id, "ctx_sess_hash": None, "p_org": org_b_id, "p_actor": user_b_id},
            {"ctx_org": org_b_id, "ctx_user": user_b_id, "ctx_sess_hash": "a" * 64, "p_org": org_b_id, "p_actor": user_b_id},
            # Missing org/user contexts or manipulated schema/sequence/hash
            {"ctx_org": None, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_actor": user_a_id},
            {"ctx_org": org_a_id, "ctx_user": None, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_actor": user_a_id},
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_actor": None},
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_actor": user_a_id, "p_schema": "bad.v0"},
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_actor": user_a_id, "p_seq": 99},
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_actor": user_a_id, "p_prev_hash": "f" * 64},
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_actor": user_a_id, "p_ev_hash": "NOT_HEX"},
            # JYXIA-AUD-010: Valid session + valid sequence + valid prev_hash, but FORGED event_hash ("e"*64) MUST fail SHA-256 verification!
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_actor": user_a_id, "p_ev_hash": "e" * 64},
        ):
            with pytest.raises(SQLAlchemyError) as exc_def_a:
                _try_raw_audit_definer(**bad_audit_kwargs)
            _assert_pg_sqlstate(exc_def_a.value, "P0001", f"audit definer rejection: {bad_audit_kwargs}")
            app_db.rollback()

        for bad_sec_kwargs in (
            # Teste 2 — Falsificação de usuário
            {"ctx_org": org_a_id, "ctx_user": user_a2_id, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_user": user_a2_id},
            # Teste 3 — Falsificação de organização
            {"ctx_org": org_b_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_b_id, "p_user": user_a_id},
            # Teste 4 — Sessão arbitrária
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "f" * 64, "p_org": org_a_id, "p_user": user_a_id},
            # Teste 5 — Sessão de outra pessoa (coherent GUCs for User A2 without User A2's session token)
            {"ctx_org": org_a_id, "ctx_user": user_a2_id, "ctx_sess_hash": None, "p_org": org_a_id, "p_user": user_a2_id},
            # Teste 6 — Sessão expirada
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "8" * 64, "p_org": org_a_id, "p_user": user_a_id},
            # Teste 7 — Sessão revogada
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "9" * 64, "p_org": org_a_id, "p_user": user_a_id},
            # Teste 8 — Troca de organização
            {"ctx_org": org_b_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_b_id, "p_user": user_a_id},
            # Teste 9 — Membership suspensa (even with User Susp's active session "7"*64)
            {"ctx_org": org_a_id, "ctx_user": user_susp_id, "ctx_sess_hash": "7" * 64, "p_org": org_a_id, "p_user": user_susp_id, "p_session_id": sess_susp_id},
            # Teste 10 — Função de evento global (NULL org and NULL user as jyxia_app without authorized OIDC state)
            {"ctx_org": None, "ctx_user": None, "ctx_sess_hash": None, "p_org": None, "p_user": None, "p_session_id": None},
            # Teste 11 — Usuário ativo de outra organização (coherent GUCs for User B in Org B without User B's session token)
            {"ctx_org": org_b_id, "ctx_user": user_b_id, "ctx_sess_hash": None, "p_org": org_b_id, "p_user": user_b_id},
            {"ctx_org": org_b_id, "ctx_user": user_b_id, "ctx_sess_hash": "a" * 64, "p_org": org_b_id, "p_user": user_b_id},
            # JYXIA-AUD-010: Valid session + valid org + valid user, but FORGED security event_hash MUST fail SHA-256 verification!
            {"ctx_org": org_a_id, "ctx_user": user_a_id, "ctx_sess_hash": "a" * 64, "p_org": org_a_id, "p_user": user_a_id},
        ):
            with pytest.raises(SQLAlchemyError) as exc_def_s:
                _try_raw_security_definer(**bad_sec_kwargs)
            _assert_pg_sqlstate(exc_def_s.value, "P0001", f"security audit definer rejection: {bad_sec_kwargs}")
            app_db.rollback()

        # 7. Teste 1 — Sessão legítima: Runtime CAN append valid events via SECURITY DEFINER when authenticated session & active membership match
        apply_pg_rls_context(app_db, organization_id=org_a_id, user_id=user_a_id)
        apply_pg_identity_context(app_db, session_token_hash="a" * 64)
        appended = AuditEventRepository.append_event(
            app_db,
            TenantContext(
                organization_id=org_a_id,
                actor_user_id=user_a_id,
                session_token_hash="a" * 64,
            ),
            event_type="RUNTIME_SECURITY_DEFINER_OK",
            target_entity_type="organization",
            target_entity_id=org_a_id,
            payload_json={"via": "jyxia_append_audit_event"},
        )
        assert appended.sequence_number == 2
        sec_ev = SecurityAuditRepository.append_event(
            app_db,
            event_type="RUNTIME_SECURITY_LEDGER_OK",
            outcome=SecurityAuditOutcome.SUCCESS,
            reason_code="security_definer_verified",
            payload_json={"role": "jyxia_app"},
            organization_id=org_a_id,
            user_id=user_a_id,
            session_id=sess_a_id,
            session_token_hash="a" * 64,
        )
        assert sec_ev.sequence_number >= 1
        app_db.commit()

        # 8. JYXIA-AUD-002: Verify jyxia_app is DENIED OIDC state consumption, while jyxia_auth succeeds
        #    and jyxia_auth is DENIED all operational tables!
        with pytest.raises(SQLAlchemyError) as exc_app_consume:
            app_db.execute(
                text("SELECT public.jyxia_consume_oidc_auth_state(:h, :now)"),
                {"h": "1" * 64, "now": now_utc},
            )
        _assert_pg_sqlstate(exc_app_consume.value, "42501", "jyxia_app denied jyxia_consume_oidc_auth_state")
        app_db.rollback()

        auth_db = create_session_factory(auth_engine)()
        try:
            for op_tbl in ("document_cases", "documents", "document_versions", "audit_events", "human_reviews"):
                if str(auth_engine.url.username or "") == "jyxia_auth":
                    with pytest.raises(SQLAlchemyError) as exc_auth_op:
                        auth_db.execute(text(f"SELECT count(*) FROM {op_tbl}"))
                    _assert_pg_sqlstate(exc_auth_op.value, "42501", f"jyxia_auth denied {op_tbl}")
                    auth_db.rollback()

            consumed_state = IdentityAndSessionRepository.consume_oidc_auth_state_atomic(
                auth_db, state_hash="1" * 64, now=now_utc
            )
            assert consumed_state is not None
            assert consumed_state.state_hash == "1" * 64
            # Once consumed, direct SELECT by jyxia_auth sees 0 rows and replay returns None
            if str(auth_engine.url.username or "") == "jyxia_auth":
                assert auth_db.execute(text("SELECT count(*) FROM oidc_auth_states")).scalar() == 0
            assert (
                IdentityAndSessionRepository.consume_oidc_auth_state_atomic(
                    auth_db, state_hash="1" * 64, now=now_utc
                )
                is None
            )
            IdentityAndSessionRepository.finalize_oidc_auth_state(
                auth_db, state_hash="1" * 64, now=now_utc
            )
            auth_db.commit()
        finally:
            auth_db.close()

        # 9. Etapa 3.3.1: Verify document ingestion, version immutability trigger, RLS isolation,
        #    and concurrent idempotency on real PostgreSQL 16 as jyxia_app
        from concurrent.futures import ThreadPoolExecutor
        from pathlib import Path
        from app.core.constants import DocumentKind
        from app.services.institutional_service import (
            IdempotencyConflictError,
            InstitutionalService,
        )
        from app.services.storage import LocalControlledSyntheticStorage

        pg_storage_root = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "jyxia_pg16_ingest_test"
        pg_storage = LocalControlledSyntheticStorage(pg_storage_root, enabled=True, max_bytes=1024 * 1024)
        valid_pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"

        def _concurrent_ingest(worker_idx: int) -> tuple[str, str, bool]:
            w_db = app_factory()
            try:
                w_ctx = TenantContext(
                    organization_id=org_a_id,
                    actor_user_id=user_a_id,
                    session_token_hash="a" * 64,
                    source="authenticated_request",
                )
                res = InstitutionalService.ingest_case_document(
                    w_db,
                    w_ctx,
                    storage=pg_storage,
                    case_id=case_a_id,
                    content=valid_pdf,
                    mime_type="application/pdf",
                    original_filename=f"laudo-pg16-{worker_idx}.pdf",
                    document_kind=DocumentKind.LAUDO,
                    source_label="pg16_concurrent_ingest",
                    idempotency_key="pg16-concurrent-idem-001",
                )
                return res.document.id, res.version.id, res.idempotent_replay
            finally:
                w_db.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_concurrent_ingest, 1)
            f2 = pool.submit(_concurrent_ingest, 2)
            r1 = f1.result()
            r2 = f2.result()

        assert r1[0] == r2[0], "Concurrent uploads with same Idempotency-Key must resolve to single Document"
        assert r1[1] == r2[1], "Concurrent uploads with same Idempotency-Key must resolve to single DocumentVersion"
        assert {r1[2], r2[2]} == {False, True}

        # Reusing same Idempotency-Key with different PDF payload on PG16 MUST raise IdempotencyConflictError
        with pytest.raises(IdempotencyConflictError):
            InstitutionalService.ingest_case_document(
                app_db,
                TenantContext(
                    organization_id=org_a_id,
                    actor_user_id=user_a_id,
                    session_token_hash="a" * 64,
                    source="authenticated_request",
                ),
                storage=pg_storage,
                case_id=case_a_id,
                content=b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n%%EOF\n",
                mime_type="application/pdf",
                original_filename="laudo-conflict.pdf",
                document_kind=DocumentKind.LAUDO,
                source_label="pg16_concurrent_ingest",
                idempotency_key="pg16-concurrent-idem-001",
            )
        app_db.rollback()

        # PostgreSQL trigger trg_document_versions_immutable_core MUST block direct SQL mutation of sha256_hex / storage_key / DELETE
        apply_pg_rls_context(app_db, organization_id=org_a_id, user_id=user_a_id)
        apply_pg_identity_context(app_db, session_token_hash="a" * 64)
        with pytest.raises(SQLAlchemyError) as exc_ver_immut:
            app_db.execute(
                text("UPDATE document_versions SET sha256_hex = repeat('f', 64) WHERE id = :vid"),
                {"vid": r1[1]},
            )
        _assert_pg_sqlstate(exc_ver_immut.value, "P0001", "document_versions immutability trigger")
        app_db.rollback()

        # Tenant B (Org B session "b" * 64) CANNOT see or retrieve Tenant A's ingested document or version under PG16 RLS
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(app_db, organization_id=org_b_id, user_id=user_b_id)
        apply_pg_identity_context(app_db, session_token_hash="b" * 64)
        assert (
            app_db.execute(
                text("SELECT count(*) FROM documents WHERE id = :did"), {"did": r1[0]}
            ).scalar()
            == 0
        )
        assert (
            app_db.execute(
                text("SELECT count(*) FROM document_versions WHERE id = :vid"), {"vid": r1[1]}
            ).scalar()
            == 0
        )
        app_db.rollback()

        # Verify PG16 RLS on human_reviews: Org A can record & read its review; Org B cannot see or mutate it
        from app.core.constants import HumanReviewAction

        ctx_rls_a = TenantContext(
            organization_id=org_a_id,
            actor_user_id=user_a_id,
            session_token_hash="a" * 64,
        )
        rev_res = InstitutionalService.record_document_version_human_review(
            app_db,
            ctx_rls_a,
            document_id=r1[0],
            version_id=r1[1],
            action_type=HumanReviewAction.OBSERVED,
            justification="Conferencia administrativa PG16 RLS verificada.",
            enqueue_comparison=False,
        )
        assert rev_res.review.reviewer_user_id == user_a_id
        assert rev_res.review.organization_id == org_a_id

        clear_pg_rls_context(app_db)
        apply_pg_rls_context(app_db, organization_id=org_b_id, user_id=user_b_id)
        apply_pg_identity_context(app_db, session_token_hash="b" * 64)
        assert (
            app_db.execute(
                text("SELECT count(*) FROM human_reviews WHERE id = :rid"),
                {"rid": rev_res.review.id},
            ).scalar()
            == 0
        )
        app_db.rollback()

        # Verify jyxia_app can revoke its own authenticated session via revoke_session, after which SELECT returns 0 rows
        IdentityAndSessionRepository.revoke_session(
            app_db,
            session_id=sess_a_id,
            now=now_utc,
            reason="rls_self_revocation_test",
            session_token_hash="a" * 64,
        )
        app_db.commit()
        apply_pg_identity_context(app_db, session_token_hash="a" * 64)
        assert app_db.execute(text("SELECT count(*) FROM auth_sessions")).scalar() == 0
        app_db.rollback()
    finally:
        app_db.close()

    # Final chain integrity verification from owner connection
    verify_db = owner_factory()
    try:
        assert AuditEventRepository.verify_chain(verify_db, TenantContext(organization_id=org_a_id))
        assert SecurityAuditRepository.verify_chain(verify_db)
    finally:
        verify_db.close()


@pytest.mark.skipif(
    not os.environ.get("JYXIA_TEST_APP_DATABASE_URL", "").strip()
    or not os.environ.get("JYXIA_TEST_WORKER_DATABASE_URL", "").strip(),
    reason="PostgreSQL runtime roles jyxia_app and jyxia_worker required for PG16 worker tests.",
)
def test_postgresql_worker_role_privilege_isolation_skip_locked_and_lease_recovery(
    migrated_engine, app_engine, worker_engine
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path
    from app.core.config import Settings
    from app.core.constants import DocumentKind, ProcessingStatus
    from app.repositories.institutional import LeaseOwnershipError, ProcessingQueueRepository
    from app.services.institutional_service import InstitutionalService
    from app.services.processing_worker import ProcessingWorker
    from app.services.storage import LocalControlledSyntheticStorage

    owner_factory = create_session_factory(migrated_engine)
    app_factory = create_session_factory(app_engine)
    worker_factory = create_session_factory(worker_engine)

    # 1. Verify jyxia_worker PostgreSQL role flags are strictly least-privilege
    w_check = worker_factory()
    try:
        role_row = w_check.execute(
            text(
                "SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolcanlogin, rolinherit "
                "FROM pg_roles WHERE rolname = 'jyxia_worker'"
            )
        ).first()
        assert role_row is not None
        assert tuple(role_row) == (False, False, False, False, True, False)

        # Direct table access MUST be denied for jyxia_worker across sensitive and domain tables
        for tbl in (
            "organizations",
            "users",
            "auth_sessions",
            "external_identities",
            "oidc_auth_states",
            "document_cases",
            "documents",
            "document_versions",
            "processing_runs",
            "extracted_fields",
            "evidence_references",
            "human_reviews",
            "consistency_assessments",
            "consistency_axis_results",
            "consistency_axis_evidences",
            "audit_events",
            "security_auth_events",
        ):
            with pytest.raises(SQLAlchemyError) as exc_w_sel:
                w_check.execute(text(f"SELECT count(*) FROM {tbl}"))
            _assert_pg_sqlstate(exc_w_sel.value, "42501", f"jyxia_worker SELECT denied on {tbl}")
            w_check.rollback()

        with pytest.raises(SQLAlchemyError) as exc_w_del:
            w_check.execute(text("DELETE FROM processing_runs"))
        _assert_pg_sqlstate(exc_w_del.value, "42501", "jyxia_worker DELETE denied on processing_runs")
        w_check.rollback()
        with pytest.raises(SQLAlchemyError) as exc_w_ins:
            w_check.execute(
                text(
                    "INSERT INTO extracted_fields (id, organization_id, processing_run_id, document_version_id, field_key, status, abstained) "
                    "VALUES ('f1', 'o1', 'r1', 'v1', 'patient', 'extracted', false)"
                )
            )
        _assert_pg_sqlstate(exc_w_ins.value, "42501", "jyxia_worker INSERT denied on extracted_fields")
        w_check.rollback()
    finally:
        w_check.close()

    # 2. Verify jyxia_app CANNOT execute jyxia_worker_* SECURITY DEFINER functions (strict SQLSTATE 42501)
    app_check = app_factory()
    try:
        for worker_fn_name, worker_fn_sql in (
            (
                "jyxia_worker_begin_expired_reclaim",
                "SELECT * FROM public.jyxia_worker_begin_expired_reclaim()",
            ),
            (
                "jyxia_worker_claim_next_run",
                "SELECT * FROM public.jyxia_worker_claim_next_run("
                "'spoof-worker', repeat('a', 64), 30, 'verify_object_integrity')",
            ),
            (
                "jyxia_worker_prepare_completion_context",
                "SELECT * FROM public.jyxia_worker_prepare_completion_context("
                "'nonexistent', 'spoof-worker', repeat('a', 64))",
            ),
            (
                "jyxia_worker_complete_extraction_run",
                "SELECT public.jyxia_worker_complete_extraction_run("
                "'nonexistent', 'spoof-worker', repeat('a', 64), true, '{}', '[]', "
                "'aid', 1, 'processing_run.succeeded', '{}', repeat('0', 64), repeat('b', 64), now())",
            ),
            (
                "jyxia_worker_prepare_extraction_completion_context",
                "SELECT * FROM public.jyxia_worker_prepare_extraction_completion_context("
                "'nonexistent', 'spoof-worker', repeat('a', 64))",
            ),
            (
                "jyxia_worker_prepare_case_comparison_context",
                "SELECT public.jyxia_worker_prepare_case_comparison_context("
                "'nonexistent', 'spoof-worker', repeat('a', 64))",
            ),
            (
                "jyxia_worker_complete_comparison_run",
                "SELECT public.jyxia_worker_complete_comparison_run("
                "'nonexistent', 'spoof-worker', repeat('a', 64), 'pendente', '{}', '{}', '{}', "
                "'aid', 1, '{}', repeat('0', 64), repeat('b', 64), now())",
            ),
        ):
            with pytest.raises(SQLAlchemyError) as exc_app_wfn:
                app_check.execute(text(worker_fn_sql))
            _assert_pg_sqlstate(exc_app_wfn.value, "42501", f"jyxia_app EXECUTE denied on {worker_fn_name}")
            app_check.rollback()
    finally:
        app_check.close()

    # 3. Seed Org A & Org B actors, cases, and authenticated sessions
    owner_db = owner_factory()
    now_utc = datetime.now(timezone.utc)
    try:
        org_a = OrganizationRepository.create_organization(owner_db, slug="wrk-a", name="Worker Org A")
        org_b = OrganizationRepository.create_organization(owner_db, slug="wrk-b", name="Worker Org B")
        user_a = OrganizationRepository.create_user(
            owner_db, email="wrk.a@jyxia.local", display_name="Worker User A", mfa_enrolled=True
        )
        user_b = OrganizationRepository.create_user(
            owner_db, email="wrk.b@jyxia.local", display_name="Worker User B", mfa_enrolled=True
        )
        OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_a.id),
            user_id=user_a.id,
            role=OrganizationRole.ORG_ADMIN.value,
        )
        OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_b.id),
            user_id=user_b.id,
            role=OrganizationRole.ORG_ADMIN.value,
        )
        ext_a = IdentityAndSessionRepository.bind_external_identity(
            owner_db,
            user_id=user_a.id,
            issuer="https://idp.jyxia.local/realms/wrk",
            subject="sub-wrk-a",
            email_at_binding=user_a.email,
        )
        ext_b = IdentityAndSessionRepository.bind_external_identity(
            owner_db,
            user_id=user_b.id,
            issuer="https://idp.jyxia.local/realms/wrk",
            subject="sub-wrk-b",
            email_at_binding=user_b.email,
        )
        IdentityAndSessionRepository.create_auth_session(
            owner_db,
            user_id=user_a.id,
            external_identity_id=ext_a.id,
            active_organization_id=org_a.id,
            session_token_hash="1" * 64,
            csrf_token_hash="3" * 64,
            auth_method="oidc_pkce_mfa",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now_utc,
            oidc_auth_time=now_utc,
            idle_expires_at=now_utc + timedelta(minutes=30),
            absolute_expires_at=now_utc + timedelta(hours=8),
            now=now_utc,
        )
        IdentityAndSessionRepository.create_auth_session(
            owner_db,
            user_id=user_b.id,
            external_identity_id=ext_b.id,
            active_organization_id=org_b.id,
            session_token_hash="2" * 64,
            csrf_token_hash="4" * 64,
            auth_method="oidc_pkce_mfa",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now_utc,
            oidc_auth_time=now_utc,
            idle_expires_at=now_utc + timedelta(minutes=30),
            absolute_expires_at=now_utc + timedelta(hours=8),
            now=now_utc,
        )
        case_a = CaseAndDocumentRepository.create_case(
            owner_db,
            TenantContext(organization_id=org_a.id, actor_user_id=user_a.id),
            case_code="PG-WRK-A-01",
            external_reference=None,
            procedure_reference="PG16 worker test case A",
            declared_laterality=None,
            readiness_state=CaseReadinessState.PENDENTE.value,
        )
        case_b = CaseAndDocumentRepository.create_case(
            owner_db,
            TenantContext(organization_id=org_b.id, actor_user_id=user_b.id),
            case_code="PG-WRK-B-01",
            external_reference=None,
            procedure_reference="PG16 worker test case B",
            declared_laterality=None,
            readiness_state=CaseReadinessState.PENDENTE.value,
        )
        owner_db.commit()
        org_a_id, org_b_id = org_a.id, org_b.id
        user_a_id, user_b_id = user_a.id, user_b.id
        case_a_id, case_b_id = case_a.id, case_b.id
    finally:
        owner_db.close()

    pg_storage_root = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "jyxia_pg16_worker_test"
    pg_storage = LocalControlledSyntheticStorage(pg_storage_root, enabled=True, max_bytes=1024 * 1024)
    settings = Settings(env="test", storage_root=pg_storage_root.as_posix())
    ctx_a = TenantContext(
        organization_id=org_a_id,
        actor_user_id=user_a_id,
        session_token_hash="1" * 64,
        source="authenticated_request",
    )
    ctx_b = TenantContext(
        organization_id=org_b_id,
        actor_user_id=user_b_id,
        session_token_hash="2" * 64,
        source="authenticated_request",
    )

    def _build_valid_empty_pdf(label: str) -> bytes:
        note = label.encode("ascii", errors="ignore")
        return (
            b"%PDF-1.4\n% " + note + b"\n"
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
            b"2 0 obj\n<< /Type /Pages /Count 1 /Kids [3 0 R] >>\nendobj\n"
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>\nendobj\n"
            b"xref\n0 4\n0000000000 65535 f \n"
            b"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n140\n%%EOF\n"
        )

    run_ids_a: list[str] = []
    run_ids_b: list[str] = []
    app_db = app_factory()
    try:
        for i in range(3):
            pdf = _build_valid_empty_pdf(f"orgA-doc-{i}")
            ing = InstitutionalService.ingest_case_document(
                app_db,
                ctx_a,
                storage=pg_storage,
                case_id=case_a_id,
                content=pdf,
                mime_type="application/pdf",
                original_filename=f"org-a-{i}.pdf",
                document_kind=DocumentKind.LAUDO,
                source_label="pg16_worker_test",
            )
            assert ing.initial_processing_run is not None
            run_ids_a.append(ing.initial_processing_run.id)

            pdf_b = _build_valid_empty_pdf(f"orgB-doc-{i}")
            ing_b = InstitutionalService.ingest_case_document(
                app_db,
                ctx_b,
                storage=pg_storage,
                case_id=case_b_id,
                content=pdf_b,
                mime_type="application/pdf",
                original_filename=f"org-b-{i}.pdf",
                document_kind=DocumentKind.LAUDO,
                source_label="pg16_worker_test",
            )
            assert ing_b.initial_processing_run is not None
            run_ids_b.append(ing_b.initial_processing_run.id)
    finally:
        app_db.close()

    # 4. Concurrent FOR UPDATE SKIP LOCKED processing across two PG jyxia_worker consumers (6 integrity + 6 extract + 2 compare)
    w1 = ProcessingWorker(worker_factory, pg_storage, settings, worker_id="pg-worker-1")
    w2 = ProcessingWorker(worker_factory, pg_storage, settings, worker_id="pg-worker-2")
    with ThreadPoolExecutor(max_workers=2) as pool:
        fut1 = pool.submit(w1.process_one_cycle, max_jobs=12)
        fut2 = pool.submit(w2.process_one_cycle, max_jobs=12)
        s1 = fut1.result()
        s2 = fut2.result()

    assert s1.claimed + s2.claimed == 14
    assert s1.succeeded + s2.succeeded == 14
    assert s1.failed == 0 and s2.failed == 0
    assert s1.lease_lost == 0 and s2.lease_lost == 0

    app_verify = app_factory()
    try:
        runs_a, total_a = ProcessingQueueRepository.list_case_runs(
            app_verify, ctx_a, case_id=case_a_id, limit=20
        )
        assert total_a == 7
        integrity_runs_a = [r for r, _, _ in runs_a if r.step_type == "verify_object_integrity"]
        extract_runs_a = [r for r, _, _ in runs_a if r.step_type == "extract_pdf_text"]
        compare_runs_a = [r for r, _, _ in runs_a if r.step_type == "compare_consistency"]
        assert len(integrity_runs_a) == 3
        assert len(extract_runs_a) == 3
        assert len(compare_runs_a) == 1
        assert compare_runs_a[0].status == ProcessingStatus.SUCCEEDED.value
        assert compare_runs_a[0].readiness_state == "abstencao"
        assert compare_runs_a[0].result_json is not None
        assert compare_runs_a[0].result_json["clinical_approval"] is False
        assert compare_runs_a[0].result_json["administrative_only"] is True
        for run_row in integrity_runs_a:
            assert run_row.status == ProcessingStatus.SUCCEEDED.value
            assert run_row.attempt_count == 1
            assert run_row.readable is False
            assert run_row.readiness_state is None
            assert run_row.result_json is not None
            assert run_row.result_json["sha256_verified"] is True
            assert run_row.result_json["clinical_approval"] is False
            assert run_row.result_json["administrative_only"] is True
        for run_row in extract_runs_a:
            assert run_row.status == ProcessingStatus.SUCCEEDED.value
            assert run_row.attempt_count == 1
            assert run_row.readiness_state is None
            assert run_row.result_json is not None
            assert run_row.result_json["outcome"] == "abstained"
            assert run_row.result_json["clinical_approval"] is False
            assert run_row.result_json["administrative_only"] is True

        # FORCE RLS isolates Org A processing_runs from Org B session
        clear_pg_rls_context(app_verify)
        apply_pg_rls_context(app_verify, organization_id=org_b_id, user_id=user_b_id)
        apply_pg_identity_context(app_verify, session_token_hash="2" * 64)
        assert (
            app_verify.execute(
                text("SELECT count(*) FROM processing_runs WHERE organization_id = :oa"),
                {"oa": org_a_id},
            ).scalar()
            == 0
        )
        app_verify.rollback()
    finally:
        app_verify.close()

    # 5. Real PostgreSQL 16 lease expiry, stale-lease fencing, and automatic reclaim
    app_re = app_factory()
    try:
        # Enqueue one fresh upload for lease crash/reclaim test
        crash_ing = InstitutionalService.ingest_case_document(
            app_re,
            ctx_a,
            storage=pg_storage,
            case_id=case_a_id,
            content=_build_valid_empty_pdf("lease-recovery-test"),
            mime_type="application/pdf",
            original_filename="lease-recovery.pdf",
            document_kind=DocumentKind.LAUDO,
            source_label="pg16_lease_test",
        )
        assert crash_ing.initial_processing_run is not None
        crash_run_id = crash_ing.initial_processing_run.id
    finally:
        app_re.close()

    _raw_tok, tok_hash = ProcessingQueueRepository.generate_lease_proof()
    w_claim_sess = worker_factory()
    try:
        claimed_crash = ProcessingQueueRepository.claim_next_run(
            w_claim_sess,
            worker_id="pg-crashed-worker",
            lease_token_hash=tok_hash,
            lease_seconds=30,
        )
        assert claimed_crash is not None
        assert claimed_crash.run_id == crash_run_id
        assert claimed_crash.attempt_count == 1
    finally:
        w_claim_sess.close()

    # Force lease expiration via migration owner under explicit tenant RLS context
    owner_exp = owner_factory()
    try:
        apply_pg_rls_context(owner_exp, organization_id=org_a_id, user_id=user_a_id)
        owner_exp.execute(
            text("UPDATE processing_runs SET lease_expires_at = now() - interval '15 seconds' WHERE id = :rid"),
            {"rid": crash_run_id},
        )
        owner_exp.commit()
    finally:
        owner_exp.close()

    # Stale crashed worker CANNOT complete run after lease expiration
    w_stale_sess = worker_factory()
    try:
        with pytest.raises(LeaseOwnershipError):
            ProcessingQueueRepository.complete_run(
                w_stale_sess,
                run_id=crash_run_id,
                worker_id="pg-crashed-worker",
                lease_token_hash=tok_hash,
                result_json={"sha256_verified": True},
            )
    finally:
        w_stale_sess.close()

    # Healthy worker reclaims expired lease, completes verify_object_integrity (attempt 2),
    # chains extract_pdf_text atomically, and triggers barrier compare_consistency cleanly.
    recovery_worker = ProcessingWorker(
        worker_factory, pg_storage, settings, worker_id="pg-recovery-worker"
    )
    rec_stats = recovery_worker.process_one_cycle(max_jobs=5)
    assert rec_stats.reclaimed_leases == 1
    assert rec_stats.claimed == 3
    assert rec_stats.succeeded == 3

    owner_verify = owner_factory()
    try:
        assert AuditEventRepository.verify_chain(owner_verify, TenantContext(organization_id=org_a_id))
        assert AuditEventRepository.verify_chain(owner_verify, TenantContext(organization_id=org_b_id))
        assessments_a, assess_total_a = ProcessingQueueRepository.list_case_consistency_assessments(
            owner_verify, TenantContext(organization_id=org_a_id), case_id=case_a_id
        )
        assert assess_total_a == 2
        assert [a.assessment_sequence for a, _ in assessments_a] == [2, 1]
    finally:
        owner_verify.close()

    # 6. Etapa 3.3.5 Audit Hardening in Real PostgreSQL 16:
    #    - P1-01: human_reviews append-only immutability (REVOKE UPDATE/DELETE/TRUNCATE + BEFORE UPDATE/DELETE/TRUNCATE triggers)
    #    - P1-02: Real multi-session ThreadPoolExecutor concurrency & partial unique indexes on human_reviews
    #    - P1-03: Single-transaction review+enqueue atomicity and queued re-evaluation while worker is running
    from app.core.constants import HumanReviewAction
    from app.schemas.tenant import DocumentCaseCreateInput
    from app.services.consistency_engine import evaluate_case_consistency
    from app.services.institutional_service import HumanReviewStateConflictError
    from tests.backend.test_human_review_and_institutional_ui import _build_synthetic_selectable_pdf

    coh_pdf1 = _build_synthetic_selectable_pdf(
        [
            "Tipo: solicitacao",
            "Subfamilia: oftalmologia",
            "Origem: Ambulatorio Sintetico Alpha",
            "Paciente: Helena Sintetica Oliveira",
            "Nascimento: 1975-08-14",
            "Identificador: CPF-SYN-335-01",
            f"Emissao: {(utc_now().date() - timedelta(days=7)).isoformat()}",
            "Procedimento: Facoemulsificacao com implante de LIO",
            "Sistema: TUSS",
            "Codigo: 31309054",
            "Lateralidade: OD",
        ]
    )
    coh_pdf2 = _build_synthetic_selectable_pdf(
        [
            "Tipo: laudo",
            "Subfamilia: oftalmologia",
            "Origem: Centro Diagnostico Sintetico Alpha",
            "Paciente: Helena Sintetica Oliveira",
            "Nascimento: 1975-08-14",
            "Identificador: CPF-SYN-335-01",
            f"Emissao: {(utc_now().date() - timedelta(days=5)).isoformat()}",
            "Procedimento: Facoemulsificacao com implante de LIO",
            "Sistema: TUSS",
            "Codigo: 31309054",
            "Lateralidade: Olho Direito (OD)",
        ]
    )

    # Setup second active reviewer in Org A and create a coherent 2-document case in Org A
    owner_setup_hr = owner_factory()
    try:
        user_a2 = OrganizationRepository.create_user(
            owner_setup_hr,
            email="pg.rev2.a@jyxia.local",
            display_name="PG Reviewer 2 A",
            mfa_enrolled=True,
        )
        OrganizationRepository.assign_membership(
            owner_setup_hr,
            TenantContext(organization_id=org_a_id),
            user_id=user_a2.id,
            role=OrganizationRole.DOCUMENT_REVIEWER.value,
        )
        ext_a2 = IdentityAndSessionRepository.bind_external_identity(
            owner_setup_hr,
            user_id=user_a2.id,
            issuer="https://idp.jyxia.local/realms/wrk",
            subject="sub-wrk-a2",
            email_at_binding=user_a2.email,
        )
        IdentityAndSessionRepository.create_auth_session(
            owner_setup_hr,
            user_id=user_a2.id,
            external_identity_id=ext_a2.id,
            active_organization_id=org_a_id,
            session_token_hash="5" * 64,
            csrf_token_hash="6" * 64,
            auth_method="oidc_pkce_mfa",
            acr="urn:jyxia:loa:mfa",
            amr_json=["pwd", "otp"],
            mfa_verified_at=now_utc,
            oidc_auth_time=now_utc,
            idle_expires_at=now_utc + timedelta(minutes=30),
            absolute_expires_at=now_utc + timedelta(hours=8),
            now=now_utc,
        )
        owner_setup_hr.commit()
        user_a2_id = user_a2.id
    finally:
        owner_setup_hr.close()

    ctx_rev1 = TenantContext(
        organization_id=org_a_id,
        actor_user_id=user_a_id,
        session_token_hash="1" * 64,
        source="authenticated_request",
    )
    ctx_rev2 = TenantContext(
        organization_id=org_a_id,
        actor_user_id=user_a2_id,
        session_token_hash="5" * 64,
        source="authenticated_request",
    )

    app_hr_setup = app_factory()
    try:
        hr_case = InstitutionalService.create_case(
            app_hr_setup,
            ctx_rev1,
            DocumentCaseCreateInput(
                case_code="PG16-HR-COERENTE-335",
                procedure_reference="Facoemulsificacao com implante de LIO",
                declared_laterality="OD",
            ),
        )
        hr_ing1 = InstitutionalService.ingest_case_document(
            app_hr_setup,
            ctx_rev1,
            storage=pg_storage,
            case_id=hr_case.id,
            content=coh_pdf1,
            mime_type="application/pdf",
            original_filename="pg-solicitacao.pdf",
            document_kind=DocumentKind.PEDIDO,
            source_label="pg_pedido",
        )
        hr_ing2 = InstitutionalService.ingest_case_document(
            app_hr_setup,
            ctx_rev1,
            storage=pg_storage,
            case_id=hr_case.id,
            content=coh_pdf2,
            mime_type="application/pdf",
            original_filename="pg-biometria.pdf",
            document_kind=DocumentKind.LAUDO,
            source_label="pg_laudo",
        )
        hr_case_id = hr_case.id
        hr_doc1_id, hr_ver1_id = hr_ing1.document.id, hr_ing1.version.id
        hr_doc2_id, hr_ver2_id = hr_ing2.document.id, hr_ing2.version.id
    finally:
        app_hr_setup.close()

    # Worker processes integrity + extraction + initial compare_consistency (readiness_state == 'pendente')
    hr_worker = ProcessingWorker(worker_factory, pg_storage, settings, worker_id="pg-hr-worker")
    hr_worker.process_one_cycle(max_jobs=15)

    # 6A. P1-02 Concurrency Test 1: Two simultaneous identical review requests across independent PG sessions
    def _submit_identical_review() -> tuple[str, str, bool]:
        s = app_factory()
        try:
            res = InstitutionalService.record_document_version_human_review(
                s,
                ctx_rev1,
                document_id=hr_doc1_id,
                version_id=hr_ver1_id,
                action_type=HumanReviewAction.OBSERVED,
                justification="Conferencia concorrente identica no PostgreSQL 16.",
            )
            return ("ok", res.review.id, res.idempotent_replay)
        finally:
            s.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_id1 = pool.submit(_submit_identical_review)
        f_id2 = pool.submit(_submit_identical_review)
        r_id1 = f_id1.result()
        r_id2 = f_id2.result()

    assert r_id1[0] == "ok" and r_id2[0] == "ok"
    assert r_id1[1] == r_id2[1], "Both concurrent identical submissions must resolve to the exact same review_id"
    assert sorted([r_id1[2], r_id2[2]]) == [False, True], (
        "Exactly one submission must create (idempotent_replay=False) and the other must replay (idempotent_replay=True)"
    )
    created_review_id = r_id1[1]

    # 6B. P1-01 Immutability Verification in Real PostgreSQL 16 (jyxia_app, migration_owner, and jyxia_worker)
    app_immut = app_factory()
    try:
        # Forged Org A GUC without session proof MUST see 0 human_reviews rows
        clear_pg_rls_context(app_immut)
        apply_pg_rls_context(app_immut, organization_id=org_a_id, user_id=user_a_id)
        assert (
            app_immut.execute(
                text("SELECT count(*) FROM human_reviews WHERE document_version_id = :vid"),
                {"vid": hr_ver1_id},
            ).scalar()
            == 0
        )

        # SELECT works for jyxia_app when bound to valid Org A session ("1" * 64)
        apply_pg_rls_context(
            app_immut, organization_id=org_a_id, user_id=user_a_id, session_token_hash="1" * 64
        )
        count_ver1 = app_immut.execute(
            text("SELECT count(*) FROM human_reviews WHERE document_version_id = :vid"),
            {"vid": hr_ver1_id},
        ).scalar()
        assert count_ver1 == 1

        # Direct SQL UPDATE by jyxia_app MUST fail
        with pytest.raises(SQLAlchemyError) as exc_hr_u:
            app_immut.execute(
                text("UPDATE human_reviews SET justification = 'mutated by jyxia_app' WHERE id = :id"),
                {"id": created_review_id},
            )
        _assert_pg_sqlstate(exc_hr_u.value, "42501", "jyxia_app UPDATE human_reviews denied")
        app_immut.rollback()

        # Direct SQL DELETE by jyxia_app MUST fail
        apply_pg_rls_context(
            app_immut, organization_id=org_a_id, user_id=user_a_id, session_token_hash="1" * 64
        )
        with pytest.raises(SQLAlchemyError) as exc_hr_d:
            app_immut.execute(
                text("DELETE FROM human_reviews WHERE id = :id"),
                {"id": created_review_id},
            )
        _assert_pg_sqlstate(exc_hr_d.value, "42501", "jyxia_app DELETE human_reviews denied")
        app_immut.rollback()

        # Direct SQL TRUNCATE by jyxia_app MUST fail
        with pytest.raises(SQLAlchemyError) as exc_hr_t:
            app_immut.execute(text("TRUNCATE TABLE human_reviews"))
        _assert_pg_sqlstate(exc_hr_t.value, "42501", "jyxia_app TRUNCATE human_reviews denied")
        app_immut.rollback()
    finally:
        app_immut.close()

    # Direct SQL UPDATE, DELETE, and TRUNCATE by migration_owner MUST ALSO fail via triggers
    owner_immut = owner_factory()
    try:
        apply_pg_rls_context(owner_immut, organization_id=org_a_id, user_id=user_a_id)
        with pytest.raises(SQLAlchemyError, match="strictly append-only") as exc_own_u:
            owner_immut.execute(
                text("UPDATE human_reviews SET justification = 'mutated by owner' WHERE id = :id"),
                {"id": created_review_id},
            )
        _assert_pg_sqlstate(exc_own_u.value, "P0001", "owner UPDATE human_reviews trigger")
        owner_immut.rollback()

        apply_pg_rls_context(owner_immut, organization_id=org_a_id, user_id=user_a_id)
        with pytest.raises(SQLAlchemyError, match="strictly append-only") as exc_own_d:
            owner_immut.execute(
                text("DELETE FROM human_reviews WHERE id = :id"),
                {"id": created_review_id},
            )
        _assert_pg_sqlstate(exc_own_d.value, "P0001", "owner DELETE human_reviews trigger")
        owner_immut.rollback()

        with pytest.raises(SQLAlchemyError, match="strictly append-only") as exc_own_t:
            owner_immut.execute(text("TRUNCATE TABLE human_reviews"))
        _assert_pg_sqlstate(exc_own_t.value, "P0001", "owner TRUNCATE human_reviews trigger")
        owner_immut.rollback()
    finally:
        owner_immut.close()

    # jyxia_worker remains strictly denied direct access to human_reviews
    worker_immut = worker_factory()
    try:
        with pytest.raises(SQLAlchemyError) as exc_w_hr:
            worker_immut.execute(text("SELECT count(*) FROM human_reviews"))
        _assert_pg_sqlstate(exc_w_hr.value, "42501", "jyxia_worker SELECT human_reviews denied")
        worker_immut.rollback()
    finally:
        worker_immut.close()

    # 6C. P1-03 + P1-02: Claim Comparison Run #1 (so it is RUNNING with pre-Review-2 snapshot),
    #     then run two concurrent conflicting reviewers on Document 2 Version 1 while Run #1 is RUNNING!
    app_claim_check = app_factory()
    try:
        unclaimed_r1 = ProcessingQueueRepository.get_unclaimed_case_compare_run(
            app_claim_check, ctx_rev1, case_id=hr_case_id
        )
        assert unclaimed_r1 is not None
        comp_run1_id = unclaimed_r1.id
    finally:
        app_claim_check.close()

    _raw_hr_tok, hr_tok_hash = ProcessingQueueRepository.generate_lease_proof()
    w_hr_sess = worker_factory()
    try:
        claimed_comp1 = ProcessingQueueRepository.claim_next_run(
            w_hr_sess,
            worker_id="pg-hr-active-worker",
            lease_token_hash=hr_tok_hash,
            lease_seconds=60,
            step_type="compare_consistency",
        )
        assert claimed_comp1 is not None
        assert claimed_comp1.run_id == comp_run1_id

        snap_comp1, last_seq_comp1 = ProcessingQueueRepository.prepare_case_comparison_input(
            w_hr_sess,
            run_id=comp_run1_id,
            worker_id="pg-hr-active-worker",
            lease_token_hash=hr_tok_hash,
            engine_version="3.3.4.1",
            policy_version="2026.11-etapa-3.3.4",
            max_issue_date_spread_days=180,
        )
    finally:
        w_hr_sess.close()

    # While comp_run1_id is RUNNING in PostgreSQL, two DIFFERENT reviewers concurrently submit a review on Document 2 Version 1
    def _submit_reviewer_review(ctx_actor: TenantContext, just_text: str) -> tuple[str, str | None]:
        s = app_factory()
        try:
            res = InstitutionalService.record_document_version_human_review(
                s,
                ctx_actor,
                document_id=hr_doc2_id,
                version_id=hr_ver2_id,
                action_type=HumanReviewAction.OBSERVED,
                justification=just_text,
            )
            return ("created", res.comparison_processing_run.id if res.comparison_processing_run else None)
        except HumanReviewStateConflictError:
            return ("conflict_409", None)
        finally:
            s.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_c1 = pool.submit(
            _submit_reviewer_review,
            ctx_rev1,
            "Revisao concorrente do Revisor 1 na Versao 2 enquanto worker roda.",
        )
        f_c2 = pool.submit(
            _submit_reviewer_review,
            ctx_rev2,
            "Revisao concorrente do Revisor 2 na Versao 2 enquanto worker roda.",
        )
        res_c1 = f_c1.result()
        res_c2 = f_c2.result()

    outcomes = sorted([res_c1[0], res_c2[0]])
    assert outcomes == ["conflict_409", "created"], (
        f"Expected one created and one conflict_409 across concurrent reviewers, got {outcomes}"
    )
    queued_comp2_id = res_c1[1] if res_c1[0] == "created" else res_c2[1]
    assert queued_comp2_id is not None
    assert queued_comp2_id != comp_run1_id, (
        "A new queued compare_consistency run MUST be atomically created while comp_run1 is already running"
    )

    # Complete Run #1 (which had snapshot before Document 2 was reviewed -> readiness_state='pendente')
    w_hr_done1 = worker_factory()
    try:
        eval_comp1 = evaluate_case_consistency(snap_comp1)
        assert eval_comp1.human_review_completed is False
        ProcessingQueueRepository.complete_comparison_run(
            w_hr_done1,
            run_id=comp_run1_id,
            worker_id="pg-hr-active-worker",
            lease_token_hash=hr_tok_hash,
            evaluation=eval_comp1,
            assessment_sequence=last_seq_comp1 + 1,
        )
    finally:
        w_hr_done1.close()

    # Now worker claims and runs queued_comp2_id -> case transitions to CONFERIDA without re-extracting PDFs!
    hr_stats_after = hr_worker.process_one_cycle(max_jobs=5)
    assert hr_stats_after.claimed == 1
    assert hr_stats_after.succeeded == 1

    app_final_hr = app_factory()
    try:
        final_hr_case = CaseAndDocumentRepository.get_case(app_final_hr, ctx_rev1, hr_case_id)
        assert final_hr_case is not None
        assert final_hr_case.readiness_state == CaseReadinessState.CONFERIDA.value

        ver2_reviews = CaseAndDocumentRepository.list_human_reviews_by_version(
            app_final_hr, ctx_rev1, document_version_id=hr_ver2_id
        )
        assert len(ver2_reviews) == 1

        hr_assessments, hr_assess_total = ProcessingQueueRepository.list_case_consistency_assessments(
            app_final_hr, ctx_rev1, case_id=hr_case_id
        )
        assert hr_assess_total == 3
        assert hr_assessments[0][0].readiness_state == CaseReadinessState.CONFERIDA.value
        assert hr_assessments[0][0].human_review_completed is True

        # Confirm zero extra extract_pdf_text runs were created (still exactly 2 for the 2 documents)
        hr_runs, _ = ProcessingQueueRepository.list_case_runs(
            app_final_hr, ctx_rev1, case_id=hr_case_id, limit=50
        )
        assert len([r for r, _, _ in hr_runs if r.step_type == "extract_pdf_text"]) == 2
        assert AuditEventRepository.verify_chain(app_final_hr, ctx_rev1)
    finally:
        app_final_hr.close()


@pytest.mark.skipif(
    not os.environ.get("JYXIA_TEST_APP_DATABASE_URL", "").strip()
    or not os.environ.get("JYXIA_TEST_WORKER_DATABASE_URL", "").strip(),
    reason=(
        "PostgreSQL 16 runtime roles jyxia_app and jyxia_worker required for "
        "session-bound multi-tenant RLS regression suite (Tests A-L)."
    ),
)
def test_postgresql_session_bound_rls_tests_a_through_l(
    migrated_engine, app_engine, auth_engine, worker_engine, tmp_path
) -> None:
    """Permanent PostgreSQL 16 regression suite covering Tests A-L for migration 20261129_0011."""
    from pathlib import Path
    from urllib.parse import parse_qs, urlparse

    from app.core.constants import (
        DEFAULT_CONSISTENCY_ENGINE_NAME,
        AxisName,
        AxisStatus,
        DocumentKind,
        ExternalIdentityStatus,
        ExtractedFieldStatus,
        HumanReviewAction,
        OrganizationStatus,
        ProcessingStatus,
        ProcessingStepType,
        StorageDriver,
    )
    from app.core.oidc import StandardOidcProviderAdapter
    from app.core.session_crypto import hmac_token_digest
    from app.db.base import new_uuid
    from app.models.entities import (
        ConsistencyAssessment,
        ConsistencyAxisEvidence,
        ConsistencyAxisResult,
        EvidenceReference,
        ExtractedField,
        Organization,
        ProcessingRun,
    )
    from app.services.auth_service import (
        authenticate_session_cookie,
        complete_oidc_callback,
        logout_session,
        select_active_organization,
        start_oidc_login,
    )
    from app.services.institutional_service import InstitutionalService
    from app.services.processing_worker import ProcessingWorker
    from app.services.storage import LocalControlledSyntheticStorage
    from tests.backend.oidc_test_support import (
        MockOidcProviderState,
        _base_claims,
        _oidc_settings,
        _sign_id_token,
    )
    from tests.backend.test_human_review_and_institutional_ui import _build_synthetic_selectable_pdf

    owner_factory = create_session_factory(migrated_engine)
    app_factory = create_session_factory(app_engine)
    auth_factory = create_session_factory(auth_engine)
    worker_factory = create_session_factory(worker_engine)
    now_utc = datetime.now(timezone.utc)

    # Seed Org A, Org B, and Suspended Org with complete operational/audit/membership records
    owner_db = owner_factory()
    try:
        org_a = OrganizationRepository.create_organization(
            owner_db, slug="rls11-org-a", name="RLS 0011 Org A"
        )
        org_b = OrganizationRepository.create_organization(
            owner_db, slug="rls11-org-b", name="RLS 0011 Org B"
        )
        org_inactive = Organization(
            slug="rls11-org-susp",
            name="RLS 0011 Org Suspended",
            status=OrganizationStatus.SUSPENDED.value,
        )
        owner_db.add(org_inactive)
        owner_db.flush()

        user_a = OrganizationRepository.create_user(
            owner_db, email="rls11.a@jyxia.local", display_name="RLS11 Multi-Org A", mfa_enrolled=True
        )
        user_b = OrganizationRepository.create_user(
            owner_db, email="rls11.b@jyxia.local", display_name="RLS11 User B", mfa_enrolled=True
        )
        user_susp_mem = OrganizationRepository.create_user(
            owner_db, email="rls11.suspmem@jyxia.local", display_name="RLS11 Susp Membership", mfa_enrolled=True
        )
        user_inactive = OrganizationRepository.create_user(
            owner_db, email="rls11.inactive@jyxia.local", display_name="RLS11 Inactive User", mfa_enrolled=True
        )
        user_inactive.is_active = False
        user_susp_ext = OrganizationRepository.create_user(
            owner_db, email="rls11.suspext@jyxia.local", display_name="RLS11 Susp Identity", mfa_enrolled=True
        )

        # user_a is active in BOTH Org A and Org B (and suspended org) to verify active_organization_id boundary
        OrganizationRepository.assign_membership(
            owner_db, TenantContext(organization_id=org_a.id), user_id=user_a.id, role=OrganizationRole.ORG_ADMIN.value
        )
        OrganizationRepository.assign_membership(
            owner_db, TenantContext(organization_id=org_b.id), user_id=user_a.id, role=OrganizationRole.DOCUMENT_REVIEWER.value
        )
        OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_inactive.id),
            user_id=user_a.id,
            role=OrganizationRole.ORG_ADMIN.value,
        )
        OrganizationRepository.assign_membership(
            owner_db, TenantContext(organization_id=org_b.id), user_id=user_b.id, role=OrganizationRole.ORG_ADMIN.value
        )
        mem_susp = OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_a.id),
            user_id=user_susp_mem.id,
            role=OrganizationRole.DOCUMENT_REVIEWER.value,
        )
        mem_susp.status = MembershipStatus.SUSPENDED.value
        OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_a.id),
            user_id=user_inactive.id,
            role=OrganizationRole.DOCUMENT_REVIEWER.value,
        )
        OrganizationRepository.assign_membership(
            owner_db,
            TenantContext(organization_id=org_a.id),
            user_id=user_susp_ext.id,
            role=OrganizationRole.DOCUMENT_REVIEWER.value,
        )

        issuer = "https://idp.jyxia.local/realms/rls11"
        ext_a = IdentityAndSessionRepository.bind_external_identity(
            owner_db, user_id=user_a.id, issuer=issuer, subject="sub-rls11-a", email_at_binding=user_a.email
        )
        ext_b = IdentityAndSessionRepository.bind_external_identity(
            owner_db, user_id=user_b.id, issuer=issuer, subject="sub-rls11-b", email_at_binding=user_b.email
        )
        ext_susp_mem = IdentityAndSessionRepository.bind_external_identity(
            owner_db,
            user_id=user_susp_mem.id,
            issuer=issuer,
            subject="sub-rls11-suspmem",
            email_at_binding=user_susp_mem.email,
        )
        ext_inactive = IdentityAndSessionRepository.bind_external_identity(
            owner_db,
            user_id=user_inactive.id,
            issuer=issuer,
            subject="sub-rls11-inactive",
            email_at_binding=user_inactive.email,
        )
        ext_susp_id = IdentityAndSessionRepository.bind_external_identity(
            owner_db,
            user_id=user_susp_ext.id,
            issuer=issuer,
            subject="sub-rls11-suspext",
            email_at_binding=user_susp_ext.email,
            status=ExternalIdentityStatus.SUSPENDED.value,
        )

        # Deterministic 64-hex session hashes for every test scenario
        h_a_valid = "a1" * 32
        h_b_valid = "b1" * 32
        h_a_no_org = "a2" * 32
        h_a_revoked = "a3" * 32
        h_a_idle_exp = "a4" * 32
        h_a_abs_exp = "a5" * 32
        h_susp_mem = "a6" * 32
        h_inactive_user = "a7" * 32
        h_susp_ext = "a8" * 32
        h_inactive_org = "a9" * 32

        def _seed_session(
            *,
            uid: str,
            eid: str,
            org_id: str | None,
            s_hash: str,
            c_hash: str,
            idle_exp: datetime,
            abs_exp: datetime,
            revoked_reason: str | None = None,
        ) -> str:
            s_row = IdentityAndSessionRepository.create_auth_session(
                owner_db,
                user_id=uid,
                external_identity_id=eid,
                active_organization_id=org_id,
                session_token_hash=s_hash,
                csrf_token_hash=c_hash,
                auth_method="oidc_pkce_mfa",
                acr="urn:jyxia:loa:mfa",
                amr_json=["pwd", "otp"],
                mfa_verified_at=now_utc,
                oidc_auth_time=now_utc,
                idle_expires_at=idle_exp,
                absolute_expires_at=abs_exp,
                now=now_utc - timedelta(hours=2),
            )
            if revoked_reason is not None:
                IdentityAndSessionRepository.revoke_session(
                    owner_db, session_id=s_row.id, now=now_utc, reason=revoked_reason
                )
            return s_row.id

        sess_a_id = _seed_session(
            uid=user_a.id,
            eid=ext_a.id,
            org_id=org_a.id,
            s_hash=h_a_valid,
            c_hash="c1" * 32,
            idle_exp=now_utc + timedelta(minutes=30),
            abs_exp=now_utc + timedelta(hours=8),
        )
        _seed_session(
            uid=user_b.id,
            eid=ext_b.id,
            org_id=org_b.id,
            s_hash=h_b_valid,
            c_hash="c2" * 32,
            idle_exp=now_utc + timedelta(minutes=30),
            abs_exp=now_utc + timedelta(hours=8),
        )
        _seed_session(
            uid=user_a.id,
            eid=ext_a.id,
            org_id=None,
            s_hash=h_a_no_org,
            c_hash="c3" * 32,
            idle_exp=now_utc + timedelta(minutes=30),
            abs_exp=now_utc + timedelta(hours=8),
        )
        _seed_session(
            uid=user_a.id,
            eid=ext_a.id,
            org_id=org_a.id,
            s_hash=h_a_revoked,
            c_hash="c4" * 32,
            idle_exp=now_utc + timedelta(minutes=30),
            abs_exp=now_utc + timedelta(hours=8),
            revoked_reason="explicit_logout",
        )
        _seed_session(
            uid=user_a.id,
            eid=ext_a.id,
            org_id=org_a.id,
            s_hash=h_a_idle_exp,
            c_hash="c5" * 32,
            idle_exp=now_utc - timedelta(seconds=30),
            abs_exp=now_utc + timedelta(hours=4),
        )
        _seed_session(
            uid=user_a.id,
            eid=ext_a.id,
            org_id=org_a.id,
            s_hash=h_a_abs_exp,
            c_hash="c6" * 32,
            idle_exp=now_utc + timedelta(minutes=30),
            abs_exp=now_utc - timedelta(seconds=30),
        )
        _seed_session(
            uid=user_susp_mem.id,
            eid=ext_susp_mem.id,
            org_id=org_a.id,
            s_hash=h_susp_mem,
            c_hash="c7" * 32,
            idle_exp=now_utc + timedelta(minutes=30),
            abs_exp=now_utc + timedelta(hours=8),
        )
        _seed_session(
            uid=user_inactive.id,
            eid=ext_inactive.id,
            org_id=org_a.id,
            s_hash=h_inactive_user,
            c_hash="c8" * 32,
            idle_exp=now_utc + timedelta(minutes=30),
            abs_exp=now_utc + timedelta(hours=8),
        )
        _seed_session(
            uid=user_susp_ext.id,
            eid=ext_susp_id.id,
            org_id=org_a.id,
            s_hash=h_susp_ext,
            c_hash="c9" * 32,
            idle_exp=now_utc + timedelta(minutes=30),
            abs_exp=now_utc + timedelta(hours=8),
        )
        _seed_session(
            uid=user_a.id,
            eid=ext_a.id,
            org_id=org_inactive.id,
            s_hash=h_inactive_org,
            c_hash="ca" * 32,
            idle_exp=now_utc + timedelta(minutes=30),
            abs_exp=now_utc + timedelta(hours=8),
        )

        # Populate full operational + consistency + audit rows for BOTH Org A and Org B
        seeded_ids: dict[str, dict[str, str]] = {}
        for tag, target_org_id, actor_uid in (
            ("a", org_a.id, user_a.id),
            ("b", org_b.id, user_b.id),
        ):
            t_ctx = TenantContext(organization_id=target_org_id, actor_user_id=actor_uid)
            case = CaseAndDocumentRepository.create_case(
                owner_db,
                t_ctx,
                case_code=f"RLS11-{tag.upper()}-01",
                external_reference=None,
                procedure_reference=f"Procedimento {tag.upper()}",
                declared_laterality="OD",
                readiness_state=CaseReadinessState.PENDENTE.value,
            )
            doc = CaseAndDocumentRepository.create_document(
                owner_db,
                t_ctx,
                case_id=case.id,
                document_kind=DocumentKind.LAUDO.value,
                document_subfamily=None,
                source_label=f"seed_{tag}",
                quarantined=False,
                quarantine_reason=None,
            )
            ver = CaseAndDocumentRepository.create_document_version(
                owner_db,
                t_ctx,
                document_id=doc.id,
                version_number=1,
                sha256_hex=(f"{tag}1" * 32),
                mime_type="application/pdf",
                byte_size=512,
                storage_driver=StorageDriver.LOCAL_CONTROLLED_SYNTHETIC.value,
                storage_key=f"orgs/{target_org_id}/seed-{tag}-{new_uuid()[:8]}.pdf",
                page_count=1,
                original_filename=f"seed-{tag}.pdf",
            )
            run = ProcessingRun(
                organization_id=target_org_id,
                document_version_id=ver.id,
                case_id=case.id,
                step_type=ProcessingStepType.COMPARE_CONSISTENCY.value,
                policy_version="policy.v1",
                extractor_version="ext.v1",
                status=ProcessingStatus.SUCCEEDED.value,
                attempt_count=1,
                max_attempts=3,
                available_at=now_utc,
                readable=True,
                started_at=now_utc,
                finished_at=now_utc,
            )
            owner_db.add(run)
            owner_db.flush()

            field = ExtractedField(
                organization_id=target_org_id,
                processing_run_id=run.id,
                document_version_id=ver.id,
                field_key="laterality",
                raw_value="OD",
                normalized_value="OD",
                status=ExtractedFieldStatus.EXTRACTED.value,
                abstained=False,
            )
            owner_db.add(field)
            owner_db.flush()

            ev_ref = EvidenceReference(
                organization_id=target_org_id,
                extracted_field_id=field.id,
                document_version_id=ver.id,
                page_number=1,
                bbox_x=0.1,
                bbox_y=0.1,
                bbox_w=0.2,
                bbox_h=0.05,
                quote_excerpt="Lateralidade: OD",
                extraction_method="pdfminer_selectable",
            )
            owner_db.add(ev_ref)
            owner_db.flush()

            assess = ConsistencyAssessment(
                organization_id=target_org_id,
                case_id=case.id,
                processing_run_id=run.id,
                assessment_sequence=1,
                engine_name=DEFAULT_CONSISTENCY_ENGINE_NAME,
                engine_version="cons.v1",
                policy_version="policy.v1",
                input_fingerprint_sha256=(f"{tag}2" * 32),
                automated_axes_outcome="all_ok",
                readiness_state=CaseReadinessState.PENDENTE.value,
                human_review_completed=False,
                human_review_required=True,
                administrative_only=True,
                clinical_approval=False,
                compared_documents_count=1,
                compared_snapshot_json=[{"version_id": ver.id}],
                extraction_run_ids_json=[run.id],
                limitations_json=[],
                summary_json={"status": "ok"},
            )
            owner_db.add(assess)
            owner_db.flush()

            ax_res = ConsistencyAxisResult(
                organization_id=target_org_id,
                case_id=case.id,
                assessment_id=assess.id,
                axis_name=AxisName.LATERALIDADE.value,
                status=AxisStatus.OK.value,
                rule_code="LATERALITY_MATCH",
                justification="Coerencia sintetica verificada.",
                fields_used_json=["laterality"],
                compared_document_ids_json=[doc.id],
                compared_version_ids_json=[ver.id],
                evidence_reference_ids_json=[ev_ref.id],
                comparison_items_json=[],
                limitations_json=[],
                engine_version="cons.v1",
                administrative_only=True,
                clinical_approval=False,
            )
            owner_db.add(ax_res)
            owner_db.flush()

            ax_ev = ConsistencyAxisEvidence(
                organization_id=target_org_id,
                assessment_id=assess.id,
                axis_result_id=ax_res.id,
                document_version_id=ver.id,
                extracted_field_id=field.id,
                evidence_reference_id=ev_ref.id,
            )
            owner_db.add(ax_ev)
            owner_db.flush()

            review = CaseAndDocumentRepository.create_human_review(
                owner_db,
                t_ctx,
                document_version_id=ver.id,
                reviewer_user_id=actor_uid,
                action_type=HumanReviewAction.OBSERVED.value,
                field_key=None,
                original_value=None,
                revised_value=None,
                justification="Revisao administrativa sintetica.",
                evidence_reference_id=None,
                policy_version="policy.v1",
            )

            AuditEventRepository.append_event(
                owner_db,
                t_ctx,
                event_type=f"RLS11_SEED_{tag.upper()}",
                target_entity_type="document_case",
                target_entity_id=case.id,
                payload_json={"seed": tag},
            )
            SecurityAuditRepository.append_event(
                owner_db,
                event_type=f"RLS11_SEC_SEED_{tag.upper()}",
                outcome=SecurityAuditOutcome.SUCCESS,
                reason_code="seed_event",
                payload_json={"seed": tag},
                user_id=actor_uid,
                organization_id=target_org_id,
            )

            seeded_ids[tag] = {
                "org_id": target_org_id,
                "user_id": actor_uid,
                "case_id": case.id,
                "doc_id": doc.id,
                "ver_id": ver.id,
                "run_id": run.id,
                "field_id": field.id,
                "ev_id": ev_ref.id,
                "assess_id": assess.id,
                "ax_res_id": ax_res.id,
                "ax_ev_id": ax_ev.id,
                "review_id": review.id,
            }

        # Also seed a case in suspended org so we can prove suspended org fails closed
        ctx_inact = TenantContext(organization_id=org_inactive.id, actor_user_id=user_a.id)
        CaseAndDocumentRepository.create_case(
            owner_db,
            ctx_inact,
            case_code="RLS11-SUSP-ORG-01",
            external_reference=None,
            procedure_reference="Susp Org",
            declared_laterality=None,
            readiness_state=CaseReadinessState.PENDENTE.value,
        )

        owner_db.commit()
        org_a_id, org_b_id, org_inact_id = org_a.id, org_b.id, org_inactive.id
        user_a_id, user_b_id = user_a.id, user_b.id
        user_susp_mem_id, user_inact_id, user_susp_ext_id = (
            user_susp_mem.id,
            user_inactive.id,
            user_susp_ext.id,
        )
    finally:
        owner_db.close()

    all_tenant_tables = (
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
    )

    app_db = app_factory()
    try:
        # ------------------------------------------------------------------
        # TEST A — No session and no GUC -> 0 rows and write blocked
        # ------------------------------------------------------------------
        clear_pg_rls_context(app_db)
        for tbl in (*all_tenant_tables, "organization_memberships"):
            assert app_db.execute(text(f"SELECT count(*) FROM {tbl}")).scalar() == 0
        with pytest.raises(SQLAlchemyError) as exc_a:
            app_db.execute(
                text(
                    "INSERT INTO document_cases "
                    "(id, organization_id, case_code, readiness_state, administrative_only, clinical_approval, created_at, updated_at) "
                    "VALUES (:id, :oid, 'TEST-A-FAIL', 'pendente', TRUE, FALSE, now(), now())"
                ),
                {"id": new_uuid(), "oid": org_a_id},
            )
        _assert_pg_sqlstate(exc_a.value, "42501", "Test A sessionless INSERT")
        app_db.rollback()

        # ------------------------------------------------------------------
        # TEST B — No session, forged GUC for Org A -> 0 rows everywhere
        # ------------------------------------------------------------------
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(app_db, organization_id=org_a_id, user_id=user_a_id)
        for tbl in (*all_tenant_tables, "organization_memberships"):
            assert (
                app_db.execute(text(f"SELECT count(*) FROM {tbl}")).scalar() == 0
            ), f"Test B failed: forged Org A GUC without session exposed {tbl}"
        app_db.rollback()

        # ------------------------------------------------------------------
        # TEST C — No session, forged GUC for Org B -> 0 rows everywhere
        # ------------------------------------------------------------------
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(app_db, organization_id=org_b_id, user_id=user_b_id)
        for tbl in (*all_tenant_tables, "organization_memberships"):
            assert (
                app_db.execute(text(f"SELECT count(*) FROM {tbl}")).scalar() == 0
            ), f"Test C failed: forged Org B GUC without session exposed {tbl}"
        app_db.rollback()

        # ------------------------------------------------------------------
        # TEST D — Forged GUC for Org A querying Org B -> 0 rows
        # ------------------------------------------------------------------
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(app_db, organization_id=org_a_id, user_id=user_a_id)
        for tbl in (*all_tenant_tables, "organization_memberships"):
            assert (
                app_db.execute(
                    text(f"SELECT count(*) FROM {tbl} WHERE organization_id = :ob"),
                    {"ob": org_b_id},
                ).scalar()
                == 0
            ), f"Test D failed: Org B row exposed in {tbl}"
        app_db.rollback()

        # ------------------------------------------------------------------
        # TEST E — Valid Org A session (even for multi-org user_a!) + manual GUC switched to Org B -> 0 Org B rows
        # ------------------------------------------------------------------
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(
            app_db, organization_id=org_b_id, user_id=user_a_id, session_token_hash=h_a_valid
        )
        for tbl in all_tenant_tables:
            assert (
                app_db.execute(text(f"SELECT count(*) FROM {tbl}")).scalar() == 0
            ), f"Test E failed: Org A session with manual Org B GUC exposed {tbl}"
        assert (
            app_db.execute(
                text("SELECT count(*) FROM organization_memberships WHERE user_id = :ub"),
                {"ub": user_b_id},
            ).scalar()
            == 0
        )
        app_db.rollback()

        # ------------------------------------------------------------------
        # TEST F — Valid Org A session + GUC Org A -> legitimate Org A reads succeed, zero Org B rows
        # ------------------------------------------------------------------
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(
            app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash=h_a_valid
        )
        for tbl in all_tenant_tables:
            cnt_a = app_db.execute(
                text(f"SELECT count(*) FROM {tbl} WHERE organization_id = :oa"), {"oa": org_a_id}
            ).scalar()
            cnt_b = app_db.execute(
                text(f"SELECT count(*) FROM {tbl} WHERE organization_id = :ob"), {"ob": org_b_id}
            ).scalar()
            assert cnt_a >= 1, f"Test F failed: legitimate Org A read returned 0 on {tbl}"
            assert cnt_b == 0, f"Test F failed: Org B row leaked into Org A read on {tbl}"
        app_db.rollback()

        # ------------------------------------------------------------------
        # TEST G — Cross-tenant & sessionless INSERT and UPDATE across ALL DML-granted operational tables
        # ------------------------------------------------------------------
        def _dml_probes_for(target_tag: str) -> list[tuple[str, str, dict[str, object], str | None, dict[str, object] | None]]:
            s = seeded_ids[target_tag]
            oid = s["org_id"]
            uid = s["user_id"]
            return [
                (
                    "document_cases",
                    "INSERT INTO document_cases "
                    "(id, organization_id, case_code, readiness_state, administrative_only, clinical_approval, created_at, updated_at) "
                    "VALUES (:id, :oid, :code, 'pendente', TRUE, FALSE, now(), now())",
                    {"id": new_uuid(), "oid": oid, "code": f"DML-{new_uuid()[:8]}"},
                    "UPDATE document_cases SET procedure_reference = 'dml-upd' WHERE id = :rid",
                    {"rid": s["case_id"]},
                ),
                (
                    "documents",
                    "INSERT INTO documents "
                    "(id, organization_id, case_id, document_kind, source_label, quarantined, created_at, updated_at) "
                    "VALUES (:id, :oid, :cid, 'laudo', 'dml_probe', FALSE, now(), now())",
                    {"id": new_uuid(), "oid": oid, "cid": s["case_id"]},
                    "UPDATE documents SET source_label = 'dml-upd' WHERE id = :rid",
                    {"rid": s["doc_id"]},
                ),
                (
                    "document_versions",
                    "INSERT INTO document_versions "
                    "(id, organization_id, document_id, version_number, sha256_hex, mime_type, byte_size, storage_driver, storage_key, is_current, created_at) "
                    "VALUES (:id, :oid, :did, 99, repeat('e', 64), 'application/pdf', 128, 'local_controlled_synthetic', :skey, FALSE, now())",
                    {"id": new_uuid(), "oid": oid, "did": s["doc_id"], "skey": f"orgs/{oid}/dml-{new_uuid()[:8]}.pdf"},
                    "UPDATE document_versions SET is_current = TRUE WHERE id = :rid",
                    {"rid": s["ver_id"]},
                ),
                (
                    "processing_runs",
                    "INSERT INTO processing_runs "
                    "(id, organization_id, document_version_id, case_id, step_type, policy_version, extractor_version, status, attempt_count, max_attempts, available_at, readable, created_at, updated_at) "
                    "VALUES (:id, :oid, :vid, :cid, 'verify_object_integrity', 'p.v1', 'e.v1', 'queued', 0, 3, now(), FALSE, now(), now())",
                    {"id": new_uuid(), "oid": oid, "vid": s["ver_id"], "cid": s["case_id"]},
                    "UPDATE processing_runs SET readable = TRUE WHERE id = :rid",
                    {"rid": s["run_id"]},
                ),
                (
                    "extracted_fields",
                    "INSERT INTO extracted_fields "
                    "(id, organization_id, processing_run_id, document_version_id, field_key, raw_value, normalized_value, status, abstained, created_at) "
                    "VALUES (:id, :oid, :prid, :vid, :fkey, 'v', 'v', 'extracted', FALSE, now())",
                    {"id": new_uuid(), "oid": oid, "prid": s["run_id"], "vid": s["ver_id"], "fkey": f"k_{new_uuid()[:8]}"},
                    "UPDATE extracted_fields SET normalized_value = 'OE' WHERE id = :rid",
                    {"rid": s["field_id"]},
                ),
                (
                    "evidence_references",
                    "INSERT INTO evidence_references "
                    "(id, organization_id, extracted_field_id, document_version_id, page_number, bbox_x, bbox_y, bbox_w, bbox_h, quote_excerpt, extraction_method, created_at) "
                    "VALUES (:id, :oid, :efid, :vid, 1, 0.1, 0.1, 0.1, 0.1, 'probe', 'pdfminer_selectable', now())",
                    {"id": new_uuid(), "oid": oid, "efid": s["field_id"], "vid": s["ver_id"]},
                    "UPDATE evidence_references SET quote_excerpt = 'dml-upd' WHERE id = :rid",
                    {"rid": s["ev_id"]},
                ),
                (
                    "human_reviews",
                    "INSERT INTO human_reviews "
                    "(id, organization_id, document_version_id, reviewer_user_id, action_type, justification, policy_version, created_at) "
                    "VALUES (:id, :oid, :vid, :uid, 'abstention_review', 'dml probe review', 'policy.v1', now())",
                    {"id": new_uuid(), "oid": oid, "vid": s["ver_id"], "uid": uid},
                    None,
                    None,
                ),
            ]

        # G1: No session + GUC Org B -> INSERT raises 42501, UPDATE affects 0 rows
        # G2: Valid Org A session + GUC Org B -> INSERT raises 42501, UPDATE affects 0 rows
        for mode_label, sess_hash_opt in (("G1_sessionless", None), ("G2_sessA_gucB", h_a_valid)):
            for tbl_name, ins_sql, ins_params, upd_sql, upd_params in _dml_probes_for("b"):
                clear_pg_rls_context(app_db)
                apply_pg_rls_context(
                    app_db,
                    organization_id=org_b_id,
                    user_id=user_b_id if sess_hash_opt is None else user_a_id,
                    session_token_hash=sess_hash_opt,
                )
                with pytest.raises(SQLAlchemyError) as exc_ins:
                    app_db.execute(text(ins_sql), ins_params)
                _assert_pg_sqlstate(exc_ins.value, "42501", f"{mode_label} INSERT on {tbl_name}")
                app_db.rollback()

                if upd_sql is not None and upd_params is not None:
                    clear_pg_rls_context(app_db)
                    apply_pg_rls_context(
                        app_db,
                        organization_id=org_b_id,
                        user_id=user_b_id if sess_hash_opt is None else user_a_id,
                        session_token_hash=sess_hash_opt,
                    )
                    res_upd = app_db.execute(text(upd_sql), upd_params)
                    assert res_upd.rowcount == 0, f"{mode_label} UPDATE on {tbl_name} affected {res_upd.rowcount} rows"
                    app_db.rollback()

        # G3: Valid Org A session + GUC Org A -> legitimate Org A INSERT/UPDATE succeed (then rolled back)
        for tbl_name, ins_sql, ins_params, upd_sql, upd_params in _dml_probes_for("a"):
            clear_pg_rls_context(app_db)
            apply_pg_rls_context(
                app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash=h_a_valid
            )
            app_db.execute(text(ins_sql), ins_params)
            if upd_sql is not None and upd_params is not None:
                res_upd_ok = app_db.execute(text(upd_sql), upd_params)
                assert res_upd_ok.rowcount == 1, f"G3 legitimate Org A UPDATE failed on {tbl_name}"
            app_db.rollback()

        # ------------------------------------------------------------------
        # TEST H — Forged app.current_user_id -> denied; legitimate self-membership works without active org
        # ------------------------------------------------------------------
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(app_db, organization_id=None, user_id=user_b_id)
        assert app_db.execute(text("SELECT count(*) FROM organization_memberships")).scalar() == 0
        assert app_db.execute(text("SELECT count(*) FROM auth_sessions")).scalar() == 0
        assert app_db.execute(text("SELECT count(*) FROM external_identities")).scalar() == 0
        app_db.rollback()

        # Valid User A session with forged app.current_user_id = User B -> User B rows remain 0
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(
            app_db, organization_id=org_a_id, user_id=user_b_id, session_token_hash=h_a_valid
        )
        assert (
            app_db.execute(
                text("SELECT count(*) FROM organization_memberships WHERE user_id = :ub"),
                {"ub": user_b_id},
            ).scalar()
            == 0
        )
        assert (
            app_db.execute(
                text("SELECT count(*) FROM auth_sessions WHERE user_id = :ub"),
                {"ub": user_b_id},
            ).scalar()
            == 0
        )
        assert (
            app_db.execute(
                text("SELECT count(*) FROM external_identities WHERE user_id = :ub"),
                {"ub": user_b_id},
            ).scalar()
            == 0
        )
        app_db.rollback()

        # Multi-org user with active_organization_id = NULL CAN list own memberships, NOT other users or operational data
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(
            app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash=h_a_no_org
        )
        own_mems = app_db.execute(
            text("SELECT organization_id FROM organization_memberships WHERE user_id = :ua"),
            {"ua": user_a_id},
        ).scalars().all()
        assert {org_a_id, org_b_id}.issubset(set(own_mems))
        assert (
            app_db.execute(
                text("SELECT count(*) FROM organization_memberships WHERE user_id = :ub"),
                {"ub": user_b_id},
            ).scalar()
            == 0
        )
        assert app_db.execute(text("SELECT count(*) FROM document_cases")).scalar() == 0
        app_db.rollback()

        # ------------------------------------------------------------------
        # TEST I — Every invalid session / membership / user / identity / organization state returns 0 rows
        # ------------------------------------------------------------------
        for label, target_oid, target_uid, bad_hash in (
            ("revoked_logout", org_a_id, user_a_id, h_a_revoked),
            ("idle_expired", org_a_id, user_a_id, h_a_idle_exp),
            ("absolute_expired", org_a_id, user_a_id, h_a_abs_exp),
            ("no_active_org", org_a_id, user_a_id, h_a_no_org),
            ("suspended_membership", org_a_id, user_susp_mem_id, h_susp_mem),
            ("inactive_user", org_a_id, user_inact_id, h_inactive_user),
            ("suspended_external_identity", org_a_id, user_susp_ext_id, h_susp_ext),
            ("suspended_organization", org_inact_id, user_a_id, h_inactive_org),
        ):
            clear_pg_rls_context(app_db)
            apply_pg_rls_context(
                app_db,
                organization_id=target_oid,
                user_id=target_uid,
                session_token_hash=bad_hash,
            )
            assert (
                app_db.execute(text("SELECT count(*) FROM document_cases")).scalar() == 0
            ), f"Test I ({label}) unexpectedly exposed document_cases"
            assert (
                app_db.execute(text("SELECT count(*) FROM audit_events")).scalar() == 0
            ), f"Test I ({label}) unexpectedly exposed audit_events"
            if label in ("revoked_logout", "idle_expired", "absolute_expired", "inactive_user", "suspended_external_identity"):
                assert (
                    app_db.execute(text("SELECT count(*) FROM organization_memberships")).scalar() == 0
                ), f"Test I ({label}) unexpectedly exposed organization_memberships"
            app_db.rollback()

        # ------------------------------------------------------------------
        # TEST J — Audit read/write protection, FORCE RLS on security_auth_events, and hash-chain integrity
        # ------------------------------------------------------------------
        clear_pg_rls_context(app_db)
        apply_pg_rls_context(
            app_db, organization_id=org_b_id, user_id=user_a_id, session_token_hash=h_a_valid
        )
        assert app_db.execute(text("SELECT count(*) FROM audit_events")).scalar() == 0
        assert app_db.execute(text("SELECT count(*) FROM security_auth_events")).scalar() == 0
        app_db.rollback()

        # Legitimate Org A session reads Org A audit_events and security_auth_events, and appends audit event
        ctx_a_valid = TenantContext(
            organization_id=org_a_id,
            actor_user_id=user_a_id,
            session_token_hash=h_a_valid,
            source="authenticated_request",
        )
        assert len(AuditEventRepository.list_events(app_db, ctx_a_valid)) >= 1
        assert len(SecurityAuditRepository.list_org_events(app_db, ctx_a_valid)) >= 1
        AuditEventRepository.append_event(
            app_db,
            ctx_a_valid,
            event_type="RLS11_TEST_J_VALID",
            target_entity_type="organization",
            target_entity_id=org_a_id,
            payload_json={"verified": True},
        )
        SecurityAuditRepository.append_event(
            app_db,
            event_type="RLS11_TEST_J_SEC_VALID",
            outcome=SecurityAuditOutcome.SUCCESS,
            reason_code="verified",
            payload_json={"verified": True},
            user_id=user_a_id,
            organization_id=org_a_id,
            session_id=sess_a_id,
            session_token_hash=h_a_valid,
        )
        app_db.commit()

        # ------------------------------------------------------------------
        # TEST K — Physical connection reuse across 4 sequential transactions (zero GUC/session bleed)
        # ------------------------------------------------------------------
        pid1 = app_db.execute(text("SELECT pg_backend_pid()")).scalar()
        apply_pg_rls_context(
            app_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash=h_a_valid
        )
        assert app_db.execute(text("SELECT case_code FROM document_cases")).scalars().all() == ["RLS11-A-01"]
        app_db.commit()

        pid2 = app_db.execute(text("SELECT pg_backend_pid()")).scalar()
        assert pid2 == pid1
        for tbl in ("document_cases", "audit_events", "security_auth_events", "organization_memberships", "auth_sessions"):
            assert app_db.execute(text(f"SELECT count(*) FROM {tbl}")).scalar() == 0
        app_db.rollback()

        pid3 = app_db.execute(text("SELECT pg_backend_pid()")).scalar()
        assert pid3 == pid1
        apply_pg_rls_context(
            app_db, organization_id=org_b_id, user_id=user_b_id, session_token_hash=h_b_valid
        )
        assert app_db.execute(text("SELECT case_code FROM document_cases")).scalars().all() == ["RLS11-B-01"]
        app_db.commit()

        pid4 = app_db.execute(text("SELECT pg_backend_pid()")).scalar()
        assert pid4 == pid1
        apply_pg_rls_context(
            app_db, organization_id=org_b_id, user_id=user_a_id, session_token_hash=h_a_valid
        )
        assert app_db.execute(text("SELECT count(*) FROM document_cases")).scalar() == 0
        app_db.rollback()
    finally:
        app_db.close()

    # ------------------------------------------------------------------
    # TEST L — Full institutional lifecycle (OIDC PKCE/MFA -> multi-org select & rotation ->
    #          upload -> worker pipeline -> human review -> audit -> logout) + catalog/worker audit
    # ------------------------------------------------------------------
    mock_idp = MockOidcProviderState(issuer=issuer)
    e2e_settings = _oidc_settings(
        database_url=str(app_engine.url.render_as_string(hide_password=False)),
        oidc_issuer=issuer,
        storage_root=(Path(tmp_path) / "rls11_storage").as_posix(),
        allow_local_synthetic_storage=True,
    )
    e2e_storage = LocalControlledSyntheticStorage(e2e_settings.storage_root, enabled=True)
    oidc_adapter = StandardOidcProviderAdapter(e2e_settings, transport=mock_idp.transport())

    flow_db = app_factory()
    try:
        # 1. OIDC PKCE start + MFA callback for multi-org user_a -> runs under dedicated jyxia_auth role!
        start_res = start_oidc_login(auth_factory, settings=e2e_settings, oidc_adapter=oidc_adapter)
        parsed_q = parse_qs(urlparse(start_res.authorization_url).query)
        state_val = parsed_q["state"][0]
        nonce_val = parsed_q["nonce"][0]
        challenge_val = parsed_q["code_challenge"][0]
        claims = _base_claims(
            issuer=issuer,
            aud=e2e_settings.oidc_client_id,
            sub="sub-rls11-a",
            nonce=nonce_val,
            acr="urn:jyxia:loa:mfa",
            amr=["pwd", "otp"],
        )
        id_tok = _sign_id_token(mock_idp.rsa_priv, alg="RS256", kid="rsa-key-1", claims=claims)
        mock_idp.issued_codes["rls11-auth-code"] = {
            "code_challenge": challenge_val,
            "id_token": id_tok,
        }
        login_res = complete_oidc_callback(
            auth_factory,
            code="rls11-auth-code",
            state=state_val,
            tx_cookie_value=start_res.tx_cookie_value,
            settings=e2e_settings,
            oidc_adapter=oidc_adapter,
        )
        assert login_res.principal.selected_organization_id is None
        pre_org_hash = login_res.principal.session_token_hash

        # 2. Multi-org /me/organizations works with active_organization_id IS NULL
        listed_orgs = IdentityAndSessionRepository.list_user_active_memberships(
            flow_db, user_id=user_a_id, session_token_hash=pre_org_hash
        )
        assert {org_a_id, org_b_id} == {o.id for _, o in listed_orgs}

        # 3. Select Org A -> session rotates and old pre_org_hash is revoked
        sel_a = select_active_organization(
            flow_db,
            principal=login_res.principal,
            organization_id=org_a_id,
            settings=e2e_settings,
        )
        sess_a_rot_hash = hmac_token_digest(
            sel_a.session_token, secret=e2e_settings.session_secret, context="session_token"
        )
        # Old pre-selection hash is revoked -> sees 0 memberships/cases
        clear_pg_rls_context(flow_db)
        apply_pg_rls_context(
            flow_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash=pre_org_hash
        )
        assert flow_db.execute(text("SELECT count(*) FROM document_cases")).scalar() == 0
        assert flow_db.execute(text("SELECT count(*) FROM organization_memberships")).scalar() == 0
        flow_db.rollback()

        # 4. Switch Org A -> Org B -> back to Org A (testing rotation + post-rotation invalidation)
        principal_a = authenticate_session_cookie(
            flow_db, raw_session_token=sel_a.session_token, settings=e2e_settings
        )
        sel_b = select_active_organization(
            flow_db, principal=principal_a, organization_id=org_b_id, settings=e2e_settings
        )
        # Rotated Org A hash MUST immediately return 0 rows in Org A!
        clear_pg_rls_context(flow_db)
        apply_pg_rls_context(
            flow_db, organization_id=org_a_id, user_id=user_a_id, session_token_hash=sess_a_rot_hash
        )
        assert flow_db.execute(text("SELECT count(*) FROM document_cases")).scalar() == 0
        flow_db.rollback()

        principal_b = authenticate_session_cookie(
            flow_db, raw_session_token=sel_b.session_token, settings=e2e_settings
        )
        sel_a2 = select_active_organization(
            flow_db, principal=principal_b, organization_id=org_a_id, settings=e2e_settings
        )
        principal_a2 = authenticate_session_cookie(
            flow_db, raw_session_token=sel_a2.session_token, settings=e2e_settings
        )
        ctx_flow_a = TenantContext(
            organization_id=org_a_id,
            actor_user_id=user_a_id,
            session_token_hash=principal_a2.session_token_hash,
            source="authenticated_request",
        )

        # 5. Upload synthetic PDF into Org A case as jyxia_app -> Worker drains pipeline as jyxia_worker -> Human Review
        pdf_bytes = _build_synthetic_selectable_pdf(
            [
                "Tipo: laudo",
                "Paciente: Teste RLS 0011",
                "Nascimento: 1985-06-15",
                "Identificador: CPF-SYN-RLS11",
                f"Emissao: {(utc_now().date() - timedelta(days=4)).isoformat()}",
                "Procedimento: Facoemulsificacao",
                "Sistema: TUSS",
                "Codigo: 31309054",
                "Lateralidade: OD",
            ]
        )
        ingested = InstitutionalService.ingest_case_document(
            flow_db,
            ctx_flow_a,
            storage=e2e_storage,
            case_id=seeded_ids["a"]["case_id"],
            content=pdf_bytes,
            mime_type="application/pdf",
            original_filename="rls11-flow.pdf",
            document_kind=DocumentKind.LAUDO,
            source_label="rls11_test_l",
        )
        worker = ProcessingWorker(
            session_factory=worker_factory,
            storage=e2e_storage,
            settings=e2e_settings,
            worker_id="rls11-test-l-worker",
        )
        stats = worker.process_one_cycle(max_jobs=10)
        assert stats.succeeded >= 2

        rev_l = InstitutionalService.record_document_version_human_review(
            flow_db,
            ctx_flow_a,
            document_id=ingested.document.id,
            version_id=ingested.version.id,
            action_type=HumanReviewAction.OBSERVED,
            justification="Revisao Test L sob RLS 0011.",
            enqueue_comparison=False,
        )
        assert rev_l.review.organization_id == org_a_id
        assert AuditEventRepository.verify_chain(flow_db, ctx_flow_a)

        # 6. Logout -> session immediately fails closed under PG16 RLS
        logout_session(flow_db, principal=principal_a2, oidc_adapter=oidc_adapter)
        clear_pg_rls_context(flow_db)
        apply_pg_rls_context(
            flow_db,
            organization_id=org_a_id,
            user_id=user_a_id,
            session_token_hash=principal_a2.session_token_hash,
        )
        assert flow_db.execute(text("SELECT count(*) FROM document_cases")).scalar() == 0
        assert flow_db.execute(text("SELECT count(*) FROM organization_memberships")).scalar() == 0
        flow_db.rollback()
    finally:
        flow_db.close()

    # 7. Worker role isolation & PostgreSQL catalog verification (pg_roles, pg_class, pg_proc, role_table_grants)
    worker_db = worker_factory()
    try:
        for fn_call in (
            "SELECT public.jyxia_is_current_session_authorized_for_organization(:v)",
            "SELECT public.jyxia_is_current_session_authorized_for_user(:v)",
            "SELECT public.jyxia_is_valid_oidc_callback_for_user(:v)",
        ):
            with pytest.raises(SQLAlchemyError) as exc_w:
                worker_db.execute(text(fn_call), {"v": org_a_id})
            _assert_pg_sqlstate(exc_w.value, "42501", f"jyxia_worker denied EXECUTE on {fn_call}")
            worker_db.rollback()
    finally:
        worker_db.close()

    cat_db = owner_factory()
    try:
        assert AuditEventRepository.verify_chain(cat_db, TenantContext(organization_id=org_a_id))
        assert AuditEventRepository.verify_chain(cat_db, TenantContext(organization_id=org_b_id))
        assert SecurityAuditRepository.verify_chain(cat_db)

        worker_table_grants = cat_db.execute(
            text(
                "SELECT count(*) FROM information_schema.role_table_grants "
                "WHERE grantee = 'jyxia_worker' AND table_schema = 'public'"
            )
        ).scalar()
        assert worker_table_grants == 0

        # JYXIA-AUD-010: TRUNCATE on consistency assessment ledger tables MUST be blocked even for owner!
        for c_tbl in (
            "consistency_assessments",
            "consistency_axis_results",
            "consistency_axis_evidences",
        ):
            with pytest.raises(SQLAlchemyError) as exc_trunc:
                cat_db.execute(text(f"TRUNCATE TABLE public.{c_tbl} CASCADE"))
            _assert_pg_sqlstate(exc_trunc.value, "P0001", f"TRUNCATE blocked on {c_tbl}")
            cat_db.rollback()

        for role_name in ("jyxia_app", "jyxia_auth", "jyxia_worker"):
            r_flags = cat_db.execute(
                text(
                    "SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls "
                    "FROM pg_roles WHERE rolname = :r"
                ),
                {"r": role_name},
            ).first()
            if r_flags is not None:
                assert r_flags == (False, False, False, False), f"Excessive role flags for {role_name}: {r_flags}"
    finally:
        cat_db.close()
