"""Harden auth_sessions immutability, separate jyxia_auth role, enforce SQL SHA-256 audit verification and consistency TRUNCATE guards.

Revision ID: 20261129_0013
Revises: 20261129_0012
Create Date: 2026-11-30 00:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "20261129_0013"
down_revision: str | None = "20261129_0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OPERATIONAL_AND_ORG_AUDIT_TABLES: tuple[str, ...] = (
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
)

_CONSISTENCY_TABLES: tuple[str, ...] = (
    "consistency_assessments",
    "consistency_axis_results",
    "consistency_axis_evidences",
)


def _upgrade_pg() -> None:
    # 1. BEFORE TRUNCATE immutability triggers on consistency assessment tables (JYXIA-AUD-010).
    for tbl in _CONSISTENCY_TABLES:
        op.execute(sa.text(f"DROP TRIGGER IF EXISTS trg_{tbl}_no_truncate ON public.{tbl};"))
        op.execute(
            sa.text(
                f"""
                CREATE TRIGGER trg_{tbl}_no_truncate
                BEFORE TRUNCATE ON public.{tbl}
                FOR EACH STATEMENT
                EXECUTE FUNCTION public.jyxia_forbid_consistency_mutation();
                """
            )
        )

    # 2. auth_sessions core immutability trigger (JYXIA-AUD-001).
    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_forbid_auth_session_core_mutation()
            RETURNS trigger
            LANGUAGE plpgsql
            SET search_path = pg_catalog, public
            AS $$
            BEGIN
                IF NEW.id IS DISTINCT FROM OLD.id
                   OR NEW.user_id IS DISTINCT FROM OLD.user_id
                   OR NEW.external_identity_id IS DISTINCT FROM OLD.external_identity_id
                   OR NEW.session_token_hash IS DISTINCT FROM OLD.session_token_hash
                   OR NEW.csrf_token_hash IS DISTINCT FROM OLD.csrf_token_hash
                   OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                    RAISE EXCEPTION 'auth_sessions identity and token columns are immutable';
                END IF;

                IF session_user IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker') THEN
                    IF NEW.active_organization_id IS DISTINCT FROM OLD.active_organization_id
                       OR NEW.auth_method IS DISTINCT FROM OLD.auth_method
                       OR NEW.acr IS DISTINCT FROM OLD.acr
                       OR NEW.amr_json IS DISTINCT FROM OLD.amr_json
                       OR NEW.mfa_verified_at IS DISTINCT FROM OLD.mfa_verified_at
                       OR NEW.oidc_auth_time IS DISTINCT FROM OLD.oidc_auth_time
                       OR NEW.absolute_expires_at IS DISTINCT FROM OLD.absolute_expires_at THEN
                        RAISE EXCEPTION 'Runtime role cannot mutate protected auth_sessions security attributes';
                    END IF;
                    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
                        RAISE EXCEPTION 'Revoked auth_sessions cannot be un-revoked by runtime role';
                    END IF;
                END IF;

                RETURN NEW;
            END;
            $$;
            """
        )
    )
    op.execute(
        sa.text(
            "DROP TRIGGER IF EXISTS trg_auth_sessions_immutable_core ON public.auth_sessions;"
        )
    )
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_auth_sessions_immutable_core
            BEFORE UPDATE ON public.auth_sessions
            FOR EACH ROW
            EXECUTE FUNCTION public.jyxia_forbid_auth_session_core_mutation();
            """
        )
    )

    # 3. Deterministic canonical ASCII JSON serializer matching Python json.dumps(
    #    ..., sort_keys=True, separators=(",", ":"), ensure_ascii=True) (JYXIA-AUD-010).
    op.execute(
        sa.text(
            r"""
            CREATE OR REPLACE FUNCTION public.jyxia_canonical_json_ascii(
                p_val jsonb
            )
            RETURNS text
            LANGUAGE plpgsql
            IMMUTABLE
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_type text;
                v_str text;
                v_len integer;
                v_i integer;
                v_ch text;
                v_cp integer;
                v_u integer;
                v_hi integer;
                v_lo integer;
                v_out text;
                v_inner text;
            BEGIN
                IF p_val IS NULL THEN
                    RETURN 'null';
                END IF;

                v_type := pg_catalog.jsonb_typeof(p_val);

                IF v_type = 'null' THEN
                    RETURN 'null';
                ELSIF v_type = 'boolean' OR v_type = 'number' THEN
                    RETURN p_val::text;
                ELSIF v_type = 'string' THEN
                    v_str := p_val #>> '{}';
                    v_len := pg_catalog.char_length(v_str);
                    v_out := '"';
                    FOR v_i IN 1..v_len LOOP
                        v_ch := pg_catalog.substr(v_str, v_i, 1);
                        v_cp := pg_catalog.ascii(v_ch);
                        IF v_cp = 34 THEN
                            v_out := v_out || '\"';
                        ELSIF v_cp = 92 THEN
                            v_out := v_out || '\\';
                        ELSIF v_cp = 8 THEN
                            v_out := v_out || '\b';
                        ELSIF v_cp = 12 THEN
                            v_out := v_out || '\f';
                        ELSIF v_cp = 10 THEN
                            v_out := v_out || '\n';
                        ELSIF v_cp = 13 THEN
                            v_out := v_out || '\r';
                        ELSIF v_cp = 9 THEN
                            v_out := v_out || '\t';
                        ELSIF v_cp < 32 THEN
                            v_out := v_out || '\u' || pg_catalog.lpad(pg_catalog.to_hex(v_cp), 4, '0');
                        ELSIF v_cp <= 126 THEN
                            v_out := v_out || v_ch;
                        ELSIF v_cp <= 65535 THEN
                            v_out := v_out || '\u' || pg_catalog.lpad(pg_catalog.to_hex(v_cp), 4, '0');
                        ELSE
                            v_u := v_cp - 65536;
                            v_hi := 55296 + (v_u / 1024);
                            v_lo := 56320 + (v_u % 1024);
                            v_out := v_out
                                || '\u' || pg_catalog.lpad(pg_catalog.to_hex(v_hi), 4, '0')
                                || '\u' || pg_catalog.lpad(pg_catalog.to_hex(v_lo), 4, '0');
                        END IF;
                    END LOOP;
                    RETURN v_out || '"';
                ELSIF v_type = 'array' THEN
                    SELECT pg_catalog.string_agg(
                        public.jyxia_canonical_json_ascii(elem),
                        ',' ORDER BY ord
                    )
                    INTO v_inner
                    FROM pg_catalog.jsonb_array_elements(p_val) WITH ORDINALITY AS t(elem, ord);
                    RETURN '[' || COALESCE(v_inner, '') || ']';
                ELSIF v_type = 'object' THEN
                    SELECT pg_catalog.string_agg(
                        public.jyxia_canonical_json_ascii(pg_catalog.to_jsonb(k))
                        || ':'
                        || public.jyxia_canonical_json_ascii(v),
                        ',' ORDER BY k COLLATE "C"
                    )
                    INTO v_inner
                    FROM pg_catalog.jsonb_each(p_val) AS t(k, v);
                    RETURN '{' || COALESCE(v_inner, '') || '}';
                ELSE
                    RAISE EXCEPTION 'Unsupported jsonb type for canonical serialization: %', v_type;
                END IF;
            END;
            $$;
            """
        )
    )

    # 4. Scoped session touch, rotation, and OIDC state purge RPCs (JYXIA-AUD-001, 002, 005).
    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_touch_auth_session(
                p_session_id varchar,
                p_now timestamptz,
                p_new_idle_expires_at timestamptz
            )
            RETURNS integer
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_ctx_sess_hash varchar;
                v_updated integer;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'auth_sessions';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_app', 'jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'Session touch rejected for session_user %', session_user;
                END IF;

                IF p_session_id IS NULL OR p_now IS NULL OR p_new_idle_expires_at IS NULL THEN
                    RAISE EXCEPTION 'Session touch rejected: missing required parameters';
                END IF;

                IF p_new_idle_expires_at < p_now OR p_new_idle_expires_at > (p_now + interval '24 hours') THEN
                    RAISE EXCEPTION 'Session touch rejected: idle_expires_at out of bounded window';
                END IF;

                IF session_user IN ('jyxia_app', 'jyxia_auth') THEN
                    v_ctx_sess_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                    IF v_ctx_sess_hash IS NULL OR v_ctx_sess_hash !~ '^[0-9a-f]{64}$' THEN
                        RAISE EXCEPTION 'Session touch rejected: missing or invalid session_token_hash proof';
                    END IF;

                    UPDATE public.auth_sessions
                    SET last_seen_at = p_now,
                        idle_expires_at = LEAST(absolute_expires_at, p_new_idle_expires_at)
                    WHERE id = p_session_id
                      AND session_token_hash = v_ctx_sess_hash
                      AND revoked_at IS NULL
                      AND mfa_verified_at IS NOT NULL
                      AND idle_expires_at > p_now
                      AND absolute_expires_at > p_now;
                ELSE
                    UPDATE public.auth_sessions
                    SET last_seen_at = p_now,
                        idle_expires_at = LEAST(absolute_expires_at, p_new_idle_expires_at)
                    WHERE id = p_session_id
                      AND revoked_at IS NULL
                      AND idle_expires_at > p_now
                      AND absolute_expires_at > p_now;
                END IF;

                GET DIAGNOSTICS v_updated = ROW_COUNT;
                RETURN v_updated;
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_rotate_auth_session(
                p_new_session_id varchar,
                p_old_session_id varchar,
                p_target_organization_id varchar,
                p_new_session_token_hash varchar,
                p_new_csrf_token_hash varchar,
                p_new_idle_expires_at timestamptz,
                p_now timestamptz
            )
            RETURNS varchar
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_ctx_sess_hash varchar;
                v_old public.auth_sessions%ROWTYPE;
                v_user_active boolean;
                v_identity_status varchar;
                v_membership_exists boolean;
                v_effective_idle timestamptz;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'auth_sessions';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_app', 'jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'Session rotation rejected for session_user %', session_user;
                END IF;

                IF p_new_session_id IS NULL OR length(pg_catalog.btrim(p_new_session_id)) < 8 THEN
                    RAISE EXCEPTION 'Session rotation rejected: invalid new_session_id';
                END IF;

                IF p_target_organization_id IS NULL OR length(pg_catalog.btrim(p_target_organization_id)) < 1 THEN
                    RAISE EXCEPTION 'Session rotation rejected: target_organization_id is required';
                END IF;

                IF p_new_session_token_hash IS NULL OR p_new_session_token_hash !~ '^[0-9a-f]{64}$' THEN
                    RAISE EXCEPTION 'Session rotation rejected: invalid new session_token_hash';
                END IF;

                IF p_new_csrf_token_hash IS NULL OR p_new_csrf_token_hash !~ '^[0-9a-f]{64}$' THEN
                    RAISE EXCEPTION 'Session rotation rejected: invalid new csrf_token_hash';
                END IF;

                IF p_now IS NULL OR p_new_idle_expires_at IS NULL
                   OR p_new_idle_expires_at < p_now
                   OR p_new_idle_expires_at > (p_now + interval '24 hours') THEN
                    RAISE EXCEPTION 'Session rotation rejected: idle_expires_at out of bounded window';
                END IF;

                IF session_user IN ('jyxia_app', 'jyxia_auth') THEN
                    v_ctx_sess_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                    IF v_ctx_sess_hash IS NULL OR v_ctx_sess_hash !~ '^[0-9a-f]{64}$' THEN
                        RAISE EXCEPTION 'Session rotation rejected: missing or invalid session_token_hash proof';
                    END IF;
                END IF;

                SELECT s.* INTO v_old
                FROM public.auth_sessions AS s
                WHERE s.id = p_old_session_id
                FOR UPDATE;

                IF v_old.id IS NULL THEN
                    RAISE EXCEPTION 'Session rotation rejected: source session not found';
                END IF;

                IF session_user IN ('jyxia_app', 'jyxia_auth') AND v_old.session_token_hash <> v_ctx_sess_hash THEN
                    RAISE EXCEPTION 'Session rotation rejected: session_token_hash proof mismatch';
                END IF;

                IF v_old.session_token_hash = p_new_session_token_hash THEN
                    RAISE EXCEPTION 'Session rotation rejected: new session_token_hash must differ from previous';
                END IF;

                IF v_old.revoked_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Session rotation rejected: source session already revoked';
                END IF;

                IF v_old.mfa_verified_at IS NULL OR length(pg_catalog.btrim(COALESCE(v_old.acr, ''))) < 1 THEN
                    RAISE EXCEPTION 'Session rotation rejected: source session lacks verified MFA assurance';
                END IF;

                IF v_old.idle_expires_at <= p_now OR v_old.absolute_expires_at <= p_now THEN
                    RAISE EXCEPTION 'Session rotation rejected: source session has expired';
                END IF;

                SELECT u.is_active, ei.status
                INTO v_user_active, v_identity_status
                FROM public.users AS u
                JOIN public.external_identities AS ei
                  ON ei.id = v_old.external_identity_id
                 AND ei.user_id = u.id
                WHERE u.id = v_old.user_id;

                IF v_user_active IS DISTINCT FROM TRUE OR v_identity_status IS DISTINCT FROM 'active' THEN
                    RAISE EXCEPTION 'Session rotation rejected: user or federated identity is inactive';
                END IF;

                SELECT EXISTS (
                    SELECT 1
                    FROM public.organization_memberships AS om
                    JOIN public.organizations AS o ON o.id = om.organization_id
                    WHERE om.organization_id = p_target_organization_id
                      AND om.user_id = v_old.user_id
                      AND om.status = 'active'
                      AND o.status = 'active'
                ) INTO v_membership_exists;

                IF NOT v_membership_exists THEN
                    RAISE EXCEPTION 'Session rotation rejected: user lacks active membership in target organization';
                END IF;

                v_effective_idle := LEAST(v_old.absolute_expires_at, p_new_idle_expires_at);

                UPDATE public.auth_sessions
                SET revoked_at = p_now,
                    revocation_reason = 'rotated_on_organization_select'
                WHERE id = v_old.id
                  AND revoked_at IS NULL;

                INSERT INTO public.auth_sessions (
                    id,
                    user_id,
                    external_identity_id,
                    active_organization_id,
                    session_token_hash,
                    csrf_token_hash,
                    auth_method,
                    acr,
                    amr_json,
                    mfa_verified_at,
                    oidc_auth_time,
                    idle_expires_at,
                    absolute_expires_at,
                    last_seen_at,
                    revoked_at,
                    revocation_reason,
                    created_at
                ) VALUES (
                    p_new_session_id,
                    v_old.user_id,
                    v_old.external_identity_id,
                    p_target_organization_id,
                    p_new_session_token_hash,
                    p_new_csrf_token_hash,
                    v_old.auth_method,
                    v_old.acr,
                    v_old.amr_json,
                    v_old.mfa_verified_at,
                    v_old.oidc_auth_time,
                    v_effective_idle,
                    v_old.absolute_expires_at,
                    p_now,
                    NULL,
                    NULL,
                    p_now
                );

                RETURN p_new_session_id;
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_purge_expired_oidc_auth_states(
                p_cutoff timestamptz
            )
            RETURNS integer
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_owner_role varchar;
                v_deleted integer;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'oidc_auth_states';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'OIDC state purge rejected for session_user %', session_user;
                END IF;

                IF p_cutoff IS NULL THEN
                    RAISE EXCEPTION 'OIDC state purge rejected: cutoff timestamp is required';
                END IF;

                DELETE FROM public.oidc_auth_states
                WHERE expires_at <= p_cutoff;

                GET DIAGNOSTICS v_deleted = ROW_COUNT;
                RETURN v_deleted;
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_get_org_audit_head(
                p_organization_id varchar
            )
            RETURNS TABLE(last_sequence integer, last_event_hash varchar)
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_ctx_org varchar;
                v_ctx_sess_hash varchar;
                v_org_exists varchar;
                v_seq integer;
                v_hash varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'audit_events';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_app', 'jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'Org audit head lookup rejected for session_user %', session_user;
                END IF;

                v_ctx_org := NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '');
                IF p_organization_id IS NULL OR v_ctx_org IS NULL OR p_organization_id <> v_ctx_org THEN
                    RAISE EXCEPTION 'Org audit head lookup rejected: organization_id mismatch against active context';
                END IF;

                IF session_user IN ('jyxia_app', 'jyxia_auth') THEN
                    v_ctx_sess_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                    IF v_ctx_sess_hash IS NULL OR v_ctx_sess_hash !~ '^[0-9a-f]{64}$' THEN
                        RAISE EXCEPTION 'Org audit head lookup rejected: missing or invalid session_token_hash proof';
                    END IF;

                    IF NOT public.jyxia_is_current_session_authorized_for_organization(p_organization_id) THEN
                        RAISE EXCEPTION 'Org audit head lookup rejected: active session not authorized for organization %', p_organization_id;
                    END IF;
                END IF;

                PERFORM pg_catalog.pg_advisory_xact_lock(
                    pg_catalog.hashtext('audit:' || p_organization_id)
                );

                SELECT o.id INTO v_org_exists
                FROM public.organizations AS o
                WHERE o.id = p_organization_id
                  AND o.status = 'active'
                FOR UPDATE;

                IF v_org_exists IS NULL THEN
                    RAISE EXCEPTION 'Active organization % does not exist for audit head lookup', p_organization_id;
                END IF;

                SELECT COALESCE(MAX(ae.sequence_number), 0) INTO v_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = p_organization_id;

                IF v_seq = 0 THEN
                    v_hash := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_hash
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = p_organization_id
                      AND ae.sequence_number = v_seq;
                END IF;

                RETURN QUERY SELECT v_seq, v_hash;
            END;
            $$;
            """
        )
    )

    # 5. Update session & OIDC helper functions to enforce jyxia_auth vs jyxia_app role boundary (JYXIA-AUD-002).
    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_is_current_session_authorized_for_organization(
                p_organization_id varchar
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_ctx_org_id varchar;
                v_sess_hash varchar;
                v_now timestamptz;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'auth_sessions';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_app', 'jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'Session organization authorization check rejected for session_user %', session_user;
                END IF;

                IF p_organization_id IS NULL OR length(pg_catalog.btrim(p_organization_id)) = 0 THEN
                    RETURN FALSE;
                END IF;

                v_ctx_org_id := NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '');
                IF v_ctx_org_id IS NULL OR v_ctx_org_id <> p_organization_id THEN
                    RETURN FALSE;
                END IF;

                v_sess_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                IF v_sess_hash IS NULL OR v_sess_hash !~ '^[0-9a-f]{64}$' THEN
                    RETURN FALSE;
                END IF;

                v_now := pg_catalog.clock_timestamp();

                RETURN EXISTS (
                    SELECT 1
                    FROM public.auth_sessions AS s
                    JOIN public.users AS u
                      ON u.id = s.user_id
                    JOIN public.external_identities AS ei
                      ON ei.id = s.external_identity_id
                     AND ei.user_id = u.id
                    JOIN public.organization_memberships AS om
                      ON om.organization_id = p_organization_id
                     AND om.user_id = u.id
                    JOIN public.organizations AS o
                      ON o.id = om.organization_id
                    WHERE s.session_token_hash = v_sess_hash
                      AND s.active_organization_id IS NOT NULL
                      AND s.active_organization_id = p_organization_id
                      AND s.revoked_at IS NULL
                      AND s.mfa_verified_at IS NOT NULL
                      AND length(pg_catalog.btrim(COALESCE(s.acr, ''))) >= 1
                      AND s.idle_expires_at > v_now
                      AND s.absolute_expires_at > v_now
                      AND u.is_active = TRUE
                      AND ei.status = 'active'
                      AND om.status = 'active'
                      AND o.status = 'active'
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_is_current_session_authorized_for_user(
                p_user_id varchar
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_curr_hash varchar;
                v_prev_hash varchar;
                v_now timestamptz;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'auth_sessions';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_app', 'jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'Session user authorization check rejected for session_user %', session_user;
                END IF;

                IF p_user_id IS NULL OR length(pg_catalog.btrim(p_user_id)) = 0 THEN
                    RETURN FALSE;
                END IF;

                v_curr_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                v_prev_hash := NULLIF(pg_catalog.current_setting('app.current_prev_session_token_hash', true), '');

                IF (v_curr_hash IS NULL OR v_curr_hash !~ '^[0-9a-f]{64}$')
                   AND (v_prev_hash IS NULL OR v_prev_hash !~ '^[0-9a-f]{64}$') THEN
                    RETURN FALSE;
                END IF;

                v_now := pg_catalog.clock_timestamp();

                RETURN EXISTS (
                    SELECT 1
                    FROM public.auth_sessions AS s
                    JOIN public.users AS u
                      ON u.id = s.user_id
                    JOIN public.external_identities AS ei
                      ON ei.id = s.external_identity_id
                     AND ei.user_id = u.id
                    WHERE s.user_id = p_user_id
                      AND s.revoked_at IS NULL
                      AND s.mfa_verified_at IS NOT NULL
                      AND length(pg_catalog.btrim(COALESCE(s.acr, ''))) >= 1
                      AND s.idle_expires_at > v_now
                      AND s.absolute_expires_at > v_now
                      AND u.is_active = TRUE
                      AND ei.status = 'active'
                      AND (
                          (v_curr_hash IS NOT NULL AND v_curr_hash ~ '^[0-9a-f]{64}$' AND s.session_token_hash = v_curr_hash)
                          OR (v_prev_hash IS NOT NULL AND v_prev_hash ~ '^[0-9a-f]{64}$' AND s.session_token_hash = v_prev_hash)
                      )
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_is_session_authorized_for_identity(
                p_external_identity_id varchar
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_owner_role varchar;
                v_curr_hash varchar;
                v_prev_hash varchar;
                v_now timestamptz;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'auth_sessions';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_app', 'jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'Session identity check rejected for session_user %', session_user;
                END IF;

                v_curr_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                v_prev_hash := NULLIF(pg_catalog.current_setting('app.current_prev_session_token_hash', true), '');

                IF v_curr_hash IS NULL AND v_prev_hash IS NULL THEN
                    RETURN FALSE;
                END IF;

                v_now := pg_catalog.clock_timestamp();

                RETURN EXISTS (
                    SELECT 1
                    FROM public.auth_sessions AS s
                    WHERE s.external_identity_id = p_external_identity_id
                      AND s.revoked_at IS NULL
                      AND s.mfa_verified_at IS NOT NULL
                      AND s.idle_expires_at > v_now
                      AND s.absolute_expires_at > v_now
                      AND (
                          (v_curr_hash IS NOT NULL AND s.session_token_hash = v_curr_hash)
                          OR (v_prev_hash IS NOT NULL AND s.session_token_hash = v_prev_hash)
                      )
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_is_valid_oidc_callback_for_user(
                p_user_id varchar
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_oidc_state_hash varchar;
                v_oidc_issuer varchar;
                v_oidc_subject varchar;
                v_now timestamptz;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'oidc_auth_states';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'OIDC callback user check rejected for session_user %', session_user;
                END IF;

                IF p_user_id IS NULL OR length(pg_catalog.btrim(p_user_id)) = 0 THEN
                    RETURN FALSE;
                END IF;

                v_oidc_state_hash := NULLIF(pg_catalog.current_setting('app.current_oidc_state_hash', true), '');
                v_oidc_issuer := NULLIF(pg_catalog.current_setting('app.current_oidc_issuer', true), '');
                v_oidc_subject := NULLIF(pg_catalog.current_setting('app.current_oidc_subject', true), '');

                IF v_oidc_state_hash IS NULL
                   OR v_oidc_state_hash !~ '^[0-9a-f]{64}$'
                   OR v_oidc_issuer IS NULL
                   OR v_oidc_subject IS NULL THEN
                    RETURN FALSE;
                END IF;

                v_now := pg_catalog.clock_timestamp();

                RETURN EXISTS (
                    SELECT 1
                    FROM public.oidc_auth_states AS oas
                    JOIN public.external_identities AS ei
                      ON ei.issuer = oas.issuer
                     AND ei.subject = v_oidc_subject
                    JOIN public.users AS u
                      ON u.id = ei.user_id
                    WHERE oas.state_hash = v_oidc_state_hash
                      AND oas.issuer = v_oidc_issuer
                      AND oas.consumed_at IS NOT NULL
                      AND oas.expires_at > v_now
                      AND ei.user_id = p_user_id
                      AND ei.status = 'active'
                      AND u.is_active = TRUE
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_is_valid_oidc_callback_lookup(
                p_issuer varchar,
                p_subject varchar
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_owner_role varchar;
                v_state_hash varchar;
                v_issuer varchar;
                v_subject varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'oidc_auth_states';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'OIDC callback lookup rejected for session_user %', session_user;
                END IF;

                v_state_hash := NULLIF(pg_catalog.current_setting('app.current_oidc_state_hash', true), '');
                v_issuer := NULLIF(pg_catalog.current_setting('app.current_oidc_issuer', true), '');
                v_subject := NULLIF(pg_catalog.current_setting('app.current_oidc_subject', true), '');

                IF v_state_hash IS NULL OR v_state_hash !~ '^[0-9a-f]{64}$' THEN
                    RETURN FALSE;
                END IF;

                IF v_issuer IS NULL OR v_subject IS NULL THEN
                    RETURN FALSE;
                END IF;

                IF p_issuer IS NULL OR p_subject IS NULL OR p_issuer <> v_issuer OR p_subject <> v_subject THEN
                    RETURN FALSE;
                END IF;

                RETURN EXISTS (
                    SELECT 1
                    FROM public.oidc_auth_states AS oas
                    WHERE oas.state_hash = v_state_hash
                      AND oas.issuer = v_issuer
                      AND oas.consumed_at IS NOT NULL
                      AND oas.expires_at > pg_catalog.clock_timestamp()
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_consume_oidc_auth_state(
                p_state_hash varchar,
                p_now timestamptz
            )
            RETURNS varchar
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_owner_role varchar;
                v_ctx_state varchar;
                v_id varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'oidc_auth_states';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'OIDC state consume rejected for session_user %', session_user;
                END IF;

                v_ctx_state := NULLIF(pg_catalog.current_setting('app.current_oidc_state_hash', true), '');
                IF p_state_hash IS NULL OR v_ctx_state IS NULL OR p_state_hash <> v_ctx_state THEN
                    RAISE EXCEPTION 'OIDC state consume rejected: state_hash mismatch against active context';
                END IF;

                UPDATE public.oidc_auth_states
                SET consumed_at = p_now
                WHERE state_hash = p_state_hash
                  AND consumed_at IS NULL
                  AND expires_at > p_now
                RETURNING id INTO v_id;

                RETURN v_id;
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_finalize_oidc_auth_state(
                p_state_hash varchar
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_owner_role varchar;
                v_ctx_state varchar;
                v_now timestamptz;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'oidc_auth_states';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'OIDC state finalize rejected for session_user %', session_user;
                END IF;

                v_ctx_state := NULLIF(pg_catalog.current_setting('app.current_oidc_state_hash', true), '');
                IF p_state_hash IS NULL OR v_ctx_state IS NULL OR p_state_hash <> v_ctx_state THEN
                    RAISE EXCEPTION 'OIDC state finalize rejected: state_hash mismatch against active context';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                UPDATE public.oidc_auth_states
                SET expires_at = v_now
                WHERE state_hash = p_state_hash
                  AND consumed_at IS NOT NULL
                  AND expires_at > v_now;
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_revoke_auth_session(
                p_session_id varchar,
                p_reason varchar,
                p_now timestamptz
            )
            RETURNS integer
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_owner_role varchar;
                v_ctx_sess_hash varchar;
                v_updated integer;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'auth_sessions';

                IF v_owner_role IS NULL OR session_user NOT IN ('jyxia_app', 'jyxia_auth', v_owner_role) THEN
                    RAISE EXCEPTION 'Session revocation rejected for session_user %', session_user;
                END IF;

                IF session_user IN ('jyxia_app', 'jyxia_auth') THEN
                    v_ctx_sess_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                    IF v_ctx_sess_hash IS NULL OR v_ctx_sess_hash !~ '^[0-9a-f]{64}$' THEN
                        RAISE EXCEPTION 'Session revocation rejected: missing or invalid session_token_hash proof';
                    END IF;

                    UPDATE public.auth_sessions
                    SET revoked_at = p_now,
                        revocation_reason = left(COALESCE(p_reason, 'revoked'), 120)
                    WHERE id = p_session_id
                      AND session_token_hash = v_ctx_sess_hash
                      AND revoked_at IS NULL;
                ELSE
                    UPDATE public.auth_sessions
                    SET revoked_at = p_now,
                        revocation_reason = left(COALESCE(p_reason, 'revoked'), 120)
                    WHERE id = p_session_id
                      AND revoked_at IS NULL;
                END IF;

                GET DIAGNOSTICS v_updated = ROW_COUNT;
                RETURN v_updated;
            END;
            $$;
            """
        )
    )

    # 6. Harden jyxia_append_audit_event with SQL-side canonical SHA-256 verification
    #    and jyxia_auth support for session-bound establishment events (JYXIA-AUD-002, 010).
    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_append_audit_event(
                p_id varchar,
                p_organization_id varchar,
                p_schema_version varchar,
                p_sequence_number integer,
                p_actor_user_id varchar,
                p_event_type varchar,
                p_target_entity_type varchar,
                p_target_entity_id varchar,
                p_payload_json text,
                p_prev_event_hash varchar,
                p_event_hash varchar,
                p_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_ctx_org varchar;
                v_ctx_user varchar;
                v_ctx_sess_hash varchar;
                v_sess_id varchar;
                v_sess_user_id varchar;
                v_sess_org_id varchar;
                v_sess_revoked_at timestamptz;
                v_sess_idle_exp timestamptz;
                v_sess_abs_exp timestamptz;
                v_sess_mfa_at timestamptz;
                v_identity_status varchar;
                v_org_exists varchar;
                v_actor_active boolean;
                v_membership_status varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
                v_payload_jsonb jsonb;
                v_canonical_envelope jsonb;
                v_canonical_text text;
                v_computed_hash varchar;
                v_now timestamptz;
            BEGIN
                v_ctx_org := NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '');
                v_ctx_user := NULLIF(pg_catalog.current_setting('app.current_user_id', true), '');
                v_ctx_sess_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                v_now := pg_catalog.clock_timestamp();

                IF v_ctx_org IS NULL THEN
                    RAISE EXCEPTION 'Audit append rejected: missing active organization context';
                END IF;

                IF p_organization_id IS NULL OR p_organization_id <> v_ctx_org THEN
                    RAISE EXCEPTION 'Audit append rejected: organization_id (%) does not match active context (%)',
                        COALESCE(p_organization_id, '<null>'), v_ctx_org;
                END IF;

                IF p_schema_version IS NULL OR p_schema_version <> 'jyxia.audit.v1' THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid schema_version';
                END IF;

                IF p_event_type IS NULL OR length(trim(p_event_type)) < 2 THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid event_type';
                END IF;

                IF p_target_entity_type IS NULL OR length(trim(p_target_entity_type)) < 2 THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid target_entity_type';
                END IF;

                IF p_target_entity_id IS NULL OR length(trim(p_target_entity_id)) < 1 THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid target_entity_id';
                END IF;

                IF p_prev_event_hash IS NULL OR p_prev_event_hash !~ '^[0-9a-f]{64}$' THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid prev_event_hash format';
                END IF;

                IF p_event_hash IS NULL OR p_event_hash !~ '^[0-9a-f]{64}$' THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid event_hash format';
                END IF;

                IF p_created_at IS NULL THEN
                    RAISE EXCEPTION 'Audit append rejected: missing created_at';
                END IF;

                v_payload_jsonb := p_payload_json::jsonb;
                IF pg_catalog.jsonb_typeof(v_payload_jsonb) <> 'object' THEN
                    RAISE EXCEPTION 'Audit append rejected: payload_json must be a JSON object';
                END IF;

                PERFORM pg_catalog.pg_advisory_xact_lock(
                    pg_catalog.hashtext('audit:' || p_organization_id)
                );

                SELECT o.id INTO v_org_exists
                FROM public.organizations AS o
                WHERE o.id = p_organization_id
                  AND o.status = 'active'
                FOR UPDATE;

                IF v_org_exists IS NULL THEN
                    RAISE EXCEPTION 'Active organization % does not exist for audit append', p_organization_id;
                END IF;

                IF session_user IN ('jyxia_app', 'jyxia_auth') THEN
                    IF p_actor_user_id IS NULL OR v_ctx_user IS NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: runtime role requires authenticated actor_user_id and user context';
                    END IF;

                    IF v_ctx_sess_hash IS NULL OR v_ctx_sess_hash !~ '^[0-9a-f]{64}$' THEN
                        RAISE EXCEPTION 'Audit append rejected: runtime role requires valid authenticated session_token_hash proof';
                    END IF;

                    SELECT
                        s.id,
                        s.user_id,
                        s.active_organization_id,
                        s.revoked_at,
                        s.idle_expires_at,
                        s.absolute_expires_at,
                        s.mfa_verified_at,
                        ei.status
                    INTO
                        v_sess_id,
                        v_sess_user_id,
                        v_sess_org_id,
                        v_sess_revoked_at,
                        v_sess_idle_exp,
                        v_sess_abs_exp,
                        v_sess_mfa_at,
                        v_identity_status
                    FROM public.auth_sessions AS s
                    JOIN public.external_identities AS ei ON ei.id = s.external_identity_id
                    WHERE s.session_token_hash = v_ctx_sess_hash;

                    IF v_sess_id IS NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: session_token_hash does not match any authenticated session';
                    END IF;

                    IF v_sess_revoked_at IS NOT NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: authenticated session has been revoked';
                    END IF;

                    IF v_sess_idle_exp <= v_now OR v_sess_abs_exp <= v_now THEN
                        RAISE EXCEPTION 'Audit append rejected: authenticated session has expired';
                    END IF;

                    IF v_sess_mfa_at IS NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: authenticated session lacks MFA assurance';
                    END IF;

                    IF v_identity_status <> 'active' THEN
                        RAISE EXCEPTION 'Audit append rejected: federated identity is not active';
                    END IF;

                    IF v_sess_user_id <> p_actor_user_id THEN
                        RAISE EXCEPTION 'Audit append rejected: session owner (%) does not match actor_user_id (%)',
                            v_sess_user_id, p_actor_user_id;
                    END IF;

                    IF v_sess_org_id IS NULL OR v_sess_org_id <> p_organization_id THEN
                        RAISE EXCEPTION 'Audit append rejected: session active_organization_id (%) does not match target organization (%)',
                            COALESCE(v_sess_org_id, '<null>'), p_organization_id;
                    END IF;
                END IF;

                IF p_actor_user_id IS NOT NULL OR v_ctx_user IS NOT NULL THEN
                    IF p_actor_user_id IS NULL OR v_ctx_user IS NULL OR p_actor_user_id <> v_ctx_user THEN
                        RAISE EXCEPTION 'Audit append rejected: actor_user_id (%) does not match active user context (%)',
                            COALESCE(p_actor_user_id, '<null>'), COALESCE(v_ctx_user, '<null>');
                    END IF;

                    SELECT u.is_active INTO v_actor_active
                    FROM public.users AS u
                    WHERE u.id = p_actor_user_id;

                    IF v_actor_active IS DISTINCT FROM TRUE THEN
                        RAISE EXCEPTION 'Audit append rejected: actor % does not exist or is inactive', p_actor_user_id;
                    END IF;

                    SELECT om.status INTO v_membership_status
                    FROM public.organization_memberships AS om
                    WHERE om.organization_id = p_organization_id
                      AND om.user_id = p_actor_user_id;

                    IF v_membership_status IS NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: actor % has no membership in organization %',
                            p_actor_user_id, p_organization_id;
                    END IF;

                    IF v_membership_status <> 'active' THEN
                        RAISE EXCEPTION 'Audit append rejected: actor % membership in organization % is % (not active)',
                            p_actor_user_id, p_organization_id, v_membership_status;
                    END IF;
                END IF;

                SELECT COALESCE(MAX(ae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = p_organization_id;

                IF p_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Audit sequence mismatch: expected %, got %', v_expected_seq, p_sequence_number;
                END IF;

                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_expected_prev
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = p_organization_id
                      AND ae.sequence_number = v_expected_seq - 1;
                END IF;

                IF p_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Audit prev_event_hash mismatch for sequence %', p_sequence_number;
                END IF;

                v_canonical_envelope := pg_catalog.jsonb_build_object(
                    'schema_version', p_schema_version,
                    'organization_id', p_organization_id,
                    'sequence_number', p_sequence_number,
                    'actor_user_id', p_actor_user_id,
                    'event_type', p_event_type,
                    'target_entity_type', p_target_entity_type,
                    'target_entity_id', p_target_entity_id,
                    'created_at', pg_catalog.to_char(p_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                    'payload_json', v_payload_jsonb,
                    'prev_event_hash', p_prev_event_hash
                );
                v_canonical_text := public.jyxia_canonical_json_ascii(v_canonical_envelope);
                v_computed_hash := pg_catalog.encode(
                    pg_catalog.sha256(pg_catalog.convert_to(v_canonical_text, 'UTF8')),
                    'hex'
                );

                IF p_event_hash <> v_computed_hash THEN
                    RAISE EXCEPTION 'Audit event_hash mismatch: canonical SHA-256 verification failed for sequence %', p_sequence_number;
                END IF;

                INSERT INTO public.audit_events (
                    id,
                    organization_id,
                    schema_version,
                    sequence_number,
                    actor_user_id,
                    event_type,
                    target_entity_type,
                    target_entity_id,
                    payload_json,
                    prev_event_hash,
                    event_hash,
                    created_at
                ) VALUES (
                    p_id,
                    p_organization_id,
                    p_schema_version,
                    p_sequence_number,
                    p_actor_user_id,
                    p_event_type,
                    p_target_entity_type,
                    p_target_entity_id,
                    v_payload_jsonb,
                    p_prev_event_hash,
                    p_event_hash,
                    p_created_at
                );
            END;
            $$;
            """
        )
    )

    # 7. Harden jyxia_append_security_event with jyxia_auth vs jyxia_app separation
    #    and SQL-side canonical SHA-256 verification (JYXIA-AUD-002, 010).
    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_append_security_event(
                p_id varchar,
                p_schema_version varchar,
                p_sequence_number integer,
                p_event_type varchar,
                p_outcome varchar,
                p_user_id varchar,
                p_organization_id varchar,
                p_issuer varchar,
                p_subject_hash varchar,
                p_session_id varchar,
                p_correlation_id varchar,
                p_reason_code varchar,
                p_payload_json text,
                p_prev_event_hash varchar,
                p_event_hash varchar,
                p_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_ctx_org varchar;
                v_ctx_user varchar;
                v_ctx_sess_hash varchar;
                v_ctx_state_hash varchar;
                v_ctx_issuer varchar;
                v_ctx_subject varchar;
                v_sess_id varchar;
                v_sess_user_id varchar;
                v_sess_org_id varchar;
                v_sess_revoked_at timestamptz;
                v_sess_idle_exp timestamptz;
                v_sess_abs_exp timestamptz;
                v_sess_mfa_at timestamptz;
                v_user_active boolean;
                v_identity_status varchar;
                v_oas_issuer varchar;
                v_oas_consumed_at timestamptz;
                v_oas_expires_at timestamptz;
                v_resolved_user_id varchar;
                v_membership_status varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
                v_payload_jsonb jsonb;
                v_canonical_envelope jsonb;
                v_canonical_text text;
                v_computed_hash varchar;
                v_now timestamptz;
            BEGIN
                v_ctx_org := NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '');
                v_ctx_user := NULLIF(pg_catalog.current_setting('app.current_user_id', true), '');
                v_ctx_sess_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                v_ctx_state_hash := NULLIF(pg_catalog.current_setting('app.current_oidc_state_hash', true), '');
                v_ctx_issuer := NULLIF(pg_catalog.current_setting('app.current_oidc_issuer', true), '');
                v_ctx_subject := NULLIF(pg_catalog.current_setting('app.current_oidc_subject', true), '');
                v_now := pg_catalog.clock_timestamp();

                IF p_schema_version IS NULL OR p_schema_version <> 'jyxia.sec_audit.v1' THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid schema_version';
                END IF;

                IF p_outcome IS NULL OR p_outcome NOT IN ('success', 'denied', 'failure') THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid outcome';
                END IF;

                IF p_event_type IS NULL OR length(trim(p_event_type)) < 2 THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid event_type';
                END IF;

                IF p_reason_code IS NULL OR length(trim(p_reason_code)) < 2 THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid reason_code';
                END IF;

                IF p_prev_event_hash IS NULL OR p_prev_event_hash !~ '^[0-9a-f]{64}$' THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid prev_event_hash';
                END IF;

                IF p_event_hash IS NULL OR p_event_hash !~ '^[0-9a-f]{64}$' THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid event_hash';
                END IF;

                IF p_created_at IS NULL THEN
                    RAISE EXCEPTION 'Security audit append rejected: missing created_at';
                END IF;

                v_payload_jsonb := p_payload_json::jsonb;
                IF pg_catalog.jsonb_typeof(v_payload_jsonb) <> 'object' THEN
                    RAISE EXCEPTION 'Security audit append rejected: payload_json must be a JSON object';
                END IF;

                IF session_user IN ('jyxia_app', 'jyxia_auth') THEN
                    IF v_ctx_sess_hash IS NOT NULL THEN
                        IF v_ctx_sess_hash !~ '^[0-9a-f]{64}$' THEN
                            RAISE EXCEPTION 'Security audit append rejected: malformed session_token_hash context';
                        END IF;

                        SELECT
                            s.id,
                            s.user_id,
                            s.active_organization_id,
                            s.revoked_at,
                            s.idle_expires_at,
                            s.absolute_expires_at,
                            s.mfa_verified_at,
                            u.is_active,
                            ei.status
                        INTO
                            v_sess_id,
                            v_sess_user_id,
                            v_sess_org_id,
                            v_sess_revoked_at,
                            v_sess_idle_exp,
                            v_sess_abs_exp,
                            v_sess_mfa_at,
                            v_user_active,
                            v_identity_status
                        FROM public.auth_sessions AS s
                        JOIN public.users AS u ON u.id = s.user_id
                        JOIN public.external_identities AS ei ON ei.id = s.external_identity_id
                        WHERE s.session_token_hash = v_ctx_sess_hash;

                        IF v_sess_id IS NULL THEN
                            RAISE EXCEPTION 'Security audit append rejected: session_token_hash does not match any authenticated session';
                        END IF;

                        IF p_user_id IS NULL OR v_ctx_user IS NULL OR p_user_id <> v_ctx_user OR p_user_id <> v_sess_user_id THEN
                            RAISE EXCEPTION 'Security audit append rejected: user_id does not match authenticated session owner';
                        END IF;

                        IF p_session_id IS NOT NULL AND p_session_id <> v_sess_id THEN
                            RAISE EXCEPTION 'Security audit append rejected: session_id does not match authenticated session';
                        END IF;

                        IF p_event_type IN ('AUTH_SESSION_EXPIRED', 'AUTH_SESSION_IDENTITY_REVOKED') THEN
                            IF v_sess_revoked_at IS NULL OR v_sess_revoked_at <> p_created_at THEN
                                RAISE EXCEPTION 'Security audit append rejected: session invalidation event requires current revocation timestamp';
                            END IF;
                        ELSE
                            IF v_sess_revoked_at IS NOT NULL THEN
                                RAISE EXCEPTION 'Security audit append rejected: authenticated session has been revoked';
                            END IF;

                            IF v_sess_idle_exp <= v_now OR v_sess_abs_exp <= v_now THEN
                                RAISE EXCEPTION 'Security audit append rejected: authenticated session has expired';
                            END IF;

                            IF v_sess_mfa_at IS NULL THEN
                                RAISE EXCEPTION 'Security audit append rejected: authenticated session lacks MFA assurance';
                            END IF;

                            IF v_user_active IS DISTINCT FROM TRUE OR v_identity_status <> 'active' THEN
                                RAISE EXCEPTION 'Security audit append rejected: session owner user or identity is inactive';
                            END IF;
                        END IF;

                        IF p_organization_id IS NOT NULL THEN
                            IF v_ctx_org IS NULL OR p_organization_id <> v_ctx_org THEN
                                RAISE EXCEPTION 'Security audit append rejected: organization_id (%) does not match active context (%)',
                                    p_organization_id, COALESCE(v_ctx_org, '<null>');
                            END IF;

                            IF v_sess_org_id IS NULL OR p_organization_id <> v_sess_org_id THEN
                                RAISE EXCEPTION 'Security audit append rejected: organization_id (%) does not match session active_organization_id (%)',
                                    p_organization_id, COALESCE(v_sess_org_id, '<null>');
                            END IF;

                            IF NOT EXISTS (
                                SELECT 1
                                FROM public.organizations AS o
                                WHERE o.id = p_organization_id
                                  AND o.status = 'active'
                            ) THEN
                                RAISE EXCEPTION 'Security audit append rejected: active organization % does not exist', p_organization_id;
                            END IF;

                            SELECT om.status INTO v_membership_status
                            FROM public.organization_memberships AS om
                            WHERE om.organization_id = p_organization_id
                              AND om.user_id = p_user_id;

                            IF v_membership_status IS NULL OR v_membership_status <> 'active' THEN
                                RAISE EXCEPTION 'Security audit append rejected: user % lacks active membership in organization %',
                                    p_user_id, p_organization_id;
                            END IF;
                        END IF;
                    ELSIF session_user = 'jyxia_auth' AND v_ctx_state_hash IS NOT NULL THEN
                        IF v_ctx_state_hash !~ '^[0-9a-f]{64}$' THEN
                            RAISE EXCEPTION 'Security audit append rejected: malformed oidc_state_hash context';
                        END IF;

                        SELECT oas.issuer, oas.consumed_at, oas.expires_at
                        INTO v_oas_issuer, v_oas_consumed_at, v_oas_expires_at
                        FROM public.oidc_auth_states AS oas
                        WHERE oas.state_hash = v_ctx_state_hash;

                        IF v_oas_issuer IS NULL OR v_oas_expires_at <= v_now THEN
                            RAISE EXCEPTION 'Security audit append rejected: oidc_state_hash does not match an active OIDC transaction';
                        END IF;

                        IF p_organization_id IS NOT NULL OR p_session_id IS NOT NULL THEN
                            RAISE EXCEPTION 'Security audit append rejected: pre-session OIDC transaction cannot bind organization_id or session_id';
                        END IF;

                        IF p_issuer IS NULL OR p_issuer <> v_oas_issuer THEN
                            RAISE EXCEPTION 'Security audit append rejected: issuer mismatch against OIDC transaction state';
                        END IF;

                        IF p_event_type NOT IN (
                            'OIDC_LOGIN_STARTED',
                            'OIDC_CALLBACK_FAILED',
                            'OIDC_PROVIDER_UNAVAILABLE',
                            'OIDC_TOKEN_OR_MFA_REJECTED',
                            'AUTH_IDENTITY_UNBOUND',
                            'AUTH_IDENTITY_DISABLED',
                            'AUTH_NO_ACTIVE_MEMBERSHIP'
                        ) THEN
                            RAISE EXCEPTION 'Security audit append rejected: event_type % is not permitted in pre-session OIDC state context', p_event_type;
                        END IF;

                        IF p_event_type IN ('AUTH_IDENTITY_DISABLED', 'AUTH_NO_ACTIVE_MEMBERSHIP') THEN
                            IF v_oas_consumed_at IS NULL OR p_user_id IS NULL OR v_ctx_user IS NULL OR p_user_id <> v_ctx_user THEN
                                RAISE EXCEPTION 'Security audit append rejected: pre-session identity status event requires consumed state and matching user context';
                            END IF;

                            SELECT ei.user_id INTO v_resolved_user_id
                            FROM public.external_identities AS ei
                            WHERE ei.issuer = v_ctx_issuer
                              AND ei.subject = v_ctx_subject;

                            IF v_resolved_user_id IS NULL OR v_resolved_user_id <> p_user_id THEN
                                RAISE EXCEPTION 'Security audit append rejected: user_id does not match verified external identity in callback';
                            END IF;
                        ELSE
                            IF p_user_id IS NOT NULL THEN
                                RAISE EXCEPTION 'Security audit append rejected: pre-identity OIDC event cannot specify user_id';
                            END IF;
                        END IF;
                    ELSE
                        RAISE EXCEPTION 'Security audit append rejected: runtime role cannot append events without authorized session or OIDC handshake proof';
                    END IF;
                ELSE
                    IF p_organization_id IS NOT NULL THEN
                        IF v_ctx_org IS NULL OR p_organization_id <> v_ctx_org THEN
                            RAISE EXCEPTION 'Security audit append rejected: organization_id (%) does not match active context (%)',
                                p_organization_id, COALESCE(v_ctx_org, '<null>');
                        END IF;
                        IF NOT EXISTS (SELECT 1 FROM public.organizations AS o WHERE o.id = p_organization_id) THEN
                            RAISE EXCEPTION 'Security audit append rejected: organization % does not exist', p_organization_id;
                        END IF;
                    END IF;

                    IF p_user_id IS NOT NULL THEN
                        IF v_ctx_user IS NULL OR p_user_id <> v_ctx_user THEN
                            RAISE EXCEPTION 'Security audit append rejected: user_id (%) does not match active context (%)',
                                p_user_id, COALESCE(v_ctx_user, '<null>');
                        END IF;
                        IF NOT EXISTS (SELECT 1 FROM public.users AS u WHERE u.id = p_user_id) THEN
                            RAISE EXCEPTION 'Security audit append rejected: user % does not exist', p_user_id;
                        END IF;
                    END IF;

                    IF p_organization_id IS NOT NULL AND p_user_id IS NOT NULL THEN
                        IF NOT EXISTS (
                            SELECT 1
                            FROM public.organization_memberships AS om
                            WHERE om.organization_id = p_organization_id
                              AND om.user_id = p_user_id
                              AND om.status = 'active'
                        ) THEN
                            RAISE EXCEPTION 'Security audit append rejected: user % lacks active membership in organization %',
                                p_user_id, p_organization_id;
                        END IF;
                    END IF;
                END IF;

                PERFORM pg_catalog.pg_advisory_xact_lock(9021042);

                SELECT COALESCE(MAX(sae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.security_auth_events AS sae;

                IF p_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Security audit sequence mismatch: expected %, got %', v_expected_seq, p_sequence_number;
                END IF;

                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT sae.event_hash INTO v_expected_prev
                    FROM public.security_auth_events AS sae
                    WHERE sae.sequence_number = v_expected_seq - 1;
                END IF;

                IF p_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Security audit prev_event_hash mismatch for sequence %', p_sequence_number;
                END IF;

                v_canonical_envelope := pg_catalog.jsonb_build_object(
                    'schema_version', p_schema_version,
                    'sequence_number', p_sequence_number,
                    'event_type', p_event_type,
                    'outcome', p_outcome,
                    'user_id', p_user_id,
                    'organization_id', p_organization_id,
                    'issuer', p_issuer,
                    'subject_hash', p_subject_hash,
                    'session_id', p_session_id,
                    'correlation_id', p_correlation_id,
                    'reason_code', p_reason_code,
                    'created_at', pg_catalog.to_char(p_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                    'payload_json', v_payload_jsonb,
                    'prev_event_hash', p_prev_event_hash
                );
                v_canonical_text := public.jyxia_canonical_json_ascii(v_canonical_envelope);
                v_computed_hash := pg_catalog.encode(
                    pg_catalog.sha256(pg_catalog.convert_to(v_canonical_text, 'UTF8')),
                    'hex'
                );

                IF p_event_hash <> v_computed_hash THEN
                    RAISE EXCEPTION 'Security audit event_hash mismatch: canonical SHA-256 verification failed for sequence %', p_sequence_number;
                END IF;

                INSERT INTO public.security_auth_events (
                    id,
                    schema_version,
                    sequence_number,
                    event_type,
                    outcome,
                    user_id,
                    organization_id,
                    issuer,
                    subject_hash,
                    session_id,
                    correlation_id,
                    reason_code,
                    payload_json,
                    prev_event_hash,
                    event_hash,
                    created_at
                ) VALUES (
                    p_id,
                    p_schema_version,
                    p_sequence_number,
                    p_event_type,
                    p_outcome,
                    p_user_id,
                    p_organization_id,
                    p_issuer,
                    p_subject_hash,
                    p_session_id,
                    p_correlation_id,
                    p_reason_code,
                    v_payload_jsonb,
                    p_prev_event_hash,
                    p_event_hash,
                    p_created_at
                );
            END;
            $$;
            """
        )
    )

    # 8. Update RLS policies to isolate jyxia_app, jyxia_auth, and jyxia_worker strictly.
    op.execute(
        sa.text(
            "DROP POLICY IF EXISTS p_org_memberships_tenant_or_self ON public.organization_memberships;"
        )
    )
    op.execute(
        sa.text(
            "DROP POLICY IF EXISTS p_org_memberships_jyxia_auth ON public.organization_memberships;"
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_org_memberships_tenant_or_self ON public.organization_memberships
            USING (
                CASE
                    WHEN current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker') THEN (
                        (
                            NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                            AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
                        )
                        OR (
                            NULLIF(pg_catalog.current_setting('app.current_user_id', true), '') IS NOT NULL
                            AND user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')
                        )
                    )
                    WHEN current_user = 'jyxia_app' THEN (
                        (
                            NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                            AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
                            AND public.jyxia_is_current_session_authorized_for_organization(organization_id)
                        )
                        OR public.jyxia_is_current_session_authorized_for_user(user_id)
                    )
                    ELSE FALSE
                END
            )
            WITH CHECK (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
                AND NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
            );
            """
        )
    )

    for table_name in _OPERATIONAL_AND_ORG_AUDIT_TABLES:
        op.execute(
            sa.text(f"DROP POLICY IF EXISTS p_{table_name}_tenant_isolation ON public.{table_name};")
        )
        op.execute(
            sa.text(
                f"""
                CREATE POLICY p_{table_name}_tenant_isolation ON public.{table_name}
                USING (
                    NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                    AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
                    AND (
                        CASE
                            WHEN current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker') THEN TRUE
                            WHEN current_user = 'jyxia_app' THEN public.jyxia_is_current_session_authorized_for_organization(organization_id)
                            ELSE FALSE
                        END
                    )
                )
                WITH CHECK (
                    NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                    AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
                    AND (
                        CASE
                            WHEN current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker') THEN TRUE
                            WHEN current_user = 'jyxia_app' THEN public.jyxia_is_current_session_authorized_for_organization(organization_id)
                            ELSE FALSE
                        END
                    )
                );
                """
            )
        )

    op.execute(
        sa.text(
            "DROP POLICY IF EXISTS p_security_auth_events_tenant_isolation ON public.security_auth_events;"
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_security_auth_events_tenant_isolation ON public.security_auth_events
            USING (
                CASE
                    WHEN current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker') THEN TRUE
                    WHEN current_user = 'jyxia_app' THEN (
                        NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                        AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
                        AND public.jyxia_is_current_session_authorized_for_organization(organization_id)
                    )
                    ELSE FALSE
                END
            )
            WITH CHECK (
                CASE
                    WHEN current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker') THEN TRUE
                    ELSE FALSE
                END
            );
            """
        )
    )

    # auth_sessions RLS policies
    op.execute(sa.text("DROP POLICY IF EXISTS p_auth_sessions_select ON public.auth_sessions;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_auth_sessions_insert ON public.auth_sessions;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_auth_sessions_insert_jyxia_auth ON public.auth_sessions;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_auth_sessions_update ON public.auth_sessions;"))
    op.execute(
        sa.text(
            """
            CREATE POLICY p_auth_sessions_select ON public.auth_sessions
            FOR SELECT
            USING (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
                OR (
                    current_user IN ('jyxia_app', 'jyxia_auth')
                    AND NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '') IS NOT NULL
                    AND session_token_hash = NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '')
                    AND revoked_at IS NULL
                    AND idle_expires_at > pg_catalog.clock_timestamp()
                    AND absolute_expires_at > pg_catalog.clock_timestamp()
                )
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_auth_sessions_insert ON public.auth_sessions
            FOR INSERT
            WITH CHECK (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_auth_sessions_update ON public.auth_sessions
            FOR UPDATE
            USING (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
            )
            WITH CHECK (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
            );
            """
        )
    )

    # external_identities RLS policies
    op.execute(sa.text("DROP POLICY IF EXISTS p_external_identities_select ON public.external_identities;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_external_identities_select_jyxia_auth ON public.external_identities;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_external_identities_insert ON public.external_identities;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_external_identities_update ON public.external_identities;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_external_identities_update_jyxia_auth ON public.external_identities;"))
    op.execute(
        sa.text(
            """
            CREATE POLICY p_external_identities_select ON public.external_identities
            FOR SELECT
            USING (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
                OR (
                    current_user = 'jyxia_app'
                    AND public.jyxia_is_session_authorized_for_identity(external_identities.id)
                )
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_external_identities_insert ON public.external_identities
            FOR INSERT
            WITH CHECK (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_external_identities_update ON public.external_identities
            FOR UPDATE
            USING (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
            )
            WITH CHECK (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
            );
            """
        )
    )

    # oidc_auth_states RLS policies
    op.execute(sa.text("DROP POLICY IF EXISTS p_oidc_auth_states_select ON public.oidc_auth_states;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_oidc_auth_states_insert ON public.oidc_auth_states;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_oidc_auth_states_update ON public.oidc_auth_states;"))
    op.execute(
        sa.text(
            """
            CREATE POLICY p_oidc_auth_states_select ON public.oidc_auth_states
            FOR SELECT
            USING (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
                OR (
                    current_user = 'jyxia_auth'
                    AND NULLIF(pg_catalog.current_setting('app.current_oidc_state_hash', true), '') IS NOT NULL
                    AND state_hash = NULLIF(pg_catalog.current_setting('app.current_oidc_state_hash', true), '')
                    AND consumed_at IS NULL
                    AND expires_at > pg_catalog.clock_timestamp()
                )
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_oidc_auth_states_insert ON public.oidc_auth_states
            FOR INSERT
            WITH CHECK (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
                OR (
                    current_user = 'jyxia_auth'
                    AND NULLIF(pg_catalog.current_setting('app.current_oidc_state_hash', true), '') IS NOT NULL
                    AND state_hash = NULLIF(pg_catalog.current_setting('app.current_oidc_state_hash', true), '')
                    AND consumed_at IS NULL
                    AND expires_at > pg_catalog.clock_timestamp()
                )
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_oidc_auth_states_update ON public.oidc_auth_states
            FOR UPDATE
            USING (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
            )
            WITH CHECK (
                current_user NOT IN ('jyxia_app', 'jyxia_auth', 'jyxia_worker')
            );
            """
        )
    )

    # 9. Apply strict least-privilege table and function GRANTs / REVOKEs for jyxia_app, jyxia_auth, jyxia_worker.
    op.execute(
        sa.text(
            """
            DO $$
            BEGIN
                REVOKE ALL ON FUNCTION public.jyxia_canonical_json_ascii(jsonb) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_touch_auth_session(varchar, timestamptz, timestamptz) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_rotate_auth_session(varchar, varchar, varchar, varchar, varchar, timestamptz, timestamptz) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_purge_expired_oidc_auth_states(timestamptz) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_get_org_audit_head(varchar) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_is_current_session_authorized_for_organization(varchar) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_is_current_session_authorized_for_user(varchar) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_is_session_authorized_for_identity(varchar) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_is_valid_oidc_callback_for_user(varchar) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_is_valid_oidc_callback_lookup(varchar, varchar) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_consume_oidc_auth_state(varchar, timestamptz) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_finalize_oidc_auth_state(varchar) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_revoke_auth_session(varchar, varchar, timestamptz) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_append_audit_event(
                    varchar, varchar, varchar, integer, varchar, varchar, varchar, varchar, text, varchar, varchar, timestamptz
                ) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_append_security_event(
                    varchar, varchar, integer, varchar, varchar, varchar, varchar, varchar, varchar, varchar, varchar, varchar, text, varchar, varchar, timestamptz
                ) FROM PUBLIC;

                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_worker') THEN
                    REVOKE ALL ON FUNCTION public.jyxia_canonical_json_ascii(jsonb) FROM jyxia_worker;
                    REVOKE ALL ON FUNCTION public.jyxia_touch_auth_session(varchar, timestamptz, timestamptz) FROM jyxia_worker;
                    REVOKE ALL ON FUNCTION public.jyxia_rotate_auth_session(varchar, varchar, varchar, varchar, varchar, timestamptz, timestamptz) FROM jyxia_worker;
                    REVOKE ALL ON FUNCTION public.jyxia_purge_expired_oidc_auth_states(timestamptz) FROM jyxia_worker;
                    REVOKE ALL ON FUNCTION public.jyxia_get_org_audit_head(varchar) FROM jyxia_worker;
                END IF;

                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_app') THEN
                    -- JYXIA-AUD-001: jyxia_app MUST NOT directly INSERT, UPDATE, DELETE, or TRUNCATE auth_sessions.
                    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.auth_sessions FROM jyxia_app;
                    GRANT SELECT ON TABLE public.auth_sessions TO jyxia_app;

                    -- JYXIA-AUD-002: jyxia_app MUST NOT touch oidc_auth_states or update external_identities.
                    REVOKE ALL ON TABLE public.oidc_auth_states FROM jyxia_app;
                    REVOKE UPDATE ON TABLE public.external_identities FROM jyxia_app;
                    GRANT SELECT ON TABLE public.external_identities TO jyxia_app;

                    REVOKE ALL ON FUNCTION public.jyxia_consume_oidc_auth_state(varchar, timestamptz) FROM jyxia_app;
                    REVOKE ALL ON FUNCTION public.jyxia_finalize_oidc_auth_state(varchar) FROM jyxia_app;
                    REVOKE ALL ON FUNCTION public.jyxia_purge_expired_oidc_auth_states(timestamptz) FROM jyxia_app;
                    REVOKE ALL ON FUNCTION public.jyxia_is_valid_oidc_callback_lookup(varchar, varchar) FROM jyxia_app;
                    REVOKE ALL ON FUNCTION public.jyxia_is_valid_oidc_callback_for_user(varchar) FROM jyxia_app;
                    REVOKE ALL ON FUNCTION public.jyxia_canonical_json_ascii(jsonb) FROM jyxia_app;

                    GRANT EXECUTE ON FUNCTION public.jyxia_touch_auth_session(varchar, timestamptz, timestamptz) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_rotate_auth_session(varchar, varchar, varchar, varchar, varchar, timestamptz, timestamptz) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_revoke_auth_session(varchar, varchar, timestamptz) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_get_org_audit_head(varchar) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_current_session_authorized_for_organization(varchar) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_current_session_authorized_for_user(varchar) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_session_authorized_for_identity(varchar) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_get_security_audit_head() TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_append_audit_event(
                        varchar, varchar, varchar, integer, varchar, varchar, varchar, varchar, text, varchar, varchar, timestamptz
                    ) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_append_security_event(
                        varchar, varchar, integer, varchar, varchar, varchar, varchar, varchar, varchar, varchar, varchar, varchar, text, varchar, varchar, timestamptz
                    ) TO jyxia_app;
                END IF;

                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_auth') THEN
                    REVOKE ALL ON SCHEMA public FROM jyxia_auth;
                    GRANT USAGE ON SCHEMA public TO jyxia_auth;
                    REVOKE ALL ON ALL TABLES IN SCHEMA public FROM jyxia_auth;
                    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM jyxia_auth;

                    -- Scoped read/write strictly for OIDC handshake, callback lookup, and session creation.
                    GRANT SELECT ON TABLE
                        public.users,
                        public.organizations,
                        public.organization_memberships,
                        public.external_identities
                    TO jyxia_auth;
                    GRANT UPDATE (last_authenticated_at, updated_at) ON TABLE public.external_identities TO jyxia_auth;
                    GRANT SELECT, INSERT ON TABLE
                        public.oidc_auth_states,
                        public.auth_sessions
                    TO jyxia_auth;

                    GRANT EXECUTE ON FUNCTION public.jyxia_consume_oidc_auth_state(varchar, timestamptz) TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_finalize_oidc_auth_state(varchar) TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_purge_expired_oidc_auth_states(timestamptz) TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_valid_oidc_callback_lookup(varchar, varchar) TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_valid_oidc_callback_for_user(varchar) TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_session_authorized_for_identity(varchar) TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_current_session_authorized_for_organization(varchar) TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_current_session_authorized_for_user(varchar) TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_get_security_audit_head() TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_get_org_audit_head(varchar) TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_append_security_event(
                        varchar, varchar, integer, varchar, varchar, varchar, varchar, varchar, varchar, varchar, varchar, varchar, text, varchar, varchar, timestamptz
                    ) TO jyxia_auth;
                    GRANT EXECUTE ON FUNCTION public.jyxia_append_audit_event(
                        varchar, varchar, varchar, integer, varchar, varchar, varchar, varchar, text, varchar, varchar, timestamptz
                    ) TO jyxia_auth;

                    -- Role-scoped RLS policies strictly for jyxia_auth so jyxia_app never references OIDC callback helpers.
                    EXECUTE $pol$
                        CREATE POLICY p_org_memberships_jyxia_auth ON public.organization_memberships
                        FOR SELECT TO jyxia_auth
                        USING (
                            public.jyxia_is_valid_oidc_callback_for_user(user_id)
                            OR public.jyxia_is_current_session_authorized_for_user(user_id)
                        )
                    $pol$;

                    EXECUTE $pol$
                        CREATE POLICY p_auth_sessions_insert_jyxia_auth ON public.auth_sessions
                        FOR INSERT TO jyxia_auth
                        WITH CHECK (
                            NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '') IS NOT NULL
                            AND session_token_hash = NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '')
                            AND revoked_at IS NULL
                            AND mfa_verified_at IS NOT NULL
                            AND length(pg_catalog.btrim(COALESCE(acr, ''))) >= 1
                            AND idle_expires_at > pg_catalog.clock_timestamp()
                            AND absolute_expires_at > pg_catalog.clock_timestamp()
                            AND public.jyxia_is_valid_oidc_callback_for_user(auth_sessions.user_id)
                            AND EXISTS (
                                SELECT 1
                                FROM public.external_identities AS ei
                                WHERE ei.id = auth_sessions.external_identity_id
                                  AND ei.user_id = auth_sessions.user_id
                                  AND ei.status = 'active'
                            )
                            AND (
                                auth_sessions.active_organization_id IS NULL
                                OR EXISTS (
                                    SELECT 1
                                    FROM public.organization_memberships AS om
                                    JOIN public.organizations AS o ON o.id = om.organization_id
                                    WHERE om.organization_id = auth_sessions.active_organization_id
                                      AND om.user_id = auth_sessions.user_id
                                      AND om.status = 'active'
                                      AND o.status = 'active'
                                )
                            )
                        )
                    $pol$;

                    EXECUTE $pol$
                        CREATE POLICY p_external_identities_select_jyxia_auth ON public.external_identities
                        FOR SELECT TO jyxia_auth
                        USING (
                            public.jyxia_is_session_authorized_for_identity(external_identities.id)
                            OR public.jyxia_is_valid_oidc_callback_lookup(external_identities.issuer, external_identities.subject)
                        )
                    $pol$;

                    EXECUTE $pol$
                        CREATE POLICY p_external_identities_update_jyxia_auth ON public.external_identities
                        FOR UPDATE TO jyxia_auth
                        USING (
                            public.jyxia_is_session_authorized_for_identity(external_identities.id)
                            OR public.jyxia_is_valid_oidc_callback_lookup(external_identities.issuer, external_identities.subject)
                        )
                        WITH CHECK (
                            public.jyxia_is_session_authorized_for_identity(external_identities.id)
                            OR public.jyxia_is_valid_oidc_callback_lookup(external_identities.issuer, external_identities.subject)
                        )
                    $pol$;
                END IF;
            END
            $$;
            """
        )
    )


def _downgrade_pg() -> None:
    # 1. Revoke jyxia_auth privileges and restore 0012 jyxia_app grants.
    op.execute(
        sa.text(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_auth') THEN
                    REVOKE ALL ON ALL TABLES IN SCHEMA public FROM jyxia_auth;
                    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM jyxia_auth;
                END IF;

                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_app') THEN
                    REVOKE ALL ON FUNCTION public.jyxia_touch_auth_session(varchar, timestamptz, timestamptz) FROM jyxia_app;
                    REVOKE ALL ON FUNCTION public.jyxia_rotate_auth_session(varchar, varchar, varchar, varchar, varchar, timestamptz, timestamptz) FROM jyxia_app;
                    REVOKE ALL ON FUNCTION public.jyxia_get_org_audit_head(varchar) FROM jyxia_app;

                    GRANT SELECT, INSERT, UPDATE ON TABLE public.oidc_auth_states, public.auth_sessions TO jyxia_app;
                    GRANT SELECT ON TABLE public.external_identities TO jyxia_app;
                    GRANT UPDATE (last_authenticated_at, updated_at) ON TABLE public.external_identities TO jyxia_app;

                    GRANT EXECUTE ON FUNCTION public.jyxia_consume_oidc_auth_state(varchar, timestamptz) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_finalize_oidc_auth_state(varchar) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_valid_oidc_callback_lookup(varchar, varchar) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_valid_oidc_callback_for_user(varchar) TO jyxia_app;
                END IF;
            END
            $$;
            """
        )
    )

    # 2. Restore 0011/0005 RLS policies.
    op.execute(sa.text("DROP POLICY IF EXISTS p_org_memberships_jyxia_auth ON public.organization_memberships;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_auth_sessions_insert_jyxia_auth ON public.auth_sessions;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_external_identities_select_jyxia_auth ON public.external_identities;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_external_identities_update_jyxia_auth ON public.external_identities;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_oidc_auth_states_select ON public.oidc_auth_states;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_oidc_auth_states_insert ON public.oidc_auth_states;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_oidc_auth_states_update ON public.oidc_auth_states;"))
    op.execute(
        sa.text(
            """
            CREATE POLICY p_oidc_auth_states_select ON public.oidc_auth_states
            FOR SELECT
            USING (
                current_user <> 'jyxia_app'
                OR (
                    NULLIF(current_setting('app.current_oidc_state_hash', true), '') IS NOT NULL
                    AND state_hash = NULLIF(current_setting('app.current_oidc_state_hash', true), '')
                    AND consumed_at IS NULL
                    AND expires_at > now()
                )
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_oidc_auth_states_insert ON public.oidc_auth_states
            FOR INSERT
            WITH CHECK (
                current_user <> 'jyxia_app'
                OR (
                    NULLIF(current_setting('app.current_oidc_state_hash', true), '') IS NOT NULL
                    AND state_hash = NULLIF(current_setting('app.current_oidc_state_hash', true), '')
                    AND consumed_at IS NULL
                    AND expires_at > now()
                )
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_oidc_auth_states_update ON public.oidc_auth_states
            FOR UPDATE
            USING (
                current_user <> 'jyxia_app'
                OR (
                    NULLIF(current_setting('app.current_oidc_state_hash', true), '') IS NOT NULL
                    AND state_hash = NULLIF(current_setting('app.current_oidc_state_hash', true), '')
                    AND consumed_at IS NULL
                    AND expires_at > now()
                )
            )
            WITH CHECK (
                current_user <> 'jyxia_app'
                OR (
                    NULLIF(current_setting('app.current_oidc_state_hash', true), '') IS NOT NULL
                    AND state_hash = NULLIF(current_setting('app.current_oidc_state_hash', true), '')
                    AND consumed_at IS NOT NULL
                    AND expires_at > now()
                )
            );
            """
        )
    )

    op.execute(sa.text("DROP POLICY IF EXISTS p_external_identities_select ON public.external_identities;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_external_identities_insert ON public.external_identities;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_external_identities_update ON public.external_identities;"))
    op.execute(
        sa.text(
            """
            CREATE POLICY p_external_identities_select ON public.external_identities
            FOR SELECT
            USING (
                current_user <> 'jyxia_app'
                OR public.jyxia_is_session_authorized_for_identity(external_identities.id)
                OR public.jyxia_is_valid_oidc_callback_lookup(external_identities.issuer, external_identities.subject)
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_external_identities_insert ON public.external_identities
            FOR INSERT
            WITH CHECK (current_user <> 'jyxia_app');
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_external_identities_update ON public.external_identities
            FOR UPDATE
            USING (
                current_user <> 'jyxia_app'
                OR public.jyxia_is_session_authorized_for_identity(external_identities.id)
                OR public.jyxia_is_valid_oidc_callback_lookup(external_identities.issuer, external_identities.subject)
            )
            WITH CHECK (
                current_user <> 'jyxia_app'
                OR public.jyxia_is_session_authorized_for_identity(external_identities.id)
                OR public.jyxia_is_valid_oidc_callback_lookup(external_identities.issuer, external_identities.subject)
            );
            """
        )
    )

    op.execute(sa.text("DROP POLICY IF EXISTS p_auth_sessions_select ON public.auth_sessions;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_auth_sessions_insert ON public.auth_sessions;"))
    op.execute(sa.text("DROP POLICY IF EXISTS p_auth_sessions_update ON public.auth_sessions;"))
    op.execute(
        sa.text(
            """
            CREATE POLICY p_auth_sessions_select ON public.auth_sessions
            FOR SELECT
            USING (
                current_user <> 'jyxia_app'
                OR (
                    NULLIF(current_setting('app.current_session_token_hash', true), '') IS NOT NULL
                    AND session_token_hash = NULLIF(current_setting('app.current_session_token_hash', true), '')
                    AND revoked_at IS NULL
                    AND idle_expires_at > now()
                    AND absolute_expires_at > now()
                )
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_auth_sessions_insert ON public.auth_sessions
            FOR INSERT
            WITH CHECK (
                current_user <> 'jyxia_app'
                OR (
                    NULLIF(current_setting('app.current_session_token_hash', true), '') IS NOT NULL
                    AND session_token_hash = NULLIF(current_setting('app.current_session_token_hash', true), '')
                    AND revoked_at IS NULL
                    AND idle_expires_at > now()
                    AND absolute_expires_at > now()
                    AND EXISTS (
                        SELECT 1
                        FROM public.users AS u
                        WHERE u.id = auth_sessions.user_id
                          AND u.is_active = TRUE
                    )
                    AND EXISTS (
                        SELECT 1
                        FROM public.external_identities AS ei
                        WHERE ei.id = auth_sessions.external_identity_id
                          AND ei.user_id = auth_sessions.user_id
                          AND ei.status = 'active'
                    )
                    AND (
                        auth_sessions.active_organization_id IS NULL
                        OR EXISTS (
                            SELECT 1
                            FROM public.organization_memberships AS om
                            JOIN public.organizations AS o ON o.id = om.organization_id
                            WHERE om.organization_id = auth_sessions.active_organization_id
                              AND om.user_id = auth_sessions.user_id
                              AND om.status = 'active'
                              AND o.status = 'active'
                        )
                    )
                )
            );
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_auth_sessions_update ON public.auth_sessions
            FOR UPDATE
            USING (
                current_user <> 'jyxia_app'
                OR (
                    NULLIF(current_setting('app.current_session_token_hash', true), '') IS NOT NULL
                    AND session_token_hash = NULLIF(current_setting('app.current_session_token_hash', true), '')
                    AND revoked_at IS NULL
                    AND idle_expires_at > now()
                    AND absolute_expires_at > now()
                )
            )
            WITH CHECK (
                current_user <> 'jyxia_app'
                OR (
                    NULLIF(current_setting('app.current_session_token_hash', true), '') IS NOT NULL
                    AND session_token_hash = NULLIF(current_setting('app.current_session_token_hash', true), '')
                )
            );
            """
        )
    )

    op.execute(
        sa.text(
            "DROP POLICY IF EXISTS p_security_auth_events_tenant_isolation ON public.security_auth_events;"
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_security_auth_events_tenant_isolation ON public.security_auth_events
            USING (
                CASE
                    WHEN current_user NOT IN ('jyxia_app', 'jyxia_worker') THEN TRUE
                    WHEN current_user = 'jyxia_app' THEN (
                        NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                        AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
                        AND public.jyxia_is_current_session_authorized_for_organization(organization_id)
                    )
                    ELSE FALSE
                END
            )
            WITH CHECK (
                CASE
                    WHEN current_user NOT IN ('jyxia_app', 'jyxia_worker') THEN TRUE
                    ELSE FALSE
                END
            );
            """
        )
    )

    for table_name in reversed(_OPERATIONAL_AND_ORG_AUDIT_TABLES):
        op.execute(
            sa.text(f"DROP POLICY IF EXISTS p_{table_name}_tenant_isolation ON public.{table_name};")
        )
        op.execute(
            sa.text(
                f"""
                CREATE POLICY p_{table_name}_tenant_isolation ON public.{table_name}
                USING (
                    NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                    AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
                    AND (
                        CASE
                            WHEN current_user NOT IN ('jyxia_app', 'jyxia_worker') THEN TRUE
                            WHEN current_user = 'jyxia_app' THEN public.jyxia_is_current_session_authorized_for_organization(organization_id)
                            ELSE FALSE
                        END
                    )
                )
                WITH CHECK (
                    NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                    AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
                    AND (
                        CASE
                            WHEN current_user NOT IN ('jyxia_app', 'jyxia_worker') THEN TRUE
                            WHEN current_user = 'jyxia_app' THEN public.jyxia_is_current_session_authorized_for_organization(organization_id)
                            ELSE FALSE
                        END
                    )
                );
                """
            )
        )

    op.execute(
        sa.text(
            "DROP POLICY IF EXISTS p_org_memberships_tenant_or_self ON public.organization_memberships;"
        )
    )
    op.execute(
        sa.text(
            """
            CREATE POLICY p_org_memberships_tenant_or_self ON public.organization_memberships
            USING (
                CASE
                    WHEN current_user NOT IN ('jyxia_app', 'jyxia_worker') THEN (
                        (
                            NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                            AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
                        )
                        OR (
                            NULLIF(pg_catalog.current_setting('app.current_user_id', true), '') IS NOT NULL
                            AND user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')
                        )
                    )
                    WHEN current_user = 'jyxia_app' THEN (
                        (
                            NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                            AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
                            AND public.jyxia_is_current_session_authorized_for_organization(organization_id)
                        )
                        OR public.jyxia_is_current_session_authorized_for_user(user_id)
                        OR public.jyxia_is_valid_oidc_callback_for_user(user_id)
                    )
                    ELSE FALSE
                END
            )
            WITH CHECK (
                current_user NOT IN ('jyxia_app', 'jyxia_worker')
                AND NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '') IS NOT NULL
                AND organization_id = NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '')
            );
            """
        )
    )

    # 3. Restore 0005/0011/0012 function definitions before dropping new 0013 functions.
    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_is_current_session_authorized_for_organization(
                p_organization_id varchar
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_ctx_org_id varchar;
                v_sess_hash varchar;
                v_now timestamptz;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'auth_sessions';

                IF v_owner_role IS NULL OR (session_user <> 'jyxia_app' AND session_user <> v_owner_role) THEN
                    RAISE EXCEPTION 'Session organization authorization check rejected for session_user %', session_user;
                END IF;

                IF p_organization_id IS NULL OR length(pg_catalog.btrim(p_organization_id)) = 0 THEN
                    RETURN FALSE;
                END IF;

                v_ctx_org_id := NULLIF(pg_catalog.current_setting('app.current_organization_id', true), '');
                IF v_ctx_org_id IS NULL OR v_ctx_org_id <> p_organization_id THEN
                    RETURN FALSE;
                END IF;

                v_sess_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                IF v_sess_hash IS NULL OR v_sess_hash !~ '^[0-9a-f]{64}$' THEN
                    RETURN FALSE;
                END IF;

                v_now := pg_catalog.clock_timestamp();

                RETURN EXISTS (
                    SELECT 1
                    FROM public.auth_sessions AS s
                    JOIN public.users AS u ON u.id = s.user_id
                    JOIN public.external_identities AS ei ON ei.id = s.external_identity_id AND ei.user_id = u.id
                    JOIN public.organization_memberships AS om ON om.organization_id = p_organization_id AND om.user_id = u.id
                    JOIN public.organizations AS o ON o.id = om.organization_id
                    WHERE s.session_token_hash = v_sess_hash
                      AND s.active_organization_id IS NOT NULL
                      AND s.active_organization_id = p_organization_id
                      AND s.revoked_at IS NULL
                      AND s.mfa_verified_at IS NOT NULL
                      AND length(pg_catalog.btrim(COALESCE(s.acr, ''))) >= 1
                      AND s.idle_expires_at > v_now
                      AND s.absolute_expires_at > v_now
                      AND u.is_active = TRUE
                      AND ei.status = 'active'
                      AND om.status = 'active'
                      AND o.status = 'active'
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_is_current_session_authorized_for_user(
                p_user_id varchar
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_curr_hash varchar;
                v_prev_hash varchar;
                v_now timestamptz;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'auth_sessions';

                IF v_owner_role IS NULL OR (session_user <> 'jyxia_app' AND session_user <> v_owner_role) THEN
                    RAISE EXCEPTION 'Session user authorization check rejected for session_user %', session_user;
                END IF;

                IF p_user_id IS NULL OR length(pg_catalog.btrim(p_user_id)) = 0 THEN
                    RETURN FALSE;
                END IF;

                v_curr_hash := NULLIF(pg_catalog.current_setting('app.current_session_token_hash', true), '');
                v_prev_hash := NULLIF(pg_catalog.current_setting('app.current_prev_session_token_hash', true), '');

                IF (v_curr_hash IS NULL OR v_curr_hash !~ '^[0-9a-f]{64}$')
                   AND (v_prev_hash IS NULL OR v_prev_hash !~ '^[0-9a-f]{64}$') THEN
                    RETURN FALSE;
                END IF;

                v_now := pg_catalog.clock_timestamp();

                RETURN EXISTS (
                    SELECT 1
                    FROM public.auth_sessions AS s
                    JOIN public.users AS u ON u.id = s.user_id
                    JOIN public.external_identities AS ei ON ei.id = s.external_identity_id AND ei.user_id = u.id
                    WHERE s.user_id = p_user_id
                      AND s.revoked_at IS NULL
                      AND s.mfa_verified_at IS NOT NULL
                      AND length(pg_catalog.btrim(COALESCE(s.acr, ''))) >= 1
                      AND s.idle_expires_at > v_now
                      AND s.absolute_expires_at > v_now
                      AND u.is_active = TRUE
                      AND ei.status = 'active'
                      AND (
                          (v_curr_hash IS NOT NULL AND v_curr_hash ~ '^[0-9a-f]{64}$' AND s.session_token_hash = v_curr_hash)
                          OR (v_prev_hash IS NOT NULL AND v_prev_hash ~ '^[0-9a-f]{64}$' AND s.session_token_hash = v_prev_hash)
                      )
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_is_valid_oidc_callback_for_user(
                p_user_id varchar
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_oidc_state_hash varchar;
                v_oidc_issuer varchar;
                v_oidc_subject varchar;
                v_now timestamptz;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'oidc_auth_states';

                IF v_owner_role IS NULL OR (session_user <> 'jyxia_app' AND session_user <> v_owner_role) THEN
                    RAISE EXCEPTION 'OIDC callback user check rejected for session_user %', session_user;
                END IF;

                IF p_user_id IS NULL OR length(pg_catalog.btrim(p_user_id)) = 0 THEN
                    RETURN FALSE;
                END IF;

                v_oidc_state_hash := NULLIF(pg_catalog.current_setting('app.current_oidc_state_hash', true), '');
                v_oidc_issuer := NULLIF(pg_catalog.current_setting('app.current_oidc_issuer', true), '');
                v_oidc_subject := NULLIF(pg_catalog.current_setting('app.current_oidc_subject', true), '');

                IF v_oidc_state_hash IS NULL
                   OR v_oidc_state_hash !~ '^[0-9a-f]{64}$'
                   OR v_oidc_issuer IS NULL
                   OR v_oidc_subject IS NULL THEN
                    RETURN FALSE;
                END IF;

                v_now := pg_catalog.clock_timestamp();

                RETURN EXISTS (
                    SELECT 1
                    FROM public.oidc_auth_states AS oas
                    JOIN public.external_identities AS ei ON ei.issuer = oas.issuer AND ei.subject = v_oidc_subject
                    JOIN public.users AS u ON u.id = ei.user_id
                    WHERE oas.state_hash = v_oidc_state_hash
                      AND oas.issuer = v_oidc_issuer
                      AND oas.consumed_at IS NOT NULL
                      AND oas.expires_at > v_now
                      AND ei.user_id = p_user_id
                      AND ei.status = 'active'
                      AND u.is_active = TRUE
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_is_session_authorized_for_identity(
                p_external_identity_id varchar
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_curr_hash varchar;
                v_prev_hash varchar;
            BEGIN
                v_curr_hash := NULLIF(current_setting('app.current_session_token_hash', true), '');
                v_prev_hash := NULLIF(current_setting('app.current_prev_session_token_hash', true), '');
                IF v_curr_hash IS NULL AND v_prev_hash IS NULL THEN
                    RETURN FALSE;
                END IF;
                RETURN EXISTS (
                    SELECT 1
                    FROM public.auth_sessions AS s
                    WHERE s.external_identity_id = p_external_identity_id
                      AND s.revoked_at IS NULL
                      AND s.idle_expires_at > now()
                      AND s.absolute_expires_at > now()
                      AND (
                          (v_curr_hash IS NOT NULL AND s.session_token_hash = v_curr_hash)
                          OR (v_prev_hash IS NOT NULL AND s.session_token_hash = v_prev_hash)
                      )
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_is_valid_oidc_callback_lookup(
                p_issuer varchar,
                p_subject varchar
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_state_hash varchar;
                v_issuer varchar;
                v_subject varchar;
            BEGIN
                v_state_hash := NULLIF(current_setting('app.current_oidc_state_hash', true), '');
                v_issuer := NULLIF(current_setting('app.current_oidc_issuer', true), '');
                v_subject := NULLIF(current_setting('app.current_oidc_subject', true), '');
                IF v_state_hash IS NULL OR v_state_hash !~ '^[0-9a-f]{64}$' THEN
                    RETURN FALSE;
                END IF;
                IF v_issuer IS NULL OR v_subject IS NULL THEN
                    RETURN FALSE;
                END IF;
                IF p_issuer IS NULL OR p_subject IS NULL OR p_issuer <> v_issuer OR p_subject <> v_subject THEN
                    RETURN FALSE;
                END IF;
                RETURN EXISTS (
                    SELECT 1
                    FROM public.oidc_auth_states AS oas
                    WHERE oas.state_hash = v_state_hash
                      AND oas.issuer = v_issuer
                      AND oas.consumed_at IS NOT NULL
                      AND oas.expires_at > now()
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_consume_oidc_auth_state(
                p_state_hash varchar,
                p_now timestamptz
            )
            RETURNS varchar
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_ctx_state varchar;
                v_id varchar;
            BEGIN
                v_ctx_state := NULLIF(current_setting('app.current_oidc_state_hash', true), '');
                IF p_state_hash IS NULL OR v_ctx_state IS NULL OR p_state_hash <> v_ctx_state THEN
                    RAISE EXCEPTION 'OIDC state consume rejected: state_hash mismatch against active context';
                END IF;
                UPDATE public.oidc_auth_states
                SET consumed_at = p_now
                WHERE state_hash = p_state_hash
                  AND consumed_at IS NULL
                  AND expires_at > p_now
                RETURNING id INTO v_id;
                RETURN v_id;
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_finalize_oidc_auth_state(
                p_state_hash varchar
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_ctx_state varchar;
            BEGIN
                v_ctx_state := NULLIF(current_setting('app.current_oidc_state_hash', true), '');
                IF p_state_hash IS NULL OR v_ctx_state IS NULL OR p_state_hash <> v_ctx_state THEN
                    RAISE EXCEPTION 'OIDC state finalize rejected: state_hash mismatch against active context';
                END IF;
                UPDATE public.oidc_auth_states
                SET expires_at = now()
                WHERE state_hash = p_state_hash
                  AND consumed_at IS NOT NULL
                  AND expires_at > now();
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_revoke_auth_session(
                p_session_id varchar,
                p_reason varchar,
                p_now timestamptz
            )
            RETURNS integer
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_ctx_sess_hash varchar;
                v_updated integer;
            BEGIN
                IF session_user = 'jyxia_app' THEN
                    v_ctx_sess_hash := NULLIF(current_setting('app.current_session_token_hash', true), '');
                    IF v_ctx_sess_hash IS NULL OR v_ctx_sess_hash !~ '^[0-9a-f]{64}$' THEN
                        RAISE EXCEPTION 'Session revocation rejected: missing or invalid session_token_hash proof';
                    END IF;
                    UPDATE public.auth_sessions
                    SET revoked_at = p_now,
                        revocation_reason = left(COALESCE(p_reason, 'revoked'), 120)
                    WHERE id = p_session_id
                      AND session_token_hash = v_ctx_sess_hash
                      AND revoked_at IS NULL;
                ELSE
                    UPDATE public.auth_sessions
                    SET revoked_at = p_now,
                        revocation_reason = left(COALESCE(p_reason, 'revoked'), 120)
                    WHERE id = p_session_id
                      AND revoked_at IS NULL;
                END IF;
                GET DIAGNOSTICS v_updated = ROW_COUNT;
                RETURN v_updated;
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_append_audit_event(
                p_id varchar,
                p_organization_id varchar,
                p_schema_version varchar,
                p_sequence_number integer,
                p_actor_user_id varchar,
                p_event_type varchar,
                p_target_entity_type varchar,
                p_target_entity_id varchar,
                p_payload_json text,
                p_prev_event_hash varchar,
                p_event_hash varchar,
                p_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_ctx_org varchar;
                v_ctx_user varchar;
                v_ctx_sess_hash varchar;
                v_sess_id varchar;
                v_sess_user_id varchar;
                v_sess_org_id varchar;
                v_sess_revoked_at timestamptz;
                v_sess_idle_exp timestamptz;
                v_sess_abs_exp timestamptz;
                v_sess_mfa_at timestamptz;
                v_identity_status varchar;
                v_org_exists varchar;
                v_actor_active boolean;
                v_membership_status varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
            BEGIN
                v_ctx_org := NULLIF(current_setting('app.current_organization_id', true), '');
                v_ctx_user := NULLIF(current_setting('app.current_user_id', true), '');
                v_ctx_sess_hash := NULLIF(current_setting('app.current_session_token_hash', true), '');

                IF v_ctx_org IS NULL THEN
                    RAISE EXCEPTION 'Audit append rejected: missing active organization context';
                END IF;
                IF p_organization_id IS NULL OR p_organization_id <> v_ctx_org THEN
                    RAISE EXCEPTION 'Audit append rejected: organization_id (%) does not match active context (%)',
                        COALESCE(p_organization_id, '<null>'), v_ctx_org;
                END IF;
                IF p_schema_version IS NULL OR p_schema_version <> 'jyxia.audit.v1' THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid schema_version';
                END IF;
                IF p_event_type IS NULL OR length(trim(p_event_type)) < 2 THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid event_type';
                END IF;
                IF p_target_entity_type IS NULL OR length(trim(p_target_entity_type)) < 2 THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid target_entity_type';
                END IF;
                IF p_target_entity_id IS NULL OR length(trim(p_target_entity_id)) < 1 THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid target_entity_id';
                END IF;
                IF p_prev_event_hash IS NULL OR p_prev_event_hash !~ '^[0-9a-f]{64}$' THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid prev_event_hash format';
                END IF;
                IF p_event_hash IS NULL OR p_event_hash !~ '^[0-9a-f]{64}$' THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid event_hash format';
                END IF;

                PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('audit:' || p_organization_id));
                SELECT o.id INTO v_org_exists
                FROM public.organizations AS o
                WHERE o.id = p_organization_id AND o.status = 'active'
                FOR UPDATE;

                IF v_org_exists IS NULL THEN
                    RAISE EXCEPTION 'Active organization % does not exist for audit append', p_organization_id;
                END IF;

                IF session_user = 'jyxia_app' THEN
                    IF p_actor_user_id IS NULL OR v_ctx_user IS NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: runtime role requires authenticated actor_user_id and user context';
                    END IF;
                    IF v_ctx_sess_hash IS NULL OR v_ctx_sess_hash !~ '^[0-9a-f]{64}$' THEN
                        RAISE EXCEPTION 'Audit append rejected: runtime role requires valid authenticated session_token_hash proof';
                    END IF;
                    SELECT s.id, s.user_id, s.active_organization_id, s.revoked_at,
                           s.idle_expires_at, s.absolute_expires_at, s.mfa_verified_at, ei.status
                    INTO v_sess_id, v_sess_user_id, v_sess_org_id, v_sess_revoked_at,
                         v_sess_idle_exp, v_sess_abs_exp, v_sess_mfa_at, v_identity_status
                    FROM public.auth_sessions AS s
                    JOIN public.external_identities AS ei ON ei.id = s.external_identity_id
                    WHERE s.session_token_hash = v_ctx_sess_hash;

                    IF v_sess_id IS NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: session_token_hash does not match any authenticated session';
                    END IF;
                    IF v_sess_revoked_at IS NOT NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: authenticated session has been revoked';
                    END IF;
                    IF v_sess_idle_exp <= now() OR v_sess_abs_exp <= now() THEN
                        RAISE EXCEPTION 'Audit append rejected: authenticated session has expired';
                    END IF;
                    IF v_sess_mfa_at IS NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: authenticated session lacks MFA assurance';
                    END IF;
                    IF v_identity_status <> 'active' THEN
                        RAISE EXCEPTION 'Audit append rejected: federated identity is not active';
                    END IF;
                    IF v_sess_user_id <> p_actor_user_id THEN
                        RAISE EXCEPTION 'Audit append rejected: session owner (%) does not match actor_user_id (%)', v_sess_user_id, p_actor_user_id;
                    END IF;
                    IF v_sess_org_id IS NULL OR v_sess_org_id <> p_organization_id THEN
                        RAISE EXCEPTION 'Audit append rejected: session active_organization_id (%) does not match target organization (%)', COALESCE(v_sess_org_id, '<null>'), p_organization_id;
                    END IF;
                END IF;

                IF p_actor_user_id IS NOT NULL OR v_ctx_user IS NOT NULL THEN
                    IF p_actor_user_id IS NULL OR v_ctx_user IS NULL OR p_actor_user_id <> v_ctx_user THEN
                        RAISE EXCEPTION 'Audit append rejected: actor_user_id (%) does not match active user context (%)', COALESCE(p_actor_user_id, '<null>'), COALESCE(v_ctx_user, '<null>');
                    END IF;
                    SELECT u.is_active INTO v_actor_active FROM public.users AS u WHERE u.id = p_actor_user_id;
                    IF v_actor_active IS DISTINCT FROM TRUE THEN
                        RAISE EXCEPTION 'Audit append rejected: actor % does not exist or is inactive', p_actor_user_id;
                    END IF;
                    SELECT om.status INTO v_membership_status
                    FROM public.organization_memberships AS om
                    WHERE om.organization_id = p_organization_id AND om.user_id = p_actor_user_id;
                    IF v_membership_status IS NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: actor % has no membership in organization %', p_actor_user_id, p_organization_id;
                    END IF;
                    IF v_membership_status <> 'active' THEN
                        RAISE EXCEPTION 'Audit append rejected: actor % membership in organization % is % (not active)', p_actor_user_id, p_organization_id, v_membership_status;
                    END IF;
                END IF;

                SELECT COALESCE(MAX(ae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = p_organization_id;
                IF p_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Audit sequence mismatch: expected %, got %', v_expected_seq, p_sequence_number;
                END IF;
                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_expected_prev
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = p_organization_id AND ae.sequence_number = v_expected_seq - 1;
                END IF;
                IF p_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Audit prev_event_hash mismatch for sequence %', p_sequence_number;
                END IF;

                INSERT INTO public.audit_events (
                    id, organization_id, schema_version, sequence_number, actor_user_id,
                    event_type, target_entity_type, target_entity_id, payload_json,
                    prev_event_hash, event_hash, created_at
                ) VALUES (
                    p_id, p_organization_id, p_schema_version, p_sequence_number, p_actor_user_id,
                    p_event_type, p_target_entity_type, p_target_entity_id, p_payload_json::jsonb,
                    p_prev_event_hash, p_event_hash, p_created_at
                );
            END;
            $$;
            """
        )
    )

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.jyxia_append_security_event(
                p_id varchar,
                p_schema_version varchar,
                p_sequence_number integer,
                p_event_type varchar,
                p_outcome varchar,
                p_user_id varchar,
                p_organization_id varchar,
                p_issuer varchar,
                p_subject_hash varchar,
                p_session_id varchar,
                p_correlation_id varchar,
                p_reason_code varchar,
                p_payload_json text,
                p_prev_event_hash varchar,
                p_event_hash varchar,
                p_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_ctx_org varchar;
                v_ctx_user varchar;
                v_ctx_sess_hash varchar;
                v_ctx_state_hash varchar;
                v_ctx_issuer varchar;
                v_ctx_subject varchar;
                v_sess_id varchar;
                v_sess_user_id varchar;
                v_sess_org_id varchar;
                v_sess_revoked_at timestamptz;
                v_sess_idle_exp timestamptz;
                v_sess_abs_exp timestamptz;
                v_sess_mfa_at timestamptz;
                v_user_active boolean;
                v_identity_status varchar;
                v_oas_issuer varchar;
                v_oas_consumed_at timestamptz;
                v_oas_expires_at timestamptz;
                v_resolved_user_id varchar;
                v_membership_status varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
            BEGIN
                v_ctx_org := NULLIF(current_setting('app.current_organization_id', true), '');
                v_ctx_user := NULLIF(current_setting('app.current_user_id', true), '');
                v_ctx_sess_hash := NULLIF(current_setting('app.current_session_token_hash', true), '');
                v_ctx_state_hash := NULLIF(current_setting('app.current_oidc_state_hash', true), '');
                v_ctx_issuer := NULLIF(current_setting('app.current_oidc_issuer', true), '');
                v_ctx_subject := NULLIF(current_setting('app.current_oidc_subject', true), '');

                IF p_schema_version IS NULL OR p_schema_version <> 'jyxia.sec_audit.v1' THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid schema_version';
                END IF;
                IF p_outcome IS NULL OR p_outcome NOT IN ('success', 'denied', 'failure') THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid outcome';
                END IF;
                IF p_event_type IS NULL OR length(trim(p_event_type)) < 2 THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid event_type';
                END IF;
                IF p_reason_code IS NULL OR length(trim(p_reason_code)) < 2 THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid reason_code';
                END IF;
                IF p_prev_event_hash IS NULL OR p_prev_event_hash !~ '^[0-9a-f]{64}$' THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid prev_event_hash';
                END IF;
                IF p_event_hash IS NULL OR p_event_hash !~ '^[0-9a-f]{64}$' THEN
                    RAISE EXCEPTION 'Security audit append rejected: invalid event_hash';
                END IF;

                IF session_user = 'jyxia_app' THEN
                    IF v_ctx_sess_hash IS NOT NULL THEN
                        IF v_ctx_sess_hash !~ '^[0-9a-f]{64}$' THEN
                            RAISE EXCEPTION 'Security audit append rejected: malformed session_token_hash context';
                        END IF;
                        SELECT s.id, s.user_id, s.active_organization_id, s.revoked_at,
                               s.idle_expires_at, s.absolute_expires_at, s.mfa_verified_at,
                               u.is_active, ei.status
                        INTO v_sess_id, v_sess_user_id, v_sess_org_id, v_sess_revoked_at,
                             v_sess_idle_exp, v_sess_abs_exp, v_sess_mfa_at, v_user_active, v_identity_status
                        FROM public.auth_sessions AS s
                        JOIN public.users AS u ON u.id = s.user_id
                        JOIN public.external_identities AS ei ON ei.id = s.external_identity_id
                        WHERE s.session_token_hash = v_ctx_sess_hash;

                        IF v_sess_id IS NULL THEN
                            RAISE EXCEPTION 'Security audit append rejected: session_token_hash does not match any authenticated session';
                        END IF;
                        IF p_user_id IS NULL OR v_ctx_user IS NULL OR p_user_id <> v_ctx_user OR p_user_id <> v_sess_user_id THEN
                            RAISE EXCEPTION 'Security audit append rejected: user_id does not match authenticated session owner';
                        END IF;
                        IF p_session_id IS NOT NULL AND p_session_id <> v_sess_id THEN
                            RAISE EXCEPTION 'Security audit append rejected: session_id does not match authenticated session';
                        END IF;
                        IF p_event_type IN ('AUTH_SESSION_EXPIRED', 'AUTH_SESSION_IDENTITY_REVOKED') THEN
                            IF v_sess_revoked_at IS NULL OR v_sess_revoked_at <> p_created_at THEN
                                RAISE EXCEPTION 'Security audit append rejected: session invalidation event requires current revocation timestamp';
                            END IF;
                        ELSE
                            IF v_sess_revoked_at IS NOT NULL THEN
                                RAISE EXCEPTION 'Security audit append rejected: authenticated session has been revoked';
                            END IF;
                            IF v_sess_idle_exp <= now() OR v_sess_abs_exp <= now() THEN
                                RAISE EXCEPTION 'Security audit append rejected: authenticated session has expired';
                            END IF;
                            IF v_sess_mfa_at IS NULL THEN
                                RAISE EXCEPTION 'Security audit append rejected: authenticated session lacks MFA assurance';
                            END IF;
                            IF v_user_active IS DISTINCT FROM TRUE OR v_identity_status <> 'active' THEN
                                RAISE EXCEPTION 'Security audit append rejected: session owner user or identity is inactive';
                            END IF;
                        END IF;
                        IF p_organization_id IS NOT NULL THEN
                            IF v_ctx_org IS NULL OR p_organization_id <> v_ctx_org THEN
                                RAISE EXCEPTION 'Security audit append rejected: organization_id (%) does not match active context (%)', p_organization_id, COALESCE(v_ctx_org, '<null>');
                            END IF;
                            IF v_sess_org_id IS NULL OR p_organization_id <> v_sess_org_id THEN
                                RAISE EXCEPTION 'Security audit append rejected: organization_id (%) does not match session active_organization_id (%)', p_organization_id, COALESCE(v_sess_org_id, '<null>');
                            END IF;
                            IF NOT EXISTS (SELECT 1 FROM public.organizations AS o WHERE o.id = p_organization_id AND o.status = 'active') THEN
                                RAISE EXCEPTION 'Security audit append rejected: active organization % does not exist', p_organization_id;
                            END IF;
                            SELECT om.status INTO v_membership_status
                            FROM public.organization_memberships AS om
                            WHERE om.organization_id = p_organization_id AND om.user_id = p_user_id;
                            IF v_membership_status IS NULL OR v_membership_status <> 'active' THEN
                                RAISE EXCEPTION 'Security audit append rejected: user % lacks active membership in organization %', p_user_id, p_organization_id;
                            END IF;
                        END IF;
                    ELSIF v_ctx_state_hash IS NOT NULL THEN
                        IF v_ctx_state_hash !~ '^[0-9a-f]{64}$' THEN
                            RAISE EXCEPTION 'Security audit append rejected: malformed oidc_state_hash context';
                        END IF;
                        SELECT oas.issuer, oas.consumed_at, oas.expires_at
                        INTO v_oas_issuer, v_oas_consumed_at, v_oas_expires_at
                        FROM public.oidc_auth_states AS oas
                        WHERE oas.state_hash = v_ctx_state_hash;
                        IF v_oas_issuer IS NULL OR v_oas_expires_at <= now() THEN
                            RAISE EXCEPTION 'Security audit append rejected: oidc_state_hash does not match an active OIDC transaction';
                        END IF;
                        IF p_organization_id IS NOT NULL OR p_session_id IS NOT NULL THEN
                            RAISE EXCEPTION 'Security audit append rejected: pre-session OIDC transaction cannot bind organization_id or session_id';
                        END IF;
                        IF p_issuer IS NULL OR p_issuer <> v_oas_issuer THEN
                            RAISE EXCEPTION 'Security audit append rejected: issuer mismatch against OIDC transaction state';
                        END IF;
                        IF p_event_type NOT IN (
                            'OIDC_LOGIN_STARTED', 'OIDC_CALLBACK_FAILED', 'OIDC_PROVIDER_UNAVAILABLE',
                            'OIDC_TOKEN_OR_MFA_REJECTED', 'AUTH_IDENTITY_UNBOUND', 'AUTH_IDENTITY_DISABLED',
                            'AUTH_NO_ACTIVE_MEMBERSHIP'
                        ) THEN
                            RAISE EXCEPTION 'Security audit append rejected: event_type % is not permitted in pre-session OIDC state context', p_event_type;
                        END IF;
                        IF p_event_type IN ('AUTH_IDENTITY_DISABLED', 'AUTH_NO_ACTIVE_MEMBERSHIP') THEN
                            IF v_oas_consumed_at IS NULL OR p_user_id IS NULL OR v_ctx_user IS NULL OR p_user_id <> v_ctx_user THEN
                                RAISE EXCEPTION 'Security audit append rejected: pre-session identity status event requires consumed state and matching user context';
                            END IF;
                            SELECT ei.user_id INTO v_resolved_user_id
                            FROM public.external_identities AS ei
                            WHERE ei.issuer = v_ctx_issuer AND ei.subject = v_ctx_subject;
                            IF v_resolved_user_id IS NULL OR v_resolved_user_id <> p_user_id THEN
                                RAISE EXCEPTION 'Security audit append rejected: user_id does not match verified external identity in callback';
                            END IF;
                        ELSE
                            IF p_user_id IS NOT NULL THEN
                                RAISE EXCEPTION 'Security audit append rejected: pre-identity OIDC event cannot specify user_id';
                            END IF;
                        END IF;
                    ELSE
                        RAISE EXCEPTION 'Security audit append rejected: runtime role cannot append global or user events without authenticated session or OIDC transaction state proof';
                    END IF;
                ELSE
                    IF p_organization_id IS NOT NULL THEN
                        IF v_ctx_org IS NULL OR p_organization_id <> v_ctx_org THEN
                            RAISE EXCEPTION 'Security audit append rejected: organization_id (%) does not match active context (%)', p_organization_id, COALESCE(v_ctx_org, '<null>');
                        END IF;
                        IF NOT EXISTS (SELECT 1 FROM public.organizations AS o WHERE o.id = p_organization_id) THEN
                            RAISE EXCEPTION 'Security audit append rejected: organization % does not exist', p_organization_id;
                        END IF;
                    END IF;
                    IF p_user_id IS NOT NULL THEN
                        IF v_ctx_user IS NULL OR p_user_id <> v_ctx_user THEN
                            RAISE EXCEPTION 'Security audit append rejected: user_id (%) does not match active context (%)', p_user_id, COALESCE(v_ctx_user, '<null>');
                        END IF;
                        IF NOT EXISTS (SELECT 1 FROM public.users AS u WHERE u.id = p_user_id) THEN
                            RAISE EXCEPTION 'Security audit append rejected: user % does not exist', p_user_id;
                        END IF;
                    END IF;
                    IF p_organization_id IS NOT NULL AND p_user_id IS NOT NULL THEN
                        IF NOT EXISTS (
                            SELECT 1 FROM public.organization_memberships AS om
                            WHERE om.organization_id = p_organization_id AND om.user_id = p_user_id AND om.status = 'active'
                        ) THEN
                            RAISE EXCEPTION 'Security audit append rejected: user % lacks active membership in organization %', p_user_id, p_organization_id;
                        END IF;
                    END IF;
                END IF;

                PERFORM pg_advisory_xact_lock(9021042);

                SELECT COALESCE(MAX(sae.sequence_number), 0) + 1 INTO v_expected_seq FROM public.security_auth_events AS sae;
                IF p_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Security audit sequence mismatch: expected %, got %', v_expected_seq, p_sequence_number;
                END IF;
                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT sae.event_hash INTO v_expected_prev
                    FROM public.security_auth_events AS sae
                    WHERE sae.sequence_number = v_expected_seq - 1;
                END IF;
                IF p_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Security audit prev_event_hash mismatch for sequence %', p_sequence_number;
                END IF;

                INSERT INTO public.security_auth_events (
                    id, schema_version, sequence_number, event_type, outcome,
                    user_id, organization_id, issuer, subject_hash, session_id,
                    correlation_id, reason_code, payload_json, prev_event_hash, event_hash, created_at
                ) VALUES (
                    p_id, p_schema_version, p_sequence_number, p_event_type, p_outcome,
                    p_user_id, p_organization_id, p_issuer, p_subject_hash, p_session_id,
                    p_correlation_id, p_reason_code, p_payload_json::jsonb, p_prev_event_hash, p_event_hash, p_created_at
                );
            END;
            $$;
            """
        )
    )

    # 4. Drop 0013 functions and triggers.
    op.execute(sa.text("DROP FUNCTION IF EXISTS public.jyxia_get_org_audit_head(varchar);"))
    op.execute(sa.text("DROP FUNCTION IF EXISTS public.jyxia_purge_expired_oidc_auth_states(timestamptz);"))
    op.execute(
        sa.text(
            "DROP FUNCTION IF EXISTS public.jyxia_rotate_auth_session("
            "varchar, varchar, varchar, varchar, varchar, timestamptz, timestamptz);"
        )
    )
    op.execute(
        sa.text(
            "DROP FUNCTION IF EXISTS public.jyxia_touch_auth_session(varchar, timestamptz, timestamptz);"
        )
    )
    op.execute(sa.text("DROP FUNCTION IF EXISTS public.jyxia_canonical_json_ascii(jsonb);"))

    op.execute(
        sa.text("DROP TRIGGER IF EXISTS trg_auth_sessions_immutable_core ON public.auth_sessions;")
    )
    op.execute(sa.text("DROP FUNCTION IF EXISTS public.jyxia_forbid_auth_session_core_mutation();"))

    for tbl in reversed(_CONSISTENCY_TABLES):
        op.execute(sa.text(f"DROP TRIGGER IF EXISTS trg_{tbl}_no_truncate ON public.{tbl};"))


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        _upgrade_pg()


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        _downgrade_pg()
