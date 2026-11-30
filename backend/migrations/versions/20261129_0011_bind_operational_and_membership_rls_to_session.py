"""Bind operational, audit, and membership RLS policies to validated PostgreSQL session proof.

Revision ID: 20261129_0011
Revises: 20261125_0010
Create Date: 2026-11-29 17:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "20261129_0011"
down_revision: str | None = "20261125_0010"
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

_ALL_FORCE_RLS_TABLES: tuple[str, ...] = (
    "organization_memberships",
    *_OPERATIONAL_AND_ORG_AUDIT_TABLES,
    "security_auth_events",
    "external_identities",
    "oidc_auth_states",
    "auth_sessions",
)


def _upgrade_pg_session_bound_rls() -> None:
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
            DO $$
            BEGIN
                REVOKE ALL ON FUNCTION public.jyxia_is_current_session_authorized_for_organization(varchar) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_is_current_session_authorized_for_user(varchar) FROM PUBLIC;
                REVOKE ALL ON FUNCTION public.jyxia_is_valid_oidc_callback_for_user(varchar) FROM PUBLIC;

                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_worker') THEN
                    REVOKE ALL ON FUNCTION public.jyxia_is_current_session_authorized_for_organization(varchar) FROM jyxia_worker;
                    REVOKE ALL ON FUNCTION public.jyxia_is_current_session_authorized_for_user(varchar) FROM jyxia_worker;
                    REVOKE ALL ON FUNCTION public.jyxia_is_valid_oidc_callback_for_user(varchar) FROM jyxia_worker;
                END IF;

                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_app') THEN
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_current_session_authorized_for_organization(varchar) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_current_session_authorized_for_user(varchar) TO jyxia_app;
                    GRANT EXECUTE ON FUNCTION public.jyxia_is_valid_oidc_callback_for_user(varchar) TO jyxia_app;
                END IF;
            END
            $$;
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

    for table_name in _ALL_FORCE_RLS_TABLES:
        op.execute(sa.text(f"ALTER TABLE public.{table_name} ENABLE ROW LEVEL SECURITY;"))
        op.execute(sa.text(f"ALTER TABLE public.{table_name} FORCE ROW LEVEL SECURITY;"))


def _downgrade_pg_session_bound_rls() -> None:
    op.execute(sa.text("ALTER TABLE public.security_auth_events NO FORCE ROW LEVEL SECURITY;"))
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
                NULLIF(current_setting('app.current_organization_id', true), '') IS NOT NULL
                AND organization_id = NULLIF(current_setting('app.current_organization_id', true), '')
            )
            WITH CHECK (
                NULLIF(current_setting('app.current_organization_id', true), '') IS NOT NULL
                AND organization_id = NULLIF(current_setting('app.current_organization_id', true), '')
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
                    NULLIF(current_setting('app.current_organization_id', true), '') IS NOT NULL
                    AND organization_id = NULLIF(current_setting('app.current_organization_id', true), '')
                )
                WITH CHECK (
                    NULLIF(current_setting('app.current_organization_id', true), '') IS NOT NULL
                    AND organization_id = NULLIF(current_setting('app.current_organization_id', true), '')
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
                (
                    NULLIF(current_setting('app.current_organization_id', true), '') IS NOT NULL
                    AND organization_id = NULLIF(current_setting('app.current_organization_id', true), '')
                )
                OR (
                    NULLIF(current_setting('app.current_user_id', true), '') IS NOT NULL
                    AND user_id = NULLIF(current_setting('app.current_user_id', true), '')
                )
            )
            WITH CHECK (
                NULLIF(current_setting('app.current_organization_id', true), '') IS NOT NULL
                AND organization_id = NULLIF(current_setting('app.current_organization_id', true), '')
            );
            """
        )
    )

    op.execute(
        sa.text(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_app') THEN
                    REVOKE ALL ON FUNCTION public.jyxia_is_current_session_authorized_for_organization(varchar) FROM jyxia_app;
                    REVOKE ALL ON FUNCTION public.jyxia_is_current_session_authorized_for_user(varchar) FROM jyxia_app;
                    REVOKE ALL ON FUNCTION public.jyxia_is_valid_oidc_callback_for_user(varchar) FROM jyxia_app;
                END IF;
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_worker') THEN
                    REVOKE ALL ON FUNCTION public.jyxia_is_current_session_authorized_for_organization(varchar) FROM jyxia_worker;
                    REVOKE ALL ON FUNCTION public.jyxia_is_current_session_authorized_for_user(varchar) FROM jyxia_worker;
                    REVOKE ALL ON FUNCTION public.jyxia_is_valid_oidc_callback_for_user(varchar) FROM jyxia_worker;
                END IF;
            END
            $$;
            """
        )
    )
    op.execute(
        sa.text("DROP FUNCTION IF EXISTS public.jyxia_is_valid_oidc_callback_for_user(varchar);")
    )
    op.execute(
        sa.text(
            "DROP FUNCTION IF EXISTS public.jyxia_is_current_session_authorized_for_user(varchar);"
        )
    )
    op.execute(
        sa.text(
            "DROP FUNCTION IF EXISTS public.jyxia_is_current_session_authorized_for_organization(varchar);"
        )
    )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        _upgrade_pg_session_bound_rls()


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        _downgrade_pg_session_bound_rls()
