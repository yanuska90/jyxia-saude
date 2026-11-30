"""Harden worker compare-supersede, unified audit advisory lock, chained extract case_id, and latest extract snapshot.

Revision ID: 20261129_0012
Revises: 20261129_0011
Create Date: 2026-11-29 23:10:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "20261129_0012"
down_revision: str | None = "20261129_0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _advisory_lock_sql(org_expr: str, enabled: bool) -> str:
    if not enabled:
        return ""
    return (
        f"PERFORM pg_catalog.pg_advisory_xact_lock("
        f"pg_catalog.hashtext('audit:' || {org_expr}));\n                "
    )


def _apply_pg_functions(*, hardened: bool) -> None:
    org_lock_p = _advisory_lock_sql("p_organization_id", hardened)
    org_lock_run = _advisory_lock_sql("v_run.organization_id", hardened)

    # 1. jyxia_append_audit_event (preserving 0005 session proof + unified advisory lock)
    op.execute(
        sa.text(
            f"""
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

                IF p_prev_event_hash IS NULL OR p_prev_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid prev_event_hash format';
                END IF;

                IF p_event_hash IS NULL OR p_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Audit append rejected: invalid event_hash format';
                END IF;

                {org_lock_p}SELECT o.id INTO v_org_exists
                FROM public.organizations AS o
                WHERE o.id = p_organization_id
                  AND o.status = 'active'
                FOR UPDATE;

                IF v_org_exists IS NULL THEN
                    RAISE EXCEPTION 'Active organization % does not exist for audit append', p_organization_id;
                END IF;

                IF session_user = 'jyxia_app' THEN
                    IF p_actor_user_id IS NULL OR v_ctx_user IS NULL THEN
                        RAISE EXCEPTION 'Audit append rejected: runtime role requires authenticated actor_user_id and user context';
                    END IF;

                    IF v_ctx_sess_hash IS NULL OR v_ctx_sess_hash !~ '^[0-9a-f]{{64}}$' THEN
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
                    p_payload_json::jsonb,
                    p_prev_event_hash,
                    p_event_hash,
                    p_created_at
                );
            END;
            $$;
            """
        )
    )

    # 2. jyxia_worker_claim_next_run (from 0010 + unified advisory lock)
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_claim_next_run(
                p_worker_id varchar,
                p_lease_token_hash varchar,
                p_lease_seconds integer,
                p_step_type varchar
            )
            RETURNS TABLE (
                run_id varchar,
                organization_id varchar,
                document_version_id varchar,
                document_id varchar,
                case_id varchar,
                step_type varchar,
                policy_version varchar,
                extractor_version varchar,
                idempotency_key varchar,
                triggered_by_user_id varchar,
                attempt_count integer,
                max_attempts integer,
                started_at timestamptz,
                available_at timestamptz,
                lease_expires_at timestamptz,
                sha256_hex varchar,
                mime_type varchar,
                byte_size bigint,
                page_count integer,
                storage_driver varchar,
                storage_key varchar,
                last_audit_sequence integer,
                last_audit_event_hash varchar
            )
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_doc_id varchar;
                v_case_id varchar;
                v_sha256 varchar;
                v_mime varchar;
                v_byte_size bigint;
                v_page_count integer;
                v_storage_driver varchar;
                v_storage_key varchar;
                v_org_locked varchar;
                v_last_seq integer;
                v_last_hash varchar;
                v_requested_step varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker claim rejected for session_user %', session_user;
                END IF;

                IF p_worker_id IS NULL OR length(trim(p_worker_id)) < 3 THEN
                    RAISE EXCEPTION 'Worker claim rejected: invalid worker_id';
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker claim rejected: invalid lease_token_hash';
                END IF;

                IF p_lease_seconds IS NULL OR p_lease_seconds < 1 OR p_lease_seconds > 86400 THEN
                    RAISE EXCEPTION 'Worker claim rejected: invalid lease_seconds';
                END IF;

                v_requested_step := COALESCE(NULLIF(trim(p_step_type), ''), 'any');
                IF v_requested_step NOT IN (
                    'any',
                    'verify_object_integrity',
                    'extract_pdf_text',
                    'compare_consistency'
                ) THEN
                    RAISE EXCEPTION 'Worker claim rejected: unsupported step_type %', v_requested_step;
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                JOIN public.organizations AS o ON o.id = pr.organization_id
                WHERE pr.status IN ('queued', 'retry_wait')
                  AND (
                        (
                            v_requested_step = 'any'
                            AND pr.step_type IN (
                                'verify_object_integrity',
                                'extract_pdf_text',
                                'compare_consistency'
                            )
                        )
                        OR pr.step_type = v_requested_step
                  )
                  AND (
                        pr.step_type <> 'extract_pdf_text'
                        OR EXISTS (
                            SELECT 1
                            FROM public.processing_runs AS vr
                            WHERE vr.organization_id = pr.organization_id
                              AND vr.document_version_id = pr.document_version_id
                              AND vr.step_type = 'verify_object_integrity'
                              AND vr.status = 'succeeded'
                        )
                  )
                  AND (
                        pr.step_type <> 'compare_consistency'
                        OR pr.case_id IS NULL
                        OR NOT EXISTS (
                            SELECT 1
                            FROM public.processing_runs AS cr
                            WHERE cr.organization_id = pr.organization_id
                              AND cr.case_id = pr.case_id
                              AND cr.step_type = 'compare_consistency'
                              AND cr.status = 'running'
                        )
                  )
                  AND pr.available_at <= v_now
                  AND pr.attempt_count < pr.max_attempts
                  AND o.status = 'active'
                ORDER BY pr.available_at ASC, pr.created_at ASC
                FOR UPDATE OF pr SKIP LOCKED
                LIMIT 1;

                IF v_run.id IS NULL THEN
                    RETURN;
                END IF;

                UPDATE public.processing_runs AS pr
                SET status = 'running',
                    attempt_count = v_run.attempt_count + 1,
                    started_at = COALESCE(v_run.started_at, v_now),
                    worker_id = p_worker_id,
                    lease_token_hash = p_lease_token_hash,
                    lease_expires_at = v_now + pg_catalog.make_interval(secs => p_lease_seconds::double precision),
                    updated_at = GREATEST(v_now, v_run.created_at)
                WHERE pr.id = v_run.id
                RETURNING pr.* INTO v_run;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                SELECT
                    dv.document_id::varchar,
                    COALESCE(v_run.case_id, d.case_id)::varchar,
                    dv.sha256_hex::varchar,
                    dv.mime_type::varchar,
                    dv.byte_size::bigint,
                    dv.page_count::integer,
                    dv.storage_driver::varchar,
                    dv.storage_key::varchar
                INTO
                    v_doc_id,
                    v_case_id,
                    v_sha256,
                    v_mime,
                    v_byte_size,
                    v_page_count,
                    v_storage_driver,
                    v_storage_key
                FROM public.document_versions AS dv
                JOIN public.documents AS d
                  ON d.organization_id = dv.organization_id
                 AND d.id = dv.document_id
                WHERE dv.organization_id = v_run.organization_id
                  AND dv.id = v_run.document_version_id;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                SELECT COALESCE(MAX(ae.sequence_number), 0) INTO v_last_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF v_last_seq = 0 THEN
                    v_last_hash := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_last_hash
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_last_seq;
                END IF;

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);

                RETURN QUERY SELECT
                    v_run.id::varchar,
                    v_run.organization_id::varchar,
                    v_run.document_version_id::varchar,
                    v_doc_id::varchar,
                    v_case_id::varchar,
                    v_run.step_type::varchar,
                    v_run.policy_version::varchar,
                    v_run.extractor_version::varchar,
                    v_run.idempotency_key::varchar,
                    v_run.triggered_by_user_id::varchar,
                    v_run.attempt_count::integer,
                    v_run.max_attempts::integer,
                    v_run.started_at::timestamptz,
                    v_run.available_at::timestamptz,
                    v_run.lease_expires_at::timestamptz,
                    v_sha256::varchar,
                    v_mime::varchar,
                    v_byte_size::bigint,
                    v_page_count::integer,
                    v_storage_driver::varchar,
                    v_storage_key::varchar,
                    v_last_seq::integer,
                    v_last_hash::varchar;
            END;
            $$;
            """
        )
    )

    # 3. jyxia_worker_prepare_run_audit_head
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_prepare_run_audit_head(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar
            )
            RETURNS TABLE (
                organization_id varchar,
                last_sequence integer,
                last_event_hash varchar
            )
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_last_seq integer;
                v_last_hash varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker audit preparation rejected for session_user %', session_user;
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker audit preparation rejected: invalid lease_token_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL THEN
                    RAISE EXCEPTION 'Worker audit preparation rejected: unknown processing_run %', p_run_id;
                END IF;

                IF v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for processing_run %', p_run_id;
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                SELECT COALESCE(MAX(ae.sequence_number), 0) INTO v_last_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF v_last_seq = 0 THEN
                    v_last_hash := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_last_hash
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_last_seq;
                END IF;

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);

                RETURN QUERY SELECT
                    v_run.organization_id::varchar,
                    v_last_seq::integer,
                    v_last_hash::varchar;
            END;
            $$;
            """
        )
    )

    # 4. jyxia_worker_append_started_audit
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_append_started_audit(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar,
                p_audit_id varchar,
                p_audit_sequence_number integer,
                p_audit_payload_json text,
                p_audit_prev_event_hash varchar,
                p_audit_event_hash varchar,
                p_audit_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker audit append rejected for session_user %', session_user;
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker audit append rejected: invalid lease_token_hash';
                END IF;

                IF p_audit_prev_event_hash IS NULL OR p_audit_prev_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker audit append rejected: invalid prev_event_hash';
                END IF;

                IF p_audit_event_hash IS NULL OR p_audit_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker audit append rejected: invalid event_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL
                   OR v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for started audit on %', p_run_id;
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                SELECT COALESCE(MAX(ae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF p_audit_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Worker audit sequence mismatch: expected %, got %', v_expected_seq, p_audit_sequence_number;
                END IF;

                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_expected_prev
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_expected_seq - 1;
                END IF;

                IF p_audit_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Worker audit prev_event_hash mismatch for sequence %', p_audit_sequence_number;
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
                    p_audit_id,
                    v_run.organization_id,
                    'jyxia.audit.v1',
                    p_audit_sequence_number,
                    NULL,
                    'processing_run.started',
                    'processing_run',
                    v_run.id,
                    p_audit_payload_json::jsonb,
                    p_audit_prev_event_hash,
                    p_audit_event_hash,
                    p_audit_created_at
                );

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);
            END;
            $$;
            """
        )
    )

    # 5. jyxia_worker_complete_run
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_complete_run(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar,
                p_result_json text,
                p_audit_id varchar,
                p_audit_sequence_number integer,
                p_audit_payload_json text,
                p_audit_prev_event_hash varchar,
                p_audit_event_hash varchar,
                p_audit_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker complete rejected for session_user %', session_user;
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker complete rejected: invalid lease_token_hash';
                END IF;

                IF p_audit_prev_event_hash IS NULL OR p_audit_prev_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker complete rejected: invalid prev_event_hash';
                END IF;

                IF p_audit_event_hash IS NULL OR p_audit_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker complete rejected: invalid event_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL
                   OR v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for completion of %', p_run_id;
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                UPDATE public.processing_runs AS pr
                SET status = 'succeeded',
                    lease_expires_at = NULL,
                    lease_token_hash = NULL,
                    last_error_code = NULL,
                    last_error_detail = NULL,
                    result_json = CASE WHEN p_result_json IS NULL THEN NULL ELSE p_result_json::jsonb END,
                    readable = FALSE,
                    readiness_state = NULL,
                    finished_at = GREATEST(v_now, COALESCE(v_run.started_at, v_now)),
                    updated_at = GREATEST(v_now, v_run.created_at)
                WHERE pr.id = v_run.id;

                SELECT COALESCE(MAX(ae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF p_audit_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Worker completion audit sequence mismatch: expected %, got %', v_expected_seq, p_audit_sequence_number;
                END IF;

                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_expected_prev
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_expected_seq - 1;
                END IF;

                IF p_audit_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Worker completion audit prev_event_hash mismatch for sequence %', p_audit_sequence_number;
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
                    p_audit_id,
                    v_run.organization_id,
                    'jyxia.audit.v1',
                    p_audit_sequence_number,
                    NULL,
                    'processing_run.succeeded',
                    'processing_run',
                    v_run.id,
                    p_audit_payload_json::jsonb,
                    p_audit_prev_event_hash,
                    p_audit_event_hash,
                    p_audit_created_at
                );

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);
            END;
            $$;
            """
        )
    )

    # 6. jyxia_worker_fail_or_retry_run (AUD-015 compare supersede + AUD-017 advisory lock)
    fail_allowed_statuses = (
        "('retry_wait', 'failed', 'cancelled')" if hardened else "('retry_wait', 'failed')"
    )
    fail_audit_check = (
        """
                IF (p_target_status = 'retry_wait' AND p_audit_event_type <> 'processing_run.retry_scheduled')
                   OR (p_target_status = 'failed' AND p_audit_event_type <> 'processing_run.failed')
                   OR (p_target_status = 'cancelled' AND p_audit_event_type <> 'processing_run.cancelled') THEN
                    RAISE EXCEPTION 'Audit event_type % mismatches target status %', p_audit_event_type, p_target_status;
                END IF;
        """
        if hardened
        else """
                IF (p_target_status = 'retry_wait' AND p_audit_event_type <> 'processing_run.retry_scheduled')
                   OR (p_target_status = 'failed' AND p_audit_event_type <> 'processing_run.failed') THEN
                    RAISE EXCEPTION 'Audit event_type % mismatches target status %', p_audit_event_type, p_target_status;
                END IF;
        """
    )
    fail_supersede_block = (
        """
                v_effective_status := p_target_status;
                v_effective_error_code := p_error_code;
                v_effective_error_detail := p_error_detail;

                IF v_run.step_type = 'compare_consistency'
                   AND p_target_status = 'retry_wait'
                   AND v_run.case_id IS NOT NULL THEN
                    SELECT EXISTS (
                        SELECT 1
                        FROM public.processing_runs AS other_pr
                        WHERE other_pr.organization_id = v_run.organization_id
                          AND other_pr.case_id = v_run.case_id
                          AND other_pr.step_type = 'compare_consistency'
                          AND other_pr.status IN ('queued', 'retry_wait')
                          AND other_pr.id <> v_run.id
                    ) INTO v_superseded;
                    IF v_superseded THEN
                        v_effective_status := 'cancelled';
                        v_effective_error_code := 'SUPERSEDED_BY_NEWER_QUEUED_COMPARE';
                        v_effective_error_detail := COALESCE(
                            NULLIF(trim(p_error_detail), ''),
                            'Superseded by newer queued compare_consistency run for the same case.'
                        );
                    END IF;
                END IF;
        """
        if hardened
        else """
                v_effective_status := p_target_status;
                v_effective_error_code := p_error_code;
                v_effective_error_detail := p_error_detail;
        """
    )
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_fail_or_retry_run(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar,
                p_target_status varchar,
                p_available_at timestamptz,
                p_error_code varchar,
                p_error_detail varchar,
                p_result_json text,
                p_audit_id varchar,
                p_audit_sequence_number integer,
                p_audit_event_type varchar,
                p_audit_payload_json text,
                p_audit_prev_event_hash varchar,
                p_audit_event_hash varchar,
                p_audit_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
                v_superseded boolean := FALSE;
                v_effective_status varchar;
                v_effective_error_code varchar;
                v_effective_error_detail varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker failure update rejected for session_user %', session_user;
                END IF;

                IF p_target_status NOT IN {fail_allowed_statuses} THEN
                    RAISE EXCEPTION 'Invalid target failure status %', COALESCE(p_target_status, '<null>');
                END IF;
                {fail_audit_check}

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker fail/retry rejected: invalid lease_token_hash';
                END IF;

                IF p_error_code IS NULL OR length(trim(p_error_code)) < 2 THEN
                    RAISE EXCEPTION 'Worker fail/retry rejected: invalid error_code';
                END IF;

                IF p_audit_prev_event_hash IS NULL OR p_audit_prev_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker fail/retry rejected: invalid prev_event_hash';
                END IF;

                IF p_audit_event_hash IS NULL OR p_audit_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker fail/retry rejected: invalid event_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL
                   OR v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for failure update on %', p_run_id;
                END IF;

                IF p_target_status = 'retry_wait' AND v_run.attempt_count >= v_run.max_attempts THEN
                    RAISE EXCEPTION 'Cannot schedule retry_wait when attempt_count (%) >= max_attempts (%)',
                        v_run.attempt_count, v_run.max_attempts;
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);
                {fail_supersede_block}

                UPDATE public.processing_runs AS pr
                SET status = v_effective_status,
                    available_at = COALESCE(p_available_at, v_now),
                    lease_expires_at = NULL,
                    lease_token_hash = NULL,
                    worker_id = CASE WHEN v_effective_status = 'cancelled' THEN NULL ELSE pr.worker_id END,
                    last_error_code = v_effective_error_code,
                    last_error_detail = v_effective_error_detail,
                    result_json = CASE WHEN p_result_json IS NULL THEN NULL ELSE p_result_json::jsonb END,
                    readable = FALSE,
                    readiness_state = NULL,
                    started_at = CASE
                        WHEN v_effective_status IN ('failed', 'cancelled') THEN COALESCE(v_run.started_at, v_now)
                        ELSE v_run.started_at
                    END,
                    finished_at = CASE
                        WHEN v_effective_status IN ('failed', 'cancelled') THEN GREATEST(v_now, COALESCE(v_run.started_at, v_now))
                        ELSE NULL
                    END,
                    updated_at = GREATEST(v_now, v_run.created_at)
                WHERE pr.id = v_run.id;

                SELECT COALESCE(MAX(ae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF p_audit_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Worker fail/retry audit sequence mismatch: expected %, got %', v_expected_seq, p_audit_sequence_number;
                END IF;

                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_expected_prev
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_expected_seq - 1;
                END IF;

                IF p_audit_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Worker fail/retry audit prev_event_hash mismatch for sequence %', p_audit_sequence_number;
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
                    p_audit_id,
                    v_run.organization_id,
                    'jyxia.audit.v1',
                    p_audit_sequence_number,
                    NULL,
                    p_audit_event_type,
                    'processing_run',
                    v_run.id,
                    p_audit_payload_json::jsonb,
                    p_audit_prev_event_hash,
                    p_audit_event_hash,
                    p_audit_created_at
                );

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);
            END;
            $$;
            """
        )
    )

    # 7. jyxia_worker_begin_expired_reclaim
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_begin_expired_reclaim()
            RETURNS TABLE (
                run_id varchar,
                organization_id varchar,
                document_version_id varchar,
                step_type varchar,
                attempt_count integer,
                max_attempts integer,
                previous_worker_id varchar,
                lease_expires_at timestamptz,
                last_audit_sequence integer,
                last_audit_event_hash varchar
            )
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_last_seq integer;
                v_last_hash varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker reclaim begin rejected for session_user %', session_user;
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.status = 'running'
                  AND pr.lease_expires_at IS NOT NULL
                  AND pr.lease_expires_at < v_now
                ORDER BY pr.lease_expires_at ASC
                FOR UPDATE OF pr SKIP LOCKED
                LIMIT 1;

                IF v_run.id IS NULL THEN
                    RETURN;
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                SELECT COALESCE(MAX(ae.sequence_number), 0) INTO v_last_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF v_last_seq = 0 THEN
                    v_last_hash := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_last_hash
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_last_seq;
                END IF;

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);

                RETURN QUERY SELECT
                    v_run.id::varchar,
                    v_run.organization_id::varchar,
                    v_run.document_version_id::varchar,
                    v_run.step_type::varchar,
                    v_run.attempt_count::integer,
                    v_run.max_attempts::integer,
                    v_run.worker_id::varchar,
                    v_run.lease_expires_at::timestamptz,
                    v_last_seq::integer,
                    v_last_hash::varchar;
            END;
            $$;
            """
        )
    )

    # 8. jyxia_worker_finish_expired_reclaim (AUD-015 compare supersede + AUD-017 advisory lock)
    reclaim_allowed_statuses = (
        "('queued', 'retry_wait', 'failed', 'cancelled')"
        if hardened
        else "('queued', 'retry_wait', 'failed')"
    )
    reclaim_allowed_events = (
        "('processing_run.lease_reclaimed', 'processing_run.retry_scheduled', 'processing_run.failed', 'processing_run.cancelled')"
        if hardened
        else "('processing_run.lease_reclaimed', 'processing_run.retry_scheduled', 'processing_run.failed')"
    )
    reclaim_supersede_block = (
        """
                v_effective_status := p_target_status;
                v_effective_error_code := p_error_code;
                v_effective_error_detail := p_error_detail;

                IF v_run.step_type = 'compare_consistency'
                   AND p_target_status IN ('queued', 'retry_wait')
                   AND v_run.case_id IS NOT NULL THEN
                    SELECT EXISTS (
                        SELECT 1
                        FROM public.processing_runs AS other_pr
                        WHERE other_pr.organization_id = v_run.organization_id
                          AND other_pr.case_id = v_run.case_id
                          AND other_pr.step_type = 'compare_consistency'
                          AND other_pr.status IN ('queued', 'retry_wait')
                          AND other_pr.id <> v_run.id
                    ) INTO v_superseded;
                    IF v_superseded THEN
                        v_effective_status := 'cancelled';
                        v_effective_error_code := 'SUPERSEDED_BY_NEWER_QUEUED_COMPARE';
                        v_effective_error_detail := COALESCE(
                            NULLIF(trim(p_error_detail), ''),
                            'Expired compare_consistency run superseded by newer queued compare run.'
                        );
                    END IF;
                END IF;
        """
        if hardened
        else """
                v_effective_status := p_target_status;
                v_effective_error_code := p_error_code;
                v_effective_error_detail := p_error_detail;
        """
    )
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_finish_expired_reclaim(
                p_run_id varchar,
                p_target_status varchar,
                p_available_at timestamptz,
                p_error_code varchar,
                p_error_detail varchar,
                p_audit_id varchar,
                p_audit_sequence_number integer,
                p_audit_event_type varchar,
                p_audit_payload_json text,
                p_audit_prev_event_hash varchar,
                p_audit_event_hash varchar,
                p_audit_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
                v_superseded boolean := FALSE;
                v_effective_status varchar;
                v_effective_error_code varchar;
                v_effective_error_detail varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker reclaim finish rejected for session_user %', session_user;
                END IF;

                IF p_target_status NOT IN {reclaim_allowed_statuses} THEN
                    RAISE EXCEPTION 'Invalid reclaim target status %', COALESCE(p_target_status, '<null>');
                END IF;

                IF p_audit_event_type NOT IN {reclaim_allowed_events} THEN
                    RAISE EXCEPTION 'Invalid reclaim audit event_type %', COALESCE(p_audit_event_type, '<null>');
                END IF;

                IF p_error_code IS NULL OR length(trim(p_error_code)) < 2 THEN
                    RAISE EXCEPTION 'Worker reclaim finish rejected: invalid error_code';
                END IF;

                IF p_audit_prev_event_hash IS NULL OR p_audit_prev_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker reclaim finish rejected: invalid prev_event_hash';
                END IF;

                IF p_audit_event_hash IS NULL OR p_audit_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker reclaim finish rejected: invalid event_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL
                   OR v_run.status <> 'running'
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at >= v_now THEN
                    RAISE EXCEPTION 'Run % does not hold an expired running lease', p_run_id;
                END IF;

                IF v_run.attempt_count >= v_run.max_attempts AND p_target_status NOT IN ('failed', 'cancelled') THEN
                    RAISE EXCEPTION 'Expired run % reached max_attempts and must transition to failed', p_run_id;
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);
                {reclaim_supersede_block}

                UPDATE public.processing_runs AS pr
                SET status = v_effective_status,
                    available_at = COALESCE(p_available_at, v_now),
                    lease_expires_at = NULL,
                    lease_token_hash = NULL,
                    worker_id = NULL,
                    last_error_code = v_effective_error_code,
                    last_error_detail = v_effective_error_detail,
                    started_at = CASE
                        WHEN v_effective_status IN ('failed', 'cancelled') THEN COALESCE(v_run.started_at, v_now)
                        ELSE v_run.started_at
                    END,
                    finished_at = CASE
                        WHEN v_effective_status IN ('failed', 'cancelled') THEN GREATEST(v_now, COALESCE(v_run.started_at, v_now))
                        ELSE NULL
                    END,
                    updated_at = GREATEST(v_now, v_run.created_at)
                WHERE pr.id = v_run.id;

                SELECT COALESCE(MAX(ae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF p_audit_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Worker reclaim audit sequence mismatch: expected %, got %', v_expected_seq, p_audit_sequence_number;
                END IF;

                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_expected_prev
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_expected_seq - 1;
                END IF;

                IF p_audit_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Worker reclaim audit prev_event_hash mismatch for sequence %', p_audit_sequence_number;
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
                    p_audit_id,
                    v_run.organization_id,
                    'jyxia.audit.v1',
                    p_audit_sequence_number,
                    NULL,
                    p_audit_event_type,
                    'processing_run',
                    v_run.id,
                    p_audit_payload_json::jsonb,
                    p_audit_prev_event_hash,
                    p_audit_event_hash,
                    p_audit_created_at
                );

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);
            END;
            $$;
            """
        )
    )

    # 9. jyxia_worker_prepare_completion_context
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_prepare_completion_context(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar
            )
            RETURNS TABLE (
                organization_id varchar,
                document_version_id varchar,
                document_id varchar,
                case_id varchar,
                step_type varchar,
                policy_version varchar,
                triggered_by_user_id varchar,
                max_attempts integer,
                has_active_extract_run boolean,
                last_sequence integer,
                last_event_hash varchar
            )
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_doc_id varchar;
                v_case_id varchar;
                v_has_active_extract boolean;
                v_last_seq integer;
                v_last_hash varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker completion context rejected for session_user %', session_user;
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker completion context rejected: invalid lease_token_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL THEN
                    RAISE EXCEPTION 'Worker completion context rejected: unknown processing_run %', p_run_id;
                END IF;

                IF v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for processing_run %', p_run_id;
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                SELECT dv.document_id::varchar, d.case_id::varchar
                INTO v_doc_id, v_case_id
                FROM public.document_versions AS dv
                JOIN public.documents AS d
                  ON d.organization_id = dv.organization_id
                 AND d.id = dv.document_id
                WHERE dv.organization_id = v_run.organization_id
                  AND dv.id = v_run.document_version_id;

                SELECT EXISTS (
                    SELECT 1
                    FROM public.processing_runs AS er
                    WHERE er.organization_id = v_run.organization_id
                      AND er.document_version_id = v_run.document_version_id
                      AND er.step_type = 'extract_pdf_text'
                      AND er.status IN ('queued', 'running', 'retry_wait')
                ) INTO v_has_active_extract;

                SELECT COALESCE(MAX(ae.sequence_number), 0) INTO v_last_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF v_last_seq = 0 THEN
                    v_last_hash := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_last_hash
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_last_seq;
                END IF;

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);

                RETURN QUERY SELECT
                    v_run.organization_id::varchar,
                    v_run.document_version_id::varchar,
                    v_doc_id::varchar,
                    v_case_id::varchar,
                    v_run.step_type::varchar,
                    v_run.policy_version::varchar,
                    v_run.triggered_by_user_id::varchar,
                    v_run.max_attempts::integer,
                    v_has_active_extract::boolean,
                    v_last_seq::integer,
                    v_last_hash::varchar;
            END;
            $$;
            """
        )
    )

    # 10. jyxia_worker_complete_integrity_and_chain_extract (AUD-026 case_id + AUD-017 lock)
    chain_case_resolve_sql = (
        """
                        SELECT COALESCE(v_run.case_id, d.case_id)::varchar INTO v_chain_case_id
                        FROM public.document_versions AS dv
                        JOIN public.documents AS d
                          ON d.organization_id = dv.organization_id
                         AND d.id = dv.document_id
                        WHERE dv.organization_id = v_run.organization_id
                          AND dv.id = v_run.document_version_id;
        """
        if hardened
        else "v_chain_case_id := NULL;"
    )
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_complete_integrity_and_chain_extract(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar,
                p_result_json text,
                p_audit_id varchar,
                p_audit_sequence_number integer,
                p_audit_payload_json text,
                p_audit_prev_event_hash varchar,
                p_audit_event_hash varchar,
                p_audit_created_at timestamptz,
                p_chain_run_id varchar,
                p_chain_extractor_version varchar,
                p_chain_idempotency_key varchar,
                p_chain_audit_id varchar,
                p_chain_audit_sequence_number integer,
                p_chain_audit_payload_json text,
                p_chain_audit_prev_event_hash varchar,
                p_chain_audit_event_hash varchar,
                p_chain_audit_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
                v_active_extract_exists boolean;
                v_chain_case_id varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker complete+chain rejected for session_user %', session_user;
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker complete+chain rejected: invalid lease_token_hash';
                END IF;

                IF p_audit_prev_event_hash IS NULL OR p_audit_prev_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker complete+chain rejected: invalid prev_event_hash';
                END IF;

                IF p_audit_event_hash IS NULL OR p_audit_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker complete+chain rejected: invalid event_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL
                   OR v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for completion of %', p_run_id;
                END IF;

                IF v_run.step_type <> 'verify_object_integrity' THEN
                    RAISE EXCEPTION 'Only verify_object_integrity may chain extract_pdf_text atomically';
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                UPDATE public.processing_runs AS pr
                SET status = 'succeeded',
                    lease_expires_at = NULL,
                    lease_token_hash = NULL,
                    last_error_code = NULL,
                    last_error_detail = NULL,
                    result_json = CASE WHEN p_result_json IS NULL THEN NULL ELSE p_result_json::jsonb END,
                    readable = FALSE,
                    readiness_state = NULL,
                    finished_at = GREATEST(v_now, COALESCE(v_run.started_at, v_now)),
                    updated_at = GREATEST(v_now, v_run.created_at)
                WHERE pr.id = v_run.id;

                SELECT COALESCE(MAX(ae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF p_audit_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Worker completion audit sequence mismatch: expected %, got %', v_expected_seq, p_audit_sequence_number;
                END IF;

                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_expected_prev
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_expected_seq - 1;
                END IF;

                IF p_audit_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Worker completion audit prev_event_hash mismatch for sequence %', p_audit_sequence_number;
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
                    p_audit_id,
                    v_run.organization_id,
                    'jyxia.audit.v1',
                    p_audit_sequence_number,
                    NULL,
                    'processing_run.succeeded',
                    'processing_run',
                    v_run.id,
                    p_audit_payload_json::jsonb,
                    p_audit_prev_event_hash,
                    p_audit_event_hash,
                    p_audit_created_at
                );

                IF p_chain_run_id IS NOT NULL THEN
                    SELECT EXISTS (
                        SELECT 1
                        FROM public.processing_runs AS er
                        WHERE er.organization_id = v_run.organization_id
                          AND er.document_version_id = v_run.document_version_id
                          AND er.step_type = 'extract_pdf_text'
                          AND er.status IN ('queued', 'running', 'retry_wait')
                    ) INTO v_active_extract_exists;

                    IF NOT v_active_extract_exists THEN
                        {chain_case_resolve_sql}
                        INSERT INTO public.processing_runs (
                            id,
                            organization_id,
                            document_version_id,
                            case_id,
                            step_type,
                            triggered_by_user_id,
                            policy_version,
                            extractor_version,
                            idempotency_key,
                            status,
                            attempt_count,
                            max_attempts,
                            available_at,
                            readable,
                            readiness_state,
                            created_at,
                            updated_at
                        ) VALUES (
                            p_chain_run_id,
                            v_run.organization_id,
                            v_run.document_version_id,
                            v_chain_case_id,
                            'extract_pdf_text',
                            v_run.triggered_by_user_id,
                            v_run.policy_version,
                            p_chain_extractor_version,
                            p_chain_idempotency_key,
                            'queued',
                            0,
                            v_run.max_attempts,
                            v_now,
                            FALSE,
                            NULL,
                            v_now,
                            v_now
                        );

                        IF p_chain_audit_sequence_number <> (p_audit_sequence_number + 1) THEN
                            RAISE EXCEPTION 'Chained run audit sequence mismatch';
                        END IF;
                        IF p_chain_audit_prev_event_hash <> p_audit_event_hash THEN
                            RAISE EXCEPTION 'Chained run audit prev_event_hash mismatch';
                        END IF;
                        IF p_chain_audit_event_hash IS NULL OR p_chain_audit_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                            RAISE EXCEPTION 'Chained run audit invalid event_hash';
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
                            p_chain_audit_id,
                            v_run.organization_id,
                            'jyxia.audit.v1',
                            p_chain_audit_sequence_number,
                            NULL,
                            'processing_run.queued',
                            'processing_run',
                            p_chain_run_id,
                            p_chain_audit_payload_json::jsonb,
                            p_chain_audit_prev_event_hash,
                            p_chain_audit_event_hash,
                            p_chain_audit_created_at
                        );
                    END IF;
                END IF;

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);
            END;
            $$;
            """
        )
    )

    # 11. jyxia_worker_complete_extraction_run
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_complete_extraction_run(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar,
                p_readable boolean,
                p_result_json text,
                p_fields_json text,
                p_audit_id varchar,
                p_audit_sequence_number integer,
                p_audit_event_type varchar,
                p_audit_payload_json text,
                p_audit_prev_event_hash varchar,
                p_audit_event_hash varchar,
                p_audit_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
                v_integrity_ok boolean;
                v_field_item jsonb;
                v_ev_item jsonb;
                v_field_id varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker extraction completion rejected for session_user %', session_user;
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker extraction completion rejected: invalid lease_token_hash';
                END IF;

                IF p_audit_event_type NOT IN ('processing_run.succeeded', 'processing_run.abstained') THEN
                    RAISE EXCEPTION 'Invalid extraction audit event_type %', COALESCE(p_audit_event_type, '<null>');
                END IF;

                IF p_audit_prev_event_hash IS NULL OR p_audit_prev_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker extraction completion rejected: invalid prev_event_hash';
                END IF;

                IF p_audit_event_hash IS NULL OR p_audit_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker extraction completion rejected: invalid event_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL
                   OR v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for extraction completion of %', p_run_id;
                END IF;

                IF v_run.step_type <> 'extract_pdf_text' THEN
                    RAISE EXCEPTION 'Worker extraction completion requires step_type extract_pdf_text';
                END IF;

                SELECT EXISTS (
                    SELECT 1
                    FROM public.processing_runs AS vr
                    WHERE vr.organization_id = v_run.organization_id
                      AND vr.document_version_id = v_run.document_version_id
                      AND vr.step_type = 'verify_object_integrity'
                      AND vr.status = 'succeeded'
                ) INTO v_integrity_ok;

                IF NOT v_integrity_ok THEN
                    RAISE EXCEPTION 'Extraction blocked: verify_object_integrity has not succeeded for document_version %', v_run.document_version_id;
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                FOR v_field_item IN
                    SELECT value FROM jsonb_array_elements(COALESCE(p_fields_json, '[]')::jsonb)
                LOOP
                    v_field_id := v_field_item->>'id';
                    INSERT INTO public.extracted_fields (
                        id, organization_id, processing_run_id, document_version_id,
                        field_key, raw_value, normalized_value, status, abstained,
                        metadata_json, created_at
                    ) VALUES (
                        v_field_id,
                        v_run.organization_id,
                        v_run.id,
                        v_run.document_version_id,
                        v_field_item->>'field_key',
                        v_field_item->>'raw_value',
                        v_field_item->>'normalized_value',
                        v_field_item->>'status',
                        COALESCE((v_field_item->>'abstained')::boolean, FALSE),
                        CASE
                            WHEN v_field_item->'metadata_json' IS NULL OR v_field_item->'metadata_json' = 'null'::jsonb
                            THEN NULL
                            ELSE v_field_item->'metadata_json'
                        END,
                        v_now
                    );

                    FOR v_ev_item IN
                        SELECT value FROM jsonb_array_elements(COALESCE(v_field_item->'evidences', '[]'::jsonb))
                    LOOP
                        INSERT INTO public.evidence_references (
                            id, organization_id, extracted_field_id, document_version_id,
                            page_number, bbox_x, bbox_y, bbox_w, bbox_h,
                            quote_excerpt, extraction_method, created_at
                        ) VALUES (
                            v_ev_item->>'id',
                            v_run.organization_id,
                            v_field_id,
                            v_run.document_version_id,
                            (v_ev_item->>'page_number')::integer,
                            (v_ev_item->>'bbox_x')::double precision,
                            (v_ev_item->>'bbox_y')::double precision,
                            (v_ev_item->>'bbox_w')::double precision,
                            (v_ev_item->>'bbox_h')::double precision,
                            v_ev_item->>'quote_excerpt',
                            v_ev_item->>'extraction_method',
                            v_now
                        );
                    END LOOP;
                END LOOP;

                UPDATE public.processing_runs AS pr
                SET status = 'succeeded',
                    lease_expires_at = NULL,
                    lease_token_hash = NULL,
                    last_error_code = NULL,
                    last_error_detail = NULL,
                    result_json = CASE WHEN p_result_json IS NULL THEN NULL ELSE p_result_json::jsonb END,
                    readable = COALESCE(p_readable, FALSE),
                    readiness_state = NULL,
                    finished_at = GREATEST(v_now, COALESCE(v_run.started_at, v_now)),
                    updated_at = GREATEST(v_now, v_run.created_at)
                WHERE pr.id = v_run.id;

                SELECT COALESCE(MAX(ae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF p_audit_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Worker extraction audit sequence mismatch: expected %, got %', v_expected_seq, p_audit_sequence_number;
                END IF;

                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_expected_prev
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_expected_seq - 1;
                END IF;

                IF p_audit_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Worker extraction audit prev_event_hash mismatch for sequence %', p_audit_sequence_number;
                END IF;

                INSERT INTO public.audit_events (
                    id, organization_id, schema_version, sequence_number, actor_user_id,
                    event_type, target_entity_type, target_entity_id, payload_json,
                    prev_event_hash, event_hash, created_at
                ) VALUES (
                    p_audit_id, v_run.organization_id, 'jyxia.audit.v1', p_audit_sequence_number, NULL,
                    p_audit_event_type, 'processing_run', v_run.id, p_audit_payload_json::jsonb,
                    p_audit_prev_event_hash, p_audit_event_hash, p_audit_created_at
                );

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);
            END;
            $$;
            """
        )
    )

    # 12. jyxia_worker_prepare_extraction_completion_context
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_prepare_extraction_completion_context(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar
            )
            RETURNS TABLE (
                organization_id varchar,
                document_version_id varchar,
                document_id varchar,
                case_id varchar,
                policy_version varchar,
                max_attempts integer,
                should_chain_compare boolean,
                last_sequence integer,
                last_event_hash varchar
            )
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_doc_id varchar;
                v_case_id varchar;
                v_active_docs_count integer;
                v_other_active_doc_steps boolean;
                v_active_compare boolean;
                v_should_chain boolean := FALSE;
                v_last_seq integer;
                v_last_hash varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker extraction context rejected for session_user %', session_user;
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker extraction context rejected: invalid lease_token_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL
                   OR v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for extraction %', p_run_id;
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                SELECT dv.document_id::varchar, COALESCE(v_run.case_id, d.case_id)::varchar
                INTO v_doc_id, v_case_id
                FROM public.document_versions AS dv
                JOIN public.documents AS d
                  ON d.organization_id = dv.organization_id
                 AND d.id = dv.document_id
                WHERE dv.organization_id = v_run.organization_id
                  AND dv.id = v_run.document_version_id;

                IF v_case_id IS NOT NULL THEN
                    SELECT COUNT(*) INTO v_active_docs_count
                    FROM public.documents AS d
                    WHERE d.organization_id = v_run.organization_id
                      AND d.case_id = v_case_id
                      AND d.discarded_at IS NULL;

                    SELECT EXISTS (
                        SELECT 1
                        FROM public.processing_runs AS opr
                        JOIN public.document_versions AS odw
                          ON odw.organization_id = opr.organization_id
                         AND odw.id = opr.document_version_id
                        JOIN public.documents AS od
                          ON od.organization_id = odw.organization_id
                         AND od.id = odw.document_id
                        WHERE opr.organization_id = v_run.organization_id
                          AND od.case_id = v_case_id
                          AND od.discarded_at IS NULL
                          AND opr.id <> v_run.id
                          AND opr.step_type IN ('verify_object_integrity', 'extract_pdf_text')
                          AND opr.status IN ('queued', 'running', 'retry_wait')
                    ) INTO v_other_active_doc_steps;

                    SELECT EXISTS (
                        SELECT 1
                        FROM public.processing_runs AS cpr
                        WHERE cpr.organization_id = v_run.organization_id
                          AND cpr.case_id = v_case_id
                          AND cpr.step_type = 'compare_consistency'
                          AND cpr.status IN ('queued', 'running', 'retry_wait')
                    ) INTO v_active_compare;

                    v_should_chain := (
                        v_active_docs_count >= 2
                        AND NOT v_other_active_doc_steps
                        AND NOT v_active_compare
                    );
                END IF;

                SELECT COALESCE(MAX(ae.sequence_number), 0) INTO v_last_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF v_last_seq = 0 THEN
                    v_last_hash := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_last_hash
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_last_seq;
                END IF;

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);

                RETURN QUERY SELECT
                    v_run.organization_id::varchar,
                    v_run.document_version_id::varchar,
                    v_doc_id::varchar,
                    v_case_id::varchar,
                    v_run.policy_version::varchar,
                    v_run.max_attempts::integer,
                    v_should_chain::boolean,
                    v_last_seq::integer,
                    v_last_hash::varchar;
            END;
            $$;
            """
        )
    )

    # 13. jyxia_worker_complete_extraction_and_chain_compare
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_complete_extraction_and_chain_compare(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar,
                p_readable boolean,
                p_result_json text,
                p_fields_json text,
                p_audit_id varchar,
                p_audit_sequence_number integer,
                p_audit_event_type varchar,
                p_audit_payload_json text,
                p_audit_prev_event_hash varchar,
                p_audit_event_hash varchar,
                p_audit_created_at timestamptz,
                p_chain_run_id varchar,
                p_chain_case_id varchar,
                p_chain_engine_version varchar,
                p_chain_policy_version varchar,
                p_chain_idempotency_key varchar,
                p_chain_audit_id varchar,
                p_chain_audit_sequence_number integer,
                p_chain_audit_payload_json text,
                p_chain_audit_prev_event_hash varchar,
                p_chain_audit_event_hash varchar,
                p_chain_audit_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
                v_integrity_ok boolean;
                v_other_active_doc_steps boolean;
                v_active_compare boolean;
                v_field_item jsonb;
                v_ev_item jsonb;
                v_field_id varchar;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker extraction+chain rejected for session_user %', session_user;
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker extraction+chain rejected: invalid lease_token_hash';
                END IF;

                IF p_audit_event_type NOT IN ('processing_run.succeeded', 'processing_run.abstained') THEN
                    RAISE EXCEPTION 'Invalid extraction audit event_type %', COALESCE(p_audit_event_type, '<null>');
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL
                   OR v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for extraction completion of %', p_run_id;
                END IF;

                IF v_run.step_type <> 'extract_pdf_text' THEN
                    RAISE EXCEPTION 'Worker extraction+chain requires step_type extract_pdf_text';
                END IF;

                SELECT EXISTS (
                    SELECT 1
                    FROM public.processing_runs AS vr
                    WHERE vr.organization_id = v_run.organization_id
                      AND vr.document_version_id = v_run.document_version_id
                      AND vr.step_type = 'verify_object_integrity'
                      AND vr.status = 'succeeded'
                ) INTO v_integrity_ok;

                IF NOT v_integrity_ok THEN
                    RAISE EXCEPTION 'Extraction blocked: verify_object_integrity has not succeeded';
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                FOR v_field_item IN
                    SELECT value FROM jsonb_array_elements(COALESCE(p_fields_json, '[]')::jsonb)
                LOOP
                    v_field_id := v_field_item->>'id';
                    INSERT INTO public.extracted_fields (
                        id, organization_id, processing_run_id, document_version_id,
                        field_key, raw_value, normalized_value, status, abstained,
                        metadata_json, created_at
                    ) VALUES (
                        v_field_id,
                        v_run.organization_id,
                        v_run.id,
                        v_run.document_version_id,
                        v_field_item->>'field_key',
                        v_field_item->>'raw_value',
                        v_field_item->>'normalized_value',
                        v_field_item->>'status',
                        COALESCE((v_field_item->>'abstained')::boolean, FALSE),
                        CASE
                            WHEN v_field_item->'metadata_json' IS NULL OR v_field_item->'metadata_json' = 'null'::jsonb
                            THEN NULL ELSE v_field_item->'metadata_json'
                        END,
                        v_now
                    );

                    FOR v_ev_item IN
                        SELECT value FROM jsonb_array_elements(COALESCE(v_field_item->'evidences', '[]'::jsonb))
                    LOOP
                        INSERT INTO public.evidence_references (
                            id, organization_id, extracted_field_id, document_version_id,
                            page_number, bbox_x, bbox_y, bbox_w, bbox_h,
                            quote_excerpt, extraction_method, created_at
                        ) VALUES (
                            v_ev_item->>'id',
                            v_run.organization_id,
                            v_field_id,
                            v_run.document_version_id,
                            (v_ev_item->>'page_number')::integer,
                            (v_ev_item->>'bbox_x')::double precision,
                            (v_ev_item->>'bbox_y')::double precision,
                            (v_ev_item->>'bbox_w')::double precision,
                            (v_ev_item->>'bbox_h')::double precision,
                            v_ev_item->>'quote_excerpt',
                            v_ev_item->>'extraction_method',
                            v_now
                        );
                    END LOOP;
                END LOOP;

                UPDATE public.processing_runs AS pr
                SET status = 'succeeded',
                    lease_expires_at = NULL,
                    lease_token_hash = NULL,
                    last_error_code = NULL,
                    last_error_detail = NULL,
                    result_json = CASE WHEN p_result_json IS NULL THEN NULL ELSE p_result_json::jsonb END,
                    readable = COALESCE(p_readable, FALSE),
                    readiness_state = NULL,
                    finished_at = GREATEST(v_now, COALESCE(v_run.started_at, v_now)),
                    updated_at = GREATEST(v_now, v_run.created_at)
                WHERE pr.id = v_run.id;

                SELECT COALESCE(MAX(ae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF p_audit_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Worker extraction audit sequence mismatch: expected %, got %', v_expected_seq, p_audit_sequence_number;
                END IF;

                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_expected_prev
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_expected_seq - 1;
                END IF;

                IF p_audit_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Worker extraction audit prev_event_hash mismatch for sequence %', p_audit_sequence_number;
                END IF;

                INSERT INTO public.audit_events (
                    id, organization_id, schema_version, sequence_number, actor_user_id,
                    event_type, target_entity_type, target_entity_id, payload_json,
                    prev_event_hash, event_hash, created_at
                ) VALUES (
                    p_audit_id, v_run.organization_id, 'jyxia.audit.v1', p_audit_sequence_number, NULL,
                    p_audit_event_type, 'processing_run', v_run.id, p_audit_payload_json::jsonb,
                    p_audit_prev_event_hash, p_audit_event_hash, p_audit_created_at
                );

                SELECT EXISTS (
                    SELECT 1
                    FROM public.processing_runs AS opr
                    JOIN public.document_versions AS odw
                      ON odw.organization_id = opr.organization_id
                     AND odw.id = opr.document_version_id
                    JOIN public.documents AS od
                      ON od.organization_id = odw.organization_id
                     AND od.id = odw.document_id
                    WHERE opr.organization_id = v_run.organization_id
                      AND od.case_id = p_chain_case_id
                      AND od.discarded_at IS NULL
                      AND opr.id <> v_run.id
                      AND opr.step_type IN ('verify_object_integrity', 'extract_pdf_text')
                      AND opr.status IN ('queued', 'running', 'retry_wait')
                ) INTO v_other_active_doc_steps;

                SELECT EXISTS (
                    SELECT 1
                    FROM public.processing_runs AS cpr
                    WHERE cpr.organization_id = v_run.organization_id
                      AND cpr.case_id = p_chain_case_id
                      AND cpr.step_type = 'compare_consistency'
                      AND cpr.status IN ('queued', 'running', 'retry_wait')
                ) INTO v_active_compare;

                IF NOT v_other_active_doc_steps AND NOT v_active_compare THEN
                    INSERT INTO public.processing_runs (
                        id, organization_id, document_version_id, case_id, step_type,
                        triggered_by_user_id, policy_version, extractor_version,
                        idempotency_key, status, attempt_count, max_attempts,
                        available_at, readable, created_at, updated_at
                    ) VALUES (
                        p_chain_run_id, v_run.organization_id, v_run.document_version_id,
                        p_chain_case_id, 'compare_consistency', NULL,
                        p_chain_policy_version, p_chain_engine_version,
                        p_chain_idempotency_key, 'queued', 0, v_run.max_attempts,
                        v_now, FALSE, v_now, v_now
                    );

                    IF p_chain_audit_sequence_number <> (p_audit_sequence_number + 1) THEN
                        RAISE EXCEPTION 'Chained compare audit sequence mismatch';
                    END IF;
                    IF p_chain_audit_prev_event_hash <> p_audit_event_hash THEN
                        RAISE EXCEPTION 'Chained compare audit prev hash mismatch';
                    END IF;

                    INSERT INTO public.audit_events (
                        id, organization_id, schema_version, sequence_number, actor_user_id,
                        event_type, target_entity_type, target_entity_id, payload_json,
                        prev_event_hash, event_hash, created_at
                    ) VALUES (
                        p_chain_audit_id, v_run.organization_id, 'jyxia.audit.v1',
                        p_chain_audit_sequence_number, NULL, 'processing_run.queued',
                        'processing_run', p_chain_run_id, p_chain_audit_payload_json::jsonb,
                        p_chain_audit_prev_event_hash, p_chain_audit_event_hash, p_chain_audit_created_at
                    );
                END IF;

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);
            END;
            $$;
            """
        )
    )

    # 14. jyxia_worker_prepare_case_comparison_context (AUD-027 #4 strict latest extract + AUD-017 lock)
    latest_extract_order_sql = (
        """
                                            ORDER BY
                                                erun.created_at DESC,
                                                erun.id DESC
        """
        if hardened
        else """
                                            ORDER BY
                                                CASE WHEN erun.status = 'succeeded' THEN 0 ELSE 1 END,
                                                erun.created_at DESC,
                                                erun.id DESC
        """
    )
    extracted_fields_run_selector_sql = (
        """
                                                  SELECT latest_er.id
                                                  FROM (
                                                      SELECT er2.id, er2.status
                                                      FROM public.processing_runs AS er2
                                                      WHERE er2.organization_id = dv.organization_id
                                                        AND er2.document_version_id = dv.id
                                                        AND er2.step_type = 'extract_pdf_text'
                                                      ORDER BY er2.created_at DESC, er2.id DESC
                                                      LIMIT 1
                                                  ) AS latest_er
                                                  WHERE latest_er.status = 'succeeded'
        """
        if hardened
        else """
                                                  SELECT er2.id FROM public.processing_runs AS er2
                                                  WHERE er2.organization_id = dv.organization_id
                                                    AND er2.document_version_id = dv.id
                                                    AND er2.step_type = 'extract_pdf_text'
                                                    AND er2.status = 'succeeded'
                                                  ORDER BY er2.created_at DESC, er2.id DESC
                                                  LIMIT 1
        """
    )
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_prepare_case_comparison_context(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar
            )
            RETURNS text
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_case_row public.document_cases%ROWTYPE;
                v_last_audit_seq integer;
                v_last_audit_hash varchar;
                v_last_assess_seq integer;
                v_docs_json jsonb;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker comparison context rejected for session_user %', session_user;
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker comparison context rejected: invalid lease_token_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL
                   OR v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for comparison %', p_run_id;
                END IF;

                IF v_run.step_type <> 'compare_consistency' THEN
                    RAISE EXCEPTION 'Worker comparison context requires step_type compare_consistency';
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                SELECT dc.* INTO v_case_row
                FROM public.document_cases AS dc
                WHERE dc.organization_id = v_run.organization_id
                  AND dc.id = COALESCE(
                        v_run.case_id,
                        (
                            SELECT d.case_id
                            FROM public.document_versions AS dv
                            JOIN public.documents AS d
                              ON d.organization_id = dv.organization_id
                             AND d.id = dv.document_id
                            WHERE dv.organization_id = v_run.organization_id
                              AND dv.id = v_run.document_version_id
                        )
                  );

                IF v_case_row.id IS NULL THEN
                    RAISE EXCEPTION 'DocumentCase not found for compare_consistency run %', p_run_id;
                END IF;

                SELECT COALESCE(
                    jsonb_agg(
                        jsonb_build_object(
                            'document_id', d.id,
                            'document_kind', d.document_kind,
                            'document_subfamily', d.document_subfamily,
                            'source_label', d.source_label,
                            'quarantined', d.quarantined,
                            'discarded_at', d.discarded_at,
                            'versions', COALESCE((
                                SELECT jsonb_agg(
                                    jsonb_build_object(
                                        'version_id', dv.id,
                                        'document_id', dv.document_id,
                                        'version_number', dv.version_number,
                                        'sha256_hex', dv.sha256_hex,
                                        'mime_type', dv.mime_type,
                                        'created_at', dv.created_at,
                                        'is_current', dv.is_current,
                                        'superseded_by_version_id', dv.superseded_by_version_id,
                                        'integrity_status', (
                                            SELECT vrun.status FROM public.processing_runs AS vrun
                                            WHERE vrun.organization_id = dv.organization_id
                                              AND vrun.document_version_id = dv.id
                                              AND vrun.step_type = 'verify_object_integrity'
                                            ORDER BY vrun.created_at DESC, vrun.id DESC
                                            LIMIT 1
                                        ),
                                        'latest_extract', (
                                            SELECT jsonb_build_object(
                                                'run_id', erun.id,
                                                'status', erun.status,
                                                'extractor_version', erun.extractor_version,
                                                'readable', erun.readable,
                                                'outcome', erun.result_json->>'outcome'
                                            )
                                            FROM public.processing_runs AS erun
                                            WHERE erun.organization_id = dv.organization_id
                                              AND erun.document_version_id = dv.id
                                              AND erun.step_type = 'extract_pdf_text'
                                            {latest_extract_order_sql}
                                            LIMIT 1
                                        ),
                                        'extracted_fields', COALESCE((
                                            SELECT jsonb_agg(
                                                jsonb_build_object(
                                                    'extracted_field_id', ef.id,
                                                    'organization_id', ef.organization_id,
                                                    'document_version_id', ef.document_version_id,
                                                    'processing_run_id', ef.processing_run_id,
                                                    'field_key', ef.field_key,
                                                    'raw_value', ef.raw_value,
                                                    'normalized_value', ef.normalized_value,
                                                    'status', ef.status,
                                                    'abstained', ef.abstained,
                                                    'metadata_json', COALESCE(ef.metadata_json, '{{}}'::jsonb),
                                                    'evidences', COALESCE((
                                                        SELECT jsonb_agg(
                                                            jsonb_build_object(
                                                                'evidence_id', ev.id,
                                                                'organization_id', ev.organization_id,
                                                                'document_version_id', ev.document_version_id,
                                                                'extracted_field_id', ev.extracted_field_id,
                                                                'page_number', ev.page_number,
                                                                'bbox_x', ev.bbox_x,
                                                                'bbox_y', ev.bbox_y,
                                                                'bbox_w', ev.bbox_w,
                                                                'bbox_h', ev.bbox_h,
                                                                'quote_excerpt', ev.quote_excerpt,
                                                                'extraction_method', ev.extraction_method
                                                            ) ORDER BY ev.page_number ASC, ev.id ASC
                                                        )
                                                        FROM public.evidence_references AS ev
                                                        WHERE ev.organization_id = ef.organization_id
                                                          AND ev.document_version_id = ef.document_version_id
                                                          AND ev.extracted_field_id = ef.id
                                                    ), '[]'::jsonb)
                                                ) ORDER BY ef.field_key ASC
                                            )
                                            FROM public.extracted_fields AS ef
                                            WHERE ef.organization_id = dv.organization_id
                                              AND ef.document_version_id = dv.id
                                              AND ef.processing_run_id = (
                                                  {extracted_fields_run_selector_sql}
                                              )
                                        ), '[]'::jsonb),
                                        'human_reviews', COALESCE((
                                            SELECT jsonb_agg(
                                                jsonb_build_object(
                                                    'review_id', hr.id,
                                                    'document_version_id', hr.document_version_id,
                                                    'action_type', hr.action_type,
                                                    'field_key', hr.field_key,
                                                    'policy_version', hr.policy_version,
                                                    'created_at', hr.created_at
                                                ) ORDER BY hr.created_at ASC, hr.id ASC
                                            )
                                            FROM public.human_reviews AS hr
                                            WHERE hr.organization_id = dv.organization_id
                                              AND hr.document_version_id = dv.id
                                        ), '[]'::jsonb)
                                    ) ORDER BY dv.version_number ASC, dv.created_at ASC, dv.id ASC
                                )
                                FROM public.document_versions AS dv
                                WHERE dv.organization_id = d.organization_id
                                  AND dv.document_id = d.id
                            ), '[]'::jsonb)
                        ) ORDER BY d.id ASC
                    ),
                    '[]'::jsonb
                )
                INTO v_docs_json
                FROM public.documents AS d
                WHERE d.organization_id = v_run.organization_id
                  AND d.case_id = v_case_row.id;

                SELECT COALESCE(MAX(ae.sequence_number), 0) INTO v_last_audit_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF v_last_audit_seq = 0 THEN
                    v_last_audit_hash := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_last_audit_hash
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_last_audit_seq;
                END IF;

                SELECT COALESCE(MAX(ca.assessment_sequence), 0) INTO v_last_assess_seq
                FROM public.consistency_assessments AS ca
                WHERE ca.organization_id = v_run.organization_id
                  AND ca.case_id = v_case_row.id;

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);

                RETURN jsonb_build_object(
                    'organization_id', v_run.organization_id,
                    'case_id', v_case_row.id,
                    'case_code', v_case_row.case_code,
                    'procedure_reference', v_case_row.procedure_reference,
                    'declared_laterality', v_case_row.declared_laterality,
                    'last_assessment_sequence', v_last_assess_seq,
                    'last_audit_sequence', v_last_audit_seq,
                    'last_audit_event_hash', v_last_audit_hash,
                    'documents', v_docs_json
                )::text;
            END;
            $$;
            """
        )
    )

    # 15. jyxia_worker_complete_comparison_run
    op.execute(
        sa.text(
            f"""
            CREATE OR REPLACE FUNCTION public.jyxia_worker_complete_comparison_run(
                p_run_id varchar,
                p_worker_id varchar,
                p_lease_token_hash varchar,
                p_readiness_state varchar,
                p_axes_summary_json text,
                p_result_json text,
                p_assessment_json text,
                p_audit_id varchar,
                p_audit_sequence_number integer,
                p_audit_payload_json text,
                p_audit_prev_event_hash varchar,
                p_audit_event_hash varchar,
                p_audit_created_at timestamptz
            )
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            #variable_conflict use_column
            DECLARE
                v_owner_role varchar;
                v_now timestamptz;
                v_run public.processing_runs%ROWTYPE;
                v_org_locked varchar;
                v_case_id varchar;
                v_expected_seq integer;
                v_expected_prev varchar;
                v_expected_assess_seq integer;
                v_assess jsonb;
                v_axis_item jsonb;
                v_ev_link jsonb;
            BEGIN
                SELECT r.rolname INTO v_owner_role
                FROM pg_catalog.pg_class AS c
                JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles AS r ON r.oid = c.relowner
                WHERE n.nspname = 'public' AND c.relname = 'processing_runs';

                IF session_user <> 'jyxia_worker' AND session_user <> v_owner_role THEN
                    RAISE EXCEPTION 'Worker comparison completion rejected for session_user %', session_user;
                END IF;

                IF p_lease_token_hash IS NULL OR p_lease_token_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker comparison completion rejected: invalid lease_token_hash';
                END IF;

                IF p_audit_prev_event_hash IS NULL OR p_audit_prev_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker comparison completion rejected: invalid prev_event_hash';
                END IF;

                IF p_audit_event_hash IS NULL OR p_audit_event_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'Worker comparison completion rejected: invalid event_hash';
                END IF;

                v_now := pg_catalog.clock_timestamp();

                SELECT pr.* INTO v_run
                FROM public.processing_runs AS pr
                WHERE pr.id = p_run_id
                FOR UPDATE;

                IF v_run.id IS NULL
                   OR v_run.status <> 'running'
                   OR v_run.worker_id IS DISTINCT FROM p_worker_id
                   OR v_run.lease_token_hash IS DISTINCT FROM p_lease_token_hash
                   OR v_run.lease_expires_at IS NULL
                   OR v_run.lease_expires_at < v_now THEN
                    RAISE EXCEPTION 'Worker lease invalid or expired for comparison completion of %', p_run_id;
                END IF;

                IF v_run.step_type <> 'compare_consistency' THEN
                    RAISE EXCEPTION 'Worker comparison completion requires step_type compare_consistency';
                END IF;

                {org_lock_run}SELECT o.id INTO v_org_locked
                FROM public.organizations AS o
                WHERE o.id = v_run.organization_id
                FOR UPDATE;

                PERFORM pg_catalog.set_config('app.current_organization_id', v_run.organization_id, true);

                v_assess := p_assessment_json::jsonb;
                v_case_id := COALESCE(v_assess->>'case_id', v_run.case_id);

                SELECT COALESCE(MAX(ca.assessment_sequence), 0) + 1 INTO v_expected_assess_seq
                FROM public.consistency_assessments AS ca
                WHERE ca.organization_id = v_run.organization_id
                  AND ca.case_id = v_case_id;

                IF (v_assess->>'assessment_sequence')::integer <> v_expected_assess_seq THEN
                    RAISE EXCEPTION 'Assessment sequence mismatch: expected %, got %', v_expected_assess_seq, v_assess->>'assessment_sequence';
                END IF;

                INSERT INTO public.consistency_assessments (
                    id, organization_id, case_id, processing_run_id, assessment_sequence,
                    engine_name, engine_version, policy_version, input_fingerprint_sha256,
                    automated_axes_outcome, readiness_state, human_review_completed,
                    human_review_required, administrative_only, clinical_approval,
                    compared_documents_count, compared_snapshot_json, extraction_run_ids_json,
                    limitations_json, summary_json, assessed_at, created_at
                ) VALUES (
                    v_assess->>'id',
                    v_run.organization_id,
                    v_case_id,
                    v_run.id,
                    (v_assess->>'assessment_sequence')::integer,
                    v_assess->>'engine_name',
                    v_assess->>'engine_version',
                    v_assess->>'policy_version',
                    v_assess->>'input_fingerprint_sha256',
                    v_assess->>'automated_axes_outcome',
                    p_readiness_state,
                    (v_assess->>'human_review_completed')::boolean,
                    COALESCE((v_assess->>'human_review_required')::boolean, TRUE),
                    TRUE,
                    FALSE,
                    (v_assess->>'compared_documents_count')::integer,
                    v_assess->'compared_snapshot_json',
                    v_assess->'extraction_run_ids_json',
                    v_assess->'limitations_json',
                    v_assess->'summary_json',
                    v_now,
                    v_now
                );

                FOR v_axis_item IN
                    SELECT value FROM jsonb_array_elements(COALESCE(v_assess->'axes', '[]'::jsonb))
                LOOP
                    INSERT INTO public.consistency_axis_results (
                        id, organization_id, case_id, assessment_id, axis_name, status,
                        rule_code, justification, fields_used_json, compared_document_ids_json,
                        compared_version_ids_json, evidence_reference_ids_json,
                        comparison_items_json, limitations_json, engine_version,
                        administrative_only, clinical_approval, created_at
                    ) VALUES (
                        v_axis_item->>'id',
                        v_run.organization_id,
                        v_case_id,
                        v_assess->>'id',
                        v_axis_item->>'axis_name',
                        v_axis_item->>'status',
                        v_axis_item->>'rule_code',
                        v_axis_item->>'justification',
                        v_axis_item->'fields_used_json',
                        v_axis_item->'compared_document_ids_json',
                        v_axis_item->'compared_version_ids_json',
                        v_axis_item->'evidence_reference_ids_json',
                        v_axis_item->'comparison_items_json',
                        v_axis_item->'limitations_json',
                        v_axis_item->>'engine_version',
                        TRUE,
                        FALSE,
                        v_now
                    );

                    FOR v_ev_link IN
                        SELECT value FROM jsonb_array_elements(COALESCE(v_axis_item->'evidence_links', '[]'::jsonb))
                    LOOP
                        INSERT INTO public.consistency_axis_evidences (
                            id, organization_id, assessment_id, axis_result_id,
                            document_version_id, extracted_field_id, evidence_reference_id, created_at
                        ) VALUES (
                            v_ev_link->>'id',
                            v_run.organization_id,
                            v_assess->>'id',
                            v_axis_item->>'id',
                            v_ev_link->>'document_version_id',
                            v_ev_link->>'extracted_field_id',
                            v_ev_link->>'evidence_reference_id',
                            v_now
                        );
                    END LOOP;
                END LOOP;

                UPDATE public.document_cases AS dc
                SET readiness_state = p_readiness_state,
                    updated_at = GREATEST(v_now, dc.created_at)
                WHERE dc.organization_id = v_run.organization_id
                  AND dc.id = v_case_id;

                UPDATE public.processing_runs AS pr
                SET status = 'succeeded',
                    lease_expires_at = NULL,
                    lease_token_hash = NULL,
                    last_error_code = NULL,
                    last_error_detail = NULL,
                    readiness_state = p_readiness_state,
                    axes_summary = CASE WHEN p_axes_summary_json IS NULL THEN NULL ELSE p_axes_summary_json::jsonb END,
                    result_json = CASE WHEN p_result_json IS NULL THEN NULL ELSE p_result_json::jsonb END,
                    readable = TRUE,
                    finished_at = GREATEST(v_now, COALESCE(v_run.started_at, v_now)),
                    updated_at = GREATEST(v_now, v_run.created_at)
                WHERE pr.id = v_run.id;

                SELECT COALESCE(MAX(ae.sequence_number), 0) + 1 INTO v_expected_seq
                FROM public.audit_events AS ae
                WHERE ae.organization_id = v_run.organization_id;

                IF p_audit_sequence_number <> v_expected_seq THEN
                    RAISE EXCEPTION 'Worker comparison audit sequence mismatch: expected %, got %', v_expected_seq, p_audit_sequence_number;
                END IF;

                IF v_expected_seq = 1 THEN
                    v_expected_prev := repeat('0', 64);
                ELSE
                    SELECT ae.event_hash INTO v_expected_prev
                    FROM public.audit_events AS ae
                    WHERE ae.organization_id = v_run.organization_id
                      AND ae.sequence_number = v_expected_seq - 1;
                END IF;

                IF p_audit_prev_event_hash <> v_expected_prev THEN
                    RAISE EXCEPTION 'Worker comparison audit prev_event_hash mismatch for sequence %', p_audit_sequence_number;
                END IF;

                INSERT INTO public.audit_events (
                    id, organization_id, schema_version, sequence_number, actor_user_id,
                    event_type, target_entity_type, target_entity_id, payload_json,
                    prev_event_hash, event_hash, created_at
                ) VALUES (
                    p_audit_id, v_run.organization_id, 'jyxia.audit.v1', p_audit_sequence_number, NULL,
                    'processing_run.succeeded', 'processing_run', v_run.id, p_audit_payload_json::jsonb,
                    p_audit_prev_event_hash, p_audit_event_hash, p_audit_created_at
                );

                PERFORM pg_catalog.set_config('app.current_organization_id', '', true);
            END;
            $$;
            """
        )
    )


def upgrade() -> None:
    bind = op.get_bind()

    # Backfill missing case_id on existing chained extract_pdf_text / processing_runs rows (AUD-026)
    op.execute(
        sa.text(
            """
            UPDATE processing_runs
            SET case_id = (
                SELECT d.case_id
                FROM document_versions AS dv
                JOIN documents AS d
                  ON d.organization_id = dv.organization_id
                 AND d.id = dv.document_id
                WHERE dv.organization_id = processing_runs.organization_id
                  AND dv.id = processing_runs.document_version_id
            )
            WHERE case_id IS NULL
            """
        )
    )

    if bind.dialect.name == "postgresql":
        _apply_pg_functions(hardened=True)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        _apply_pg_functions(hardened=False)
