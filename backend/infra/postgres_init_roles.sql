-- Idempotent PostgreSQL runtime role provisioning for JYXIA (4-role separation of duties).
-- Usage with psql (reads passwords from environment variables via \getenv — never pass passwords in CLI argv):
--   JYXIA_APP_DB_PASSWORD='...' JYXIA_AUTH_DB_PASSWORD='...' JYXIA_WORKER_DB_PASSWORD='...' \
--     psql -v ON_ERROR_STOP=1 -f postgres_init_roles.sql
--
-- Separation of duties:
--   1. The migration owner (current bootstrap/owner role) owns schema DDL and SECURITY DEFINER functions.
--   2. The HTTP API runtime role `jyxia_app` is strictly NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION
--      and CANNOT directly INSERT/UPDATE `auth_sessions` or access `oidc_auth_states`.
--   3. The dedicated OIDC authentication role `jyxia_auth` is strictly NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION
--      and is scoped strictly to OIDC handshake, federated identity lookup, and session creation (ZERO operational table grants).
--   4. The background worker role `jyxia_worker` is strictly NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION
--      and receives EXECUTE only on scoped queue/lease SECURITY DEFINER functions (zero direct table grants).
--   5. All table/function GRANTs are applied/refreshed by Alembic migrations 0003-0013.

\if :{?jyxia_app_password}
\else
  \getenv jyxia_app_password JYXIA_APP_DB_PASSWORD
\endif
\if :{?jyxia_auth_password}
\else
  \getenv jyxia_auth_password JYXIA_AUTH_DB_PASSWORD
\endif
\if :{?jyxia_worker_password}
\else
  \getenv jyxia_worker_password JYXIA_WORKER_DB_PASSWORD
\endif

SELECT format(
    $$
    DO $role_init$
    BEGIN
        IF length(trim(%L)) = 0 THEN
            RAISE EXCEPTION 'JYXIA_APP_DB_PASSWORD must be provided via environment variable.';
        END IF;
        IF length(trim(%L)) = 0 THEN
            RAISE EXCEPTION 'JYXIA_AUTH_DB_PASSWORD must be provided via environment variable.';
        END IF;
        IF length(trim(%L)) = 0 THEN
            RAISE EXCEPTION 'JYXIA_WORKER_DB_PASSWORD must be provided via environment variable.';
        END IF;

        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_app') THEN
            CREATE ROLE jyxia_app
                LOGIN
                PASSWORD %L
                NOSUPERUSER
                NOCREATEDB
                NOCREATEROLE
                NOINHERIT
                NOREPLICATION
                NOBYPASSRLS;
        ELSE
            ALTER ROLE jyxia_app
                WITH LOGIN
                PASSWORD %L
                NOSUPERUSER
                NOCREATEDB
                NOCREATEROLE
                NOINHERIT
                NOREPLICATION
                NOBYPASSRLS;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_auth') THEN
            CREATE ROLE jyxia_auth
                LOGIN
                PASSWORD %L
                NOSUPERUSER
                NOCREATEDB
                NOCREATEROLE
                NOINHERIT
                NOREPLICATION
                NOBYPASSRLS;
        ELSE
            ALTER ROLE jyxia_auth
                WITH LOGIN
                PASSWORD %L
                NOSUPERUSER
                NOCREATEDB
                NOCREATEROLE
                NOINHERIT
                NOREPLICATION
                NOBYPASSRLS;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'jyxia_worker') THEN
            CREATE ROLE jyxia_worker
                LOGIN
                PASSWORD %L
                NOSUPERUSER
                NOCREATEDB
                NOCREATEROLE
                NOINHERIT
                NOREPLICATION
                NOBYPASSRLS;
        ELSE
            ALTER ROLE jyxia_worker
                WITH LOGIN
                PASSWORD %L
                NOSUPERUSER
                NOCREATEDB
                NOCREATEROLE
                NOINHERIT
                NOREPLICATION
                NOBYPASSRLS;
        END IF;

        EXECUTE format('GRANT CONNECT ON DATABASE %%I TO jyxia_app', current_database());
        EXECUTE format('GRANT CONNECT ON DATABASE %%I TO jyxia_auth', current_database());
        EXECUTE format('GRANT CONNECT ON DATABASE %%I TO jyxia_worker', current_database());
    END
    $role_init$;
    $$,
    :'jyxia_app_password',
    :'jyxia_auth_password',
    :'jyxia_worker_password',
    :'jyxia_app_password',
    :'jyxia_app_password',
    :'jyxia_auth_password',
    :'jyxia_auth_password',
    :'jyxia_worker_password',
    :'jyxia_worker_password'
) \gexec

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM jyxia_app;
GRANT USAGE ON SCHEMA public TO jyxia_app;
REVOKE ALL ON SCHEMA public FROM jyxia_auth;
GRANT USAGE ON SCHEMA public TO jyxia_auth;
REVOKE ALL ON SCHEMA public FROM jyxia_worker;
GRANT USAGE ON SCHEMA public TO jyxia_worker;
