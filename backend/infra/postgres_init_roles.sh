#!/bin/sh
set -eu

: "${JYXIA_APP_DB_PASSWORD:?JYXIA_APP_DB_PASSWORD must be set before initializing PostgreSQL roles.}"
: "${JYXIA_AUTH_DB_PASSWORD:?JYXIA_AUTH_DB_PASSWORD must be set before initializing PostgreSQL roles.}"
: "${JYXIA_WORKER_DB_PASSWORD:?JYXIA_WORKER_DB_PASSWORD must be set before initializing PostgreSQL roles.}"

# Passwords are read inside psql via \getenv from the process environment, never via CLI -v arguments.
export JYXIA_APP_DB_PASSWORD JYXIA_AUTH_DB_PASSWORD JYXIA_WORKER_DB_PASSWORD

psql -v ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    -f /opt/jyxia/postgres_init_roles.sql
