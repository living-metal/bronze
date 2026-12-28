#!/usr/bin/env bash
set -euo pipefail

# Verify PostgreSQL role isolation invariants for bronze_migrator and bronze_app.
# Expects PGHOST, PGPORT, PGDATABASE, PGUSER, and PGPASSWORD (or standard defaults).

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGDATABASE="${PGDATABASE:-bronze}"
PGUSER="${PGUSER:-postgres}"
BRONZE_APP_URL="${BRONZE_TEST_APP_DATABASE_URL:-postgres://bronze_app:bronze_app_dev@${PGHOST}:${PGPORT}/${PGDATABASE}?sslmode=disable}"

psql_admin() {
  psql -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" -d "${PGDATABASE}" -v ON_ERROR_STOP=1 -tAc "$1"
}

echo "Checking bronze_app role flags..."
app_flags="$(psql_admin "SELECT rolsuper || ',' || rolbypassrls || ',' || rolcreatedb || ',' || rolcreaterole FROM pg_roles WHERE rolname = 'bronze_app';")"
if [[ "${app_flags}" != "false,false,false,false" ]]; then
  echo "ERROR: bronze_app has unexpected privileges: ${app_flags} (expected false,false,false,false)" >&2
  exit 1
fi

echo "Checking bronze_migrator owns river schema..."
river_owner="$(psql_admin "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'river';")"
if [[ "${river_owner}" != "bronze_migrator" ]]; then
  echo "ERROR: river schema owner is '${river_owner}' (expected bronze_migrator)" >&2
  exit 1
fi

echo "Checking bronze_app cannot create tables in public..."
if psql "${BRONZE_APP_URL}" -v ON_ERROR_STOP=1 -c "CREATE TABLE public._rls_probe (id int);" >/dev/null 2>&1; then
  echo "ERROR: bronze_app was able to CREATE TABLE in public schema" >&2
  exit 1
fi

echo "Checking bronze_app cannot create tables in river..."
if psql "${BRONZE_APP_URL}" -v ON_ERROR_STOP=1 -c "CREATE TABLE river._rls_probe (id int);" >/dev/null 2>&1; then
  echo "ERROR: bronze_app was able to CREATE TABLE in river schema" >&2
  exit 1
fi

echo "PASS: PostgreSQL role separation invariants verified."
