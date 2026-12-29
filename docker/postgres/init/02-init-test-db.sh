#!/usr/bin/env bash
set -euo pipefail

# Provision a separate disposable bronze_test database for local integration tests
# so destructive migration tests never run against the persistent bronze dev database.

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname postgres <<'EOSQL'
SELECT 'CREATE DATABASE bronze_test'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'bronze_test')\gexec
EOSQL

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname bronze_test \
  -f /docker-entrypoint-initdb.d/01-init-roles.sql
