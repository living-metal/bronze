-- Bootstrap least-privilege PostgreSQL roles for local development and CI.
-- bronze_migrator owns tables and runs schema/River migrations.
-- bronze_app has NOSUPERUSER and NOBYPASSRLS so FORCE ROW LEVEL SECURITY always applies.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bronze_migrator') THEN
    CREATE ROLE bronze_migrator LOGIN PASSWORD 'bronze_migrator_dev'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bronze_app') THEN
    CREATE ROLE bronze_app LOGIN PASSWORD 'bronze_app_dev'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
END
$$;

-- Restrict database access to explicit roles only.
DO $$
BEGIN
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO bronze_migrator, bronze_app', current_database());
  EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', current_database());
END
$$;

-- Restrict public schema creation to bronze_migrator.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO bronze_migrator;
GRANT USAGE ON SCHEMA public TO bronze_app;

-- Create a dedicated schema for River queue tables owned by bronze_migrator.
CREATE SCHEMA IF NOT EXISTS river AUTHORIZATION bronze_migrator;
REVOKE ALL ON SCHEMA river FROM PUBLIC;
GRANT USAGE ON SCHEMA river TO bronze_app;

-- Ensure River tables, sequences, and functions created by bronze_migrator in the river schema
-- are accessible to bronze_app at runtime.
ALTER DEFAULT PRIVILEGES FOR ROLE bronze_migrator IN SCHEMA river
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO bronze_app;
ALTER DEFAULT PRIVILEGES FOR ROLE bronze_migrator IN SCHEMA river
  GRANT USAGE, SELECT ON SEQUENCES TO bronze_app;
ALTER DEFAULT PRIVILEGES FOR ROLE bronze_migrator IN SCHEMA river
  GRANT EXECUTE ON FUNCTIONS TO bronze_app;
