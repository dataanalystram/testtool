-- Axiom PostgreSQL bootstrap. Run ONCE per cluster/database by a privileged operator
-- (local superuser, Cloud SQL `cloudsqlsuperuser`, RDS master user, Azure admin).
--
--   psql "$ADMIN_URL" -v ON_ERROR_STOP=1 -f deployment/postgres/bootstrap.sql
--
-- It creates one NOLOGIN group and four LOGIN roles, none of which is SUPERUSER or BYPASSRLS:
--   axiom_runtime     NOLOGIN group that holds every runtime grant and is named in RLS policies.
--                     It has NO CONNECT privilege anywhere: each login gets CONNECT only on its
--                     own database, so a silo login cannot reach another tenant's database.
--   axiom_migrator    owns the schema and runs migrations (separate, privileged credential)
--   axiom_app         the pooled API/worker login; member of axiom_runtime (INHERIT, no SET)
--   axiom_relay       the outbox relay; may read/update only the outbox table
--   axiom_provisioner control-plane tenant provisioning; may only call axiom.provision_tenant()
-- Passwords are NOT set here. Set them from your secret manager:
--   ALTER ROLE axiom_app PASSWORD :'app_password';
-- (or use IAM database authentication on managed clouds).

DO $$
DECLARE
    r text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'axiom_runtime') THEN
        CREATE ROLE axiom_runtime NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
    FOREACH r IN ARRAY ARRAY['axiom_migrator', 'axiom_app', 'axiom_relay', 'axiom_provisioner'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', r);
        ELSE
            EXECUTE format('ALTER ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', r);
        END IF;
    END LOOP;
    -- Runtime roles never inherit privileges from other roles.
    ALTER ROLE axiom_app NOINHERIT;
    ALTER ROLE axiom_relay NOINHERIT;
    ALTER ROLE axiom_provisioner NOINHERIT;
    -- Bounded statements for runtime roles (defence against runaway queries / DoS).
    ALTER ROLE axiom_app SET statement_timeout = '15s';
    ALTER ROLE axiom_app SET idle_in_transaction_session_timeout = '30s';
    ALTER ROLE axiom_relay SET statement_timeout = '15s';
END
$$;

-- The pooled login inherits runtime grants but can never SET ROLE to the group (PG16+ syntax).
GRANT axiom_runtime TO axiom_app WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;

-- Lock down the public schema (PostgreSQL 15+ default, made explicit).
REVOKE ALL ON SCHEMA public FROM PUBLIC;

DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO axiom_migrator', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO axiom_app, axiom_relay, axiom_provisioner', current_database());
END
$$;

-- Extensions that need elevated privileges are created here, never by migrations,
-- in a dedicated schema (never in public).
CREATE SCHEMA IF NOT EXISTS extensions;
REVOKE ALL ON SCHEMA extensions FROM PUBLIC;
GRANT USAGE ON SCHEMA extensions TO axiom_migrator, axiom_runtime;
CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

-- The application schema is owned by the migration role.
CREATE SCHEMA IF NOT EXISTS axiom AUTHORIZATION axiom_migrator;
REVOKE ALL ON SCHEMA axiom FROM PUBLIC;
GRANT USAGE ON SCHEMA axiom TO axiom_runtime, axiom_relay, axiom_provisioner;
