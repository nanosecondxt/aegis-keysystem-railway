-- Run using the database OWNER after migrations. Never give this role to the web service.
-- RUNTIME_DB_PASSWORD is read from environment; its value is never included in this file.
\set ON_ERROR_STOP on
\getenv runtime_password RUNTIME_DB_PASSWORD
CREATE ROLE licensing_runtime LOGIN PASSWORD :'runtime_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE :"DBNAME" TO licensing_runtime;
GRANT USAGE ON SCHEMA public TO licensing_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO licensing_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO licensing_runtime;
REVOKE ALL ON licensing_auditevent FROM licensing_runtime;
GRANT SELECT, INSERT ON licensing_auditevent TO licensing_runtime;
REVOKE ALL ON django_migrations FROM licensing_runtime;
GRANT SELECT ON django_migrations TO licensing_runtime;
-- After each migration, rerun grants.sql for newly added tables; no default broad audit grants.
