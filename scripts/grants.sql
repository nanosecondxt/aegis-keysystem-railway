\set ON_ERROR_STOP on
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO licensing_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO licensing_runtime;
REVOKE ALL ON licensing_auditevent FROM licensing_runtime;
GRANT SELECT, INSERT ON licensing_auditevent TO licensing_runtime;
REVOKE ALL ON django_migrations FROM licensing_runtime;
GRANT SELECT ON django_migrations TO licensing_runtime;
