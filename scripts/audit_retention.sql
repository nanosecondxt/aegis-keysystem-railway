-- OWNER-only maintenance, after offsite export and retention approval.
\set ON_ERROR_STOP on
\getenv retention_days AUDIT_RETENTION_DAYS
BEGIN;
SET LOCAL license.audit_retention = 'on';
DELETE FROM licensing_auditevent WHERE at < now() - (:'retention_days'::integer * interval '1 day');
COMMIT;
