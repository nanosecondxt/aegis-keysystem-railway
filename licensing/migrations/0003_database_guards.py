from django.db import migrations

SQL = r'''
CREATE FUNCTION license_audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('license.audit_retention', true) = 'on'
     AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = TG_RELID)
     AND TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'audit records are append only' USING ERRCODE = '42501';
END $$;
CREATE TRIGGER license_audit_guard BEFORE UPDATE OR DELETE ON licensing_auditevent
FOR EACH ROW EXECUTE FUNCTION license_audit_immutable();

CREATE FUNCTION license_device_cap() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE cap integer;
BEGIN
  IF NEW.revoked_at IS NULL THEN
    SELECT max_devices INTO cap FROM licensing_license WHERE id = NEW.license_id FOR UPDATE;
    IF (SELECT count(*) FROM licensing_device WHERE license_id = NEW.license_id
        AND revoked_at IS NULL AND id <> NEW.id) >= cap THEN
      RAISE EXCEPTION 'device limit' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER license_device_guard BEFORE INSERT OR UPDATE ON licensing_device
FOR EACH ROW EXECUTE FUNCTION license_device_cap();

CREATE FUNCTION license_session_cap() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE cap integer;
BEGIN
  IF NEW.revoked_at IS NULL AND NEW.expires_at > statement_timestamp()
     AND NEW.absolute_expires_at > statement_timestamp() THEN
    SELECT max_sessions INTO cap FROM licensing_license WHERE id = NEW.license_id FOR UPDATE;
    IF (SELECT count(*) FROM licensing_clientsession WHERE license_id = NEW.license_id
        AND revoked_at IS NULL AND expires_at > statement_timestamp()
        AND absolute_expires_at > statement_timestamp() AND id <> NEW.id) >= cap THEN
      RAISE EXCEPTION 'session limit' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER license_session_guard BEFORE INSERT OR UPDATE ON licensing_clientsession
FOR EACH ROW EXECUTE FUNCTION license_session_cap();
'''

def install(apps,schema_editor):
    if schema_editor.connection.vendor=='postgresql': schema_editor.execute(SQL)

def uninstall(apps,schema_editor):
    if schema_editor.connection.vendor=='postgresql':
        schema_editor.execute('DROP TRIGGER license_audit_guard ON licensing_auditevent; DROP FUNCTION license_audit_immutable(); '
                              'DROP TRIGGER license_device_guard ON licensing_device; DROP FUNCTION license_device_cap(); '
                              'DROP TRIGGER license_session_guard ON licensing_clientsession; DROP FUNCTION license_session_cap();')

class Migration(migrations.Migration):
    dependencies=[('licensing','0002_alter_adminuser_options_and_more')]
    operations=[migrations.RunPython(install,uninstall)]
