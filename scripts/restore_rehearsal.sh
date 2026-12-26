#!/usr/bin/env bash
set -euo pipefail
# Local/CI only. Targets a new, specifically named scratch database; never restore in place.
export PGHOST=127.0.0.1 PGPORT=5432 PGUSER=licensing PGPASSWORD=local-only-password
unset PGSERVICE PGDATABASE PGOPTIONS
mkdir -p backups
pg_dump --format=custom --no-owner --no-acl --file=backups/rehearsal.dump licensing
createdb licensing_restore_rehearsal
trap 'dropdb --if-exists licensing_restore_rehearsal' EXIT
pg_restore --exit-on-error --no-owner --no-acl --dbname=licensing_restore_rehearsal backups/rehearsal.dump
test "$(psql -At -d licensing -c 'SELECT count(*) FROM django_migrations')" = "$(psql -At -d licensing_restore_rehearsal -c 'SELECT count(*) FROM django_migrations')"
test "$(psql -At -d licensing -c 'SELECT count(*) FROM licensing_auditevent')" = "$(psql -At -d licensing_restore_rehearsal -c 'SELECT count(*) FROM licensing_auditevent')"
for table in licensing_license licensing_device licensing_clientsession licensing_refreshcredential; do
  test "$(psql -At -d licensing -c "SELECT count(*) FROM $table")" = "$(psql -At -d licensing_restore_rehearsal -c "SELECT count(*) FROM $table")"
done
test "$(psql -At -d licensing_restore_rehearsal -c "SELECT count(*) FROM licensing_license WHERE customer_ref = 'restore-rehearsal'")" -gt 0
test "$(psql -At -d licensing_restore_rehearsal -c "SELECT count(*) FROM pg_trigger WHERE tgname IN ('license_audit_guard','license_device_guard','license_session_guard')")" = 3
echo 'Restore rehearsal passed'
