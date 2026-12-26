# Render operations and recovery

All normal operations happen in the dashboard or Render's browser interface/Shell. You do not need to keep a PC running.

## Administrator access

Keep the supplied initial admin key in a password manager. Do not upload the separate plaintext file to GitHub. Rotate it from **Your access key** after saving your replacement. Create separate Team access keys for other people instead of sharing the owner key; assign only necessary projects/roles. Keep a second enabled owner for operational recovery.

If every owner loses access, open the trusted Render browser Shell and run:

```bash
python manage.py issue_admin_key owner
```

This disables old keys/sessions for that account and prints one replacement. Protect Shell access with Render's platform authentication/MFA. This is not a public endpoint. The initial bundled key is never reactivated by redeploying after a rotation.

Incident-wide revocation:

```bash
python manage.py revoke_all_sessions
```

This revokes browser epochs/database sessions and all customer sessions. Investigate before issuing new access.

## Runtime credentials and root secret

Render keeps `ROOT_SECRET` outside the database and repository. Standard HKDF separates admin lookup, license lookup, uniqueness, refresh, audit, Django and signing purposes. Keep an encrypted recovery copy of the root separately from database backups. The pre-deploy environment holds migration credentials; startup derives the runtime role password, replaces the database URL and execs Gunicorn with the restricted environment. Platform/Shell access remains privileged. Monitor for accidental changes to this separation.

Do not casually rotate `ROOT_SECRET`: it protects existing customer lookup/index data and credentials. To rotate individual purposes without invalidating everything, pin the current relevant derived values as explicit Render secret overrides first, then plan one purpose at a time. If an entire root leaks, rotate runtime secrets, revoke sessions, independently recover administrators and plan license reissue where old digest/index keys cannot be retained safely. Database backups require the keys valid at their snapshot.

Lookup HMAC rotation: add a new ID/secret to `LICENSE_DIGEST_KEYS` on every instance, then select it using `LICENSE_ACTIVE_KID`. Successful key authentication lazily moves the lookup digest; refresh-only traffic cannot. Retain older lookup secrets until every relevant license is migrated, retired or reissued. The stable `LICENSE_UNIQUENESS_KEY` cannot be rebuilt without plaintext keys, so changing it requires controlled reissue. Never claim transparent rotation of that index.

Changing `ADMIN_KEY_PEPPER` requires explicit reissue of existing indexed admin keys through the trusted operator path. Changing `REFRESH_PEPPER` invalidates refresh credentials; revoke customer sessions. Changing the JWT private key/key ID rejects existing access JWTs; refresh sessions can obtain new tokens. Only one active signing key is implemented, so coordinate a maintenance deployment. Django key changes revoke browser authentication; IP/audit pepper changes reset correlation/counter identities. SQL-created runtime DB credentials are managed by the deployment script, not automatically by Render credential rotation.

## Auditing and alerts

Audit events include administrator login/failure/key issuance/rotation/recovery, roles, projects/policies, license generation/mutation, customer project grants, device enrollment/reset, session logout/reuse, denied/replayed requests and network risk/outages. No full customer/admin keys, passwords, bearer/refresh tokens, raw IPs or hardware serials are copied to the security stream. Keep edge/APM body/header capture off. Free-text business notes are protected application data, not safe places for secrets.

The runtime DB role cannot update/delete audit rows; PostgreSQL's guard rejects routine modification. Owners/platform operators can deliberately change schema, and a compromised process can append false events. For independent evidence, archive audits to separately controlled immutable encrypted storage. That destination is not provisioned automatically.

Render Shell alert evaluation:

```bash
python manage.py security_report --minutes 15 --failed-logins 20 --api-denials 200
```

It emits only aggregate counts and exits nonzero on anomalies. Connect it to your approved Render cron/monitoring destination if desired; no unsolicited outbound messaging integration is configured. Monitor web 5xx/latency/memory, database storage/pool saturation, Redis availability, backup age and billing. Monitor admin key/role changes and refresh reuse immediately.

Daily operational cleanup can run from Render Shell or a Render cron:

```bash
python manage.py maintenance
```

It removes old challenges, expired server/browser sessions and refresh history, and 30-day idempotency records. Audit retention defaults to 365 days; run owner-only `scripts/audit_retention.sql` after confirming offsite archive retention. Device/license business records need a separate reviewed retention policy. IP cache entries expire after 15 minutes. Review product assignments and dormant staff regularly.

## Backups and restoration — Render UI

Use paid Render PostgreSQL point-in-time recovery and logical exports. In the database's **Recovery** page, select **Create export** for a logical snapshot or **Restore database** for PITR. PITR creates a separate restored database so you can validate it before switching connections. Current official paid recovery windows depend on workspace plan (Hobby three days, Pro or higher seven); free databases have no managed recovery. See [Render recovery documentation](https://render.com/docs/postgresql-backups) and verify your actual plan.

Protect downloaded exports and root-secret recovery material with encryption, restrictive access and independent retention. Do not upload dumps or secret files to GitHub. A live Web Service's ephemeral filesystem is not a backup. Set and measure an RPO/RTO appropriate to your product; rehearse monthly.

For a restore: create a separate recovery instance in Render, match the code version/schema, configure the correct saved root/purpose keys, validate counts/project grants/device bindings/admin access on an isolated service, revoke all sessions, reconcile post-snapshot revocations/role changes against the audit archive, then update the production Web Service's database reference and deploy. Keep the damaged original until the incident review is complete. Never experiment by restoring over the only production database.

The cloud CI workflow seeds nonempty license/device/session data, runs `scripts/restore_rehearsal.sh` with PostgreSQL 17 tools in a container and checks counts plus integrity triggers after restoring to a disposable database. It has not been run in your GitHub account yet. A restore procedure in a repository is not proof that your own production backup has been successfully restored.

Advanced trusted operator commands using PostgreSQL 17 tools (on a controlled cloud maintenance environment/Render job, not required for normal UI deployment):

```bash
pg_dump --format=custom --no-owner --no-acl --file=licensing.dump
pg_restore --list licensing.dump
pg_restore --exit-on-error --no-owner --no-acl --dbname=EMPTY_RESTORE_DATABASE licensing.dump
```

Supply credentials/TLS using protected libpq environment/password files or secret-manager injection, not literal secrets in shell history. Restore only into a new empty database. Restrict external ingress during any deliberate maintenance window and restore the private-only allowlist afterwards. Provision/grant the runtime role on the restored cluster before serving traffic.

## Incident response

Contain compromised staff/licenses/sessions, preserve audit evidence, isolate vulnerable builds, rotate exposed purposes, reissue affected credentials and recover from a trusted code commit/verified backup. Inspect grants, devices/resets, admin recovery and refresh reuse. Reopen after validating the server-side permission paths. No obfuscation or client integrity check replaces those paths. Key-only admin authentication, client control, privileged operator compromise, IP false positives and DoS remain explicit risks.
