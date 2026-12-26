# Verification and deployment status

## Executed checks

* **Real PostgreSQL 17:** automatic Render initialization succeeded using a non-superuser migration identity with CREATEROLE/CREATEDB. Re-running initialization succeeded too, exercising restricted-role provisioning and one-time administrator seeding.
* **Real PostgreSQL test suite:** 55 passed, one skipped, with database rate limits selected for the application tests. This includes concurrent rate increments across connections, activation/device-cap enforcement, PostgreSQL cap triggers and immutable audit rows, project-bound sessions, cross-project rejection, purchased-project changes, one-key-per-customer rules, admin key/session/role checks, replay/refresh/revocation and Render/Railway environment handling. The skipped check requires a live shared Redis server.
* **Fresh SQLite suite:** 51 passed, five skipped (the four PostgreSQL-specific cases and the live Redis case). A packaged fresh install is also checked with migrations/static collection before tests.
* **Railway configuration on real PostgreSQL:** production initialization and repeat initialization passed without Redis. A separate process using only the restricted runtime role passed database rate enforcement, the Railway health hostname check and login rendering. Startup tests verify one worker/two threads and automatic production mode on Railway. This verifies the application configuration locally; it is not a live Railway deployment.
* **Nonempty backup restoration:** PostgreSQL 17 pg_dump/pg_restore succeeded into a separate empty database with license/device/session/audit records. Both the setup and verification instances were temporary workspace test databases; they were shut down after testing.
* **Windows C++:** MSVC 19.44 / Visual Studio 2022 Release builds succeeded for the SDK, example and tests. The CTest executable passed key validation, HTTPS-only origin enforcement, malformed/oversized JSON handling, bounded timeout retries, cancellation, CNG signing/key retirement and DPAPI round trip.
* **Cross-language proof:** a real CNG P-256 signature was accepted by the Python server's verification implementation.
* **Production settings:** Render-generated ROOT_SECRET configuration loaded successfully. The supplied private admin key matched the bundled Argon2id hash, and a source scan confirmed its plaintext is absent from the repository.
* **Django checks/migration state/dependencies:** checks passed, no missing model migrations, and pip reported no broken requirements.
* **Render Blueprint:** validated against Render's live official JSON Schema. Automatic provisioning is tested; no Cloudflare Worker/domain or local server is required.
* **UI:** login, overview, projects, license management, customer and integration pages rendered in Django tests. Desktop previews were visually inspected in an isolated headless browser using disposable sample data. These previews are examples, not a live customer deployment.

The deployed configuration intentionally does not force HSTS across unrelated subdomains or opt a domain into browser preload, resulting in two documented Django deployment warnings. Enable those policies only when all affected hosts are controlled and HTTPS-ready. The derived Django key passes the strong-key check.

## Still account-specific

No account resources have been created or changed by these local checks. The user's Railway screenshot shows an online database and failed web deployment; no account log access was supplied. Follow RAILWAY.md for Railway, or DEPLOYMENT.md for Render. The exact live failure still requires the failed deployment's log. The optional live Redis integration test and GitHub-hosted workflow/artifact upload still require execution in your repository. CI supplies Redis and PostgreSQL, exercises database counters across application tests, and builds the Windows artifact.

Actual Render TLS/domain behavior, verified proxy CIDRs if you need per-client IP attribution, production load/cost limits, paging/archive destinations and optional hardware-backed TPM compatibility need deployment-specific acceptance. The PostgreSQL restore check above is real, but it does not certify a restore of a future production Render backup.

Admin authentication is intentionally access-key-only, per the chosen requirement. Possession of an admin key grants that role's authority. A customer-controlled Windows program can be patched; online server authorization, project entitlements and protected-resource enforcement are the meaningful boundaries. No numerical superiority or uncrackability claim is made.
