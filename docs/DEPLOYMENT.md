# Run everything on Render

You need a GitHub account and a Render account. No local Python, Node, database, Docker installation or running PC is required to host this service. Windows customer applications still run on customers' machines; GitHub's Windows runner can build the SDK for you.

## 1. Put the source on GitHub

Create a private GitHub repository. Upload the contents of the supplied source ZIP to its root, preserving the folders and dotfiles. `render.yaml`, `Dockerfile`, `manage.py` and `README.md` must be at the root, not inside a second enclosing folder. Include `.github/workflows/test.yml` so cloud tests and Windows builds run. The admin key's plaintext is supplied in a separate private file outside the ZIP: **never upload ADMIN_ACCESS_KEY.txt**. `config/bootstrap_admin.json` is safe to include: it contains an Argon2id hash and masked identifier, not the admin key.

The Actions page runs Linux PostgreSQL/Redis tests, a dump/restore rehearsal, and a Windows SDK build. After the Windows job passes, download its `aegis-windows-cpp` artifact. Your own program still needs to link the SDK or build its source; no Windows compiler is needed to operate the licensing server.

## 2. Create the Render Blueprint

In Render choose **New → Blueprint**, connect the repository and use `render.yaml`. The Blueprint creates:

* `licensing-web`: the Docker Web Service serving every dashboard and API route.
* `licensing-db`: private PostgreSQL 17.
* `licensing-limits`: private Redis-compatible Key Value.

These use paid compute. Do not assume free web compute supports pre-deploy commands, or free databases provide managed backups. The Blueprint specifies plans, not a fixed price quotation. All three resources are in the same Render region. No Cloudflare account, Worker, proxy domain or external Redis provider is required.

No manually generated secrets are necessary. Render creates a persistent `ROOT_SECRET`; the application uses maintained HKDF-SHA-256 to derive separate purpose keys. Keep this root secret stable and back it up privately. PostgreSQL and Redis URLs are populated from their Render resources. `PUBLIC_ORIGIN` and allowed hosts default to Render's documented `RENDER_EXTERNAL_HOSTNAME`.

## 3. Automatic initialization

Render builds the Docker image, then runs `python scripts/render_deploy.py` on the pre-deploy instance. That command applies migrations, creates/updates `licensing_runtime`, grants restricted table access, provisions the initial admin verification record once and creates a starter project. Plaintext keys and passwords are not printed.

The initial deployment URL contains the migration owner's credentials in its Render environment because initialization needs them. Before starting Gunicorn, `scripts/start.py` replaces `DATABASE_URL` with the restricted runtime URL and uses `exec` to replace the process. Gunicorn workers receive the restricted URL, not the migration-owner URL. Runtime permissions exclude DDL and audit UPDATE/DELETE. Render's deployment environment and browser Shell remain privileged operator surfaces and must be protected. This is process separation, not a promise that a compromised Render account cannot access migration credentials.

The pre-deploy command requires paid web compute. Source/image build arguments are never used to bake runtime secrets into the image. Deploy failure leaves the previous version running where Render supports that behavior; inspect the deployment log instead of deleting the database.

## 4. Sign in and create projects

Open the Web Service's HTTPS `onrender.com` URL, then `/login`. Enter the 32-digit administrator key in the separately supplied private file. It is already provisioned; it is not a customer license. On first successful sign-in its HMAC lookup is finalized. It is not recreated after rotation or revocation on subsequent deployments.

Use **Projects → New project** for each application. Use **License keys → Generate license** to choose a customer reference, projects, expiration and device/session limits. Add later purchased projects by opening the existing license and choosing the `projects` action. **Integration** generates your C++ snippet with the correct HTTPS URL and project ID.

Recent confirmation means re-entering your own admin key within five minutes before sensitive operations. Your access key page rotates your key and revokes other sessions. Team access creates separate role-scoped admin keys rather than sharing your owner key.

## Optional custom domain

Add a domain in the Render Web Service's **Settings → Custom Domains**, follow its DNS verification instructions and wait for HTTPS. Then set `PUBLIC_ORIGIN=https://license.example.com` in Render and redeploy. The application adds that origin host and Render's default hostname to its default allowlist. You can explicitly set `ALLOWED_HOSTS` to exact comma-separated names. Render can disable its default hostname after a custom domain exists; that is optional here because there is no external edge layer to bypass. All accepted hostnames still enforce application authentication and rate limits.

## Configuration

| Variable | Default / behavior |
|---|---|
| `APP_ENV` | Blueprint sets `production`; staging enforces the same safeguards |
| `ROOT_SECRET` | Generated once by Render; derives purpose-separated runtime secrets |
| `DATABASE_URL` | Render-injected owner URL during deployment; replaced with runtime URL before Gunicorn starts |
| `REDIS_URL` | Private Render Key Value connection |
| `PUBLIC_ORIGIN` | HTTPS Render hostname; set explicitly for a custom domain |
| `ALLOWED_HOSTS` | Exact Render/public origin hosts; no wildcard |
| `TRUSTED_PROXY_CIDRS` | Empty by default: ignore forwarding headers and rate-limit using the socket peer |
| `API_IP_RATE` | 6000 per minute per derived address/peer; shared across instances |
| `NETWORK_MODE` | `off`; consumer WARP and VPN connections are allowed as transports |
| `NETWORK_OUTAGE` | `allow` for the optional intelligence signal only |
| `NETWORK_DENY_FLAGS` | `tor,proxy` if optional intelligence enforcement is enabled |
| `IPINFO_TOKEN` | Omitted; optional paid Custom API privacy intelligence |
| `AUDIT_RETENTION_DAYS` | 365 by default |
| `PORT` | Render-provided; Gunicorn binds `0.0.0.0:$PORT` |

Advanced deployments can override `DJANGO_SECRET_KEY`, `ADMIN_KEY_PEPPER`, `LICENSE_DIGEST_KEYS`, `LICENSE_ACTIVE_KID`, `LICENSE_UNIQUENESS_KEY`, `REFRESH_PEPPER`, `AUDIT_PEPPER`, `FERNET_KEYS`, `JWT_PRIVATE_KEY` and `JWT_KID`. Their purposes/rotation are in the operations guide. `.env.example` contains placeholders and is not loaded automatically.

## Proxy trust and application limits

Render's ingress terminates TLS and redirects public HTTP. The application marks requests secure for this deployment and never uses a visitor-supplied scheme header. It does not assume all Cloudflare or private IPs are trusted proxies. Without a verified proxy allowlist it ignores X-Forwarded-For, Forwarded, CF-Connecting-IP and old custom proxy headers. Rate limits may therefore aggregate visitors behind Render's load balancer; the higher configurable peer limit complements strict per-license and admin limits.

For per-client attribution, obtain and verify the actual ingress peer CIDRs and forwarding chain behavior for your deployment with Render, then configure `TRUSTED_PROXY_CIDRS`. The application walks from the socket peer right-to-left through trusted hops, stops at the first untrusted address and rejects malformed chains. Do not copy a guessed list of private ranges or trust the first supplied XFF entry. Optional IP intelligence should only be enabled after this attribution is verified, or it may classify the proxy rather than the customer. Account/license limits remain effective regardless of forwarding headers. Redis failures fail closed.

## Troubleshooting in Render

Use the Web Service's **Logs**, **Events** and browser **Shell**. Database/Redis external IP allowlists should remain empty; internal Render networking is used. A failing `healthz` means dependency availability is failing, not that an admin key is invalid.

If you lost the administrator key, open Render's browser Shell and run `python manage.py issue_admin_key owner`. This is a cloud command, not something to run on your PC. It prints a replacement once and revokes the old key/sessions. Treat shell access as administrator access. If migrations fail after introducing a uniqueness rule on existing data, resolve the duplicate business records deliberately rather than bypass the migration.

## Official platform references checked

The configuration was checked against [Render's official Blueprint reference](https://render.com/docs/blueprint-spec) and [live JSON Schema](https://render.com/schema/render.yaml.json). [Pre-deploy execution](https://render.com/docs/deploys), [Docker environment behavior](https://render.com/docs/docker), [default environment variables](https://render.com/docs/environment-variables), [custom domains](https://render.com/docs/custom-domains), [SQL-created credentials](https://render.com/docs/postgresql-credentials) and [backup capabilities](https://render.com/docs/postgresql-backups) were consulted. Recheck plan/account availability before approval. No Cloudflare-specific platform capability is required.
