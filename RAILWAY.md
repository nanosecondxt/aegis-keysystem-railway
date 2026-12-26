# Railway setup — one website, two services

Use your existing `licensing-web` and `licensing-db` services. Keep the PostgreSQL volume. All hosting and setup commands run on Railway; your PC does not run the server. You do not need a Redis service with this version.

## 1. Update GitHub without flattening folders

Extract the updated source ZIP. Upload its contents to the repository root, preserving the directories. At the root you should see `Dockerfile`, `manage.py`, `requirements.lock`, `RAILWAY.md`, and directories `config/`, `licensing/`, `scripts/`, `templates/`, `static/`, `tests/`, `client/` and `.github/`.

`__init__.py` files belong in their respective package directories. Do not combine them or put migrations at the root. For example, the new migration goes at `licensing/migrations/0008_ratebucket.py`.

If using the smaller update ZIP, upload every included file at its existing path over the previous complete organized repository. It is not a full application by itself. GitHub's browser editor at `github.dev` can upload directories; open your repository and press `.`. Commit the changes when ready.

Keep `ADMIN_ACCESS_KEY.txt` and `RAILWAY_SETUP_PRIVATE.txt` private, outside GitHub. `config/bootstrap_admin.json` contains the existing admin verification hash and belongs in the repository. The previous private admin key still applies.

## 2. Configure the web service

Click **licensing-web → Settings**. Connect the correct GitHub repository/branch, using its repository root. Railway detects the root `Dockerfile`. Use Docker rather than automatic Python build detection. Do not set a separate build command.

| Setting | Value |
|---|---|
| Root directory | Repository root; leave the optional override empty |
| Dockerfile | `Dockerfile` |
| Pre-deploy command | `python scripts/render_deploy.py` |
| Pre-deploy timeout | `300` seconds initially |
| Start command | `python scripts/start.py` (or leave empty to use the equivalent Docker CMD) |
| Healthcheck path | `/healthz` |
| Replicas | `1` initially |
| Serverless / App Sleeping | **Off** for an always-running service |

The pre-deploy filename retains "render" for compatibility; it supports Railway too. It applies migrations, provisions the restricted database role and seeds the admin key once. Do not run it as a Docker image build command: it needs the private runtime database network.

## 3. Set web-service variables

In **licensing-web → Variables**, add:

| Variable | Value |
|---|---|
| `APP_ENV` | `production` |
| `DATABASE_URL` | `${{licensing-db.DATABASE_URL}}` |
| `ROOT_SECRET` | A private random value generated once; see below |
| `RATE_LIMIT_BACKEND` | `database` |
| `NETWORK_MODE` | `off` |
| `WEB_WORKERS` | `1` |
| `WEB_THREADS` | `2` |
| `DB_POOL_MAX` | `3` |
| `PORT` | `10000` |

The reference must use the database service's exact name, including the hyphen. Select the database's private `DATABASE_URL`, not `DATABASE_PUBLIC_URL`. Railway resolves the reference automatically. Keep both services in the same project/environment and region.

If `ROOT_SECRET` already exists, **keep its current value**. Changing it invalidates existing key lookups and credentials. If this is a fresh deployment and no value exists, copy the generated `ROOT_SECRET` from the separately supplied **RAILWAY_SETUP_PRIVATE.txt** into this web service. Save a private recovery copy. Do not put that file or value in GitHub, screenshots or logs. `.env.example` contains placeholders and is not loaded automatically.

Leave `REDIS_URL` unset. PostgreSQL supplies shared counters across processes and replicas, including failed-login counters. If its counter store fails, requests are denied rather than bypassing limits. Bounded cleanup removes expired counter rows during normal traffic. This is suitable for a small deployment; measure database load before scaling traffic. Optional Redis support remains available with `RATE_LIMIT_BACKEND=redis` and a private `REDIS_URL`.

Remove stale `PUBLIC_ORIGIN` or `ALLOWED_HOSTS` values copied from Render unless they intentionally identify your current custom domain. Otherwise they can cause host or CSRF errors.

## 4. Generate the website address

In **licensing-web → Settings → Networking → Public Networking**, choose **Generate Domain**, with target port **10000**. The application reads `RAILWAY_PUBLIC_DOMAIN` and uses its HTTPS address for the website, CSRF checks, API and C++ snippets. It also permits Railway's `healthcheck.railway.app` hostname for deployment checks.

For an HTTPS custom domain, set `PUBLIC_ORIGIN=https://your-domain.example` after verifying the domain in Railway. Allowed hosts are exact names; do not use `*`.

Apply the staged settings/variable changes and deploy the latest GitHub commit. Watch the build, pre-deploy and deployment logs. After the health check passes, visit `https://YOUR-DOMAIN/login` and enter the existing private admin access key. One web service serves both the dashboard and `/api/v1`.

## 5. Keep it running and watch cost

Choose a paid plan supporting persistent services. Disable **Serverless/App Sleeping** on both the web and database services, then deploy those setting changes. Keep one web replica initially, use private database networking and keep the database volume. Configure database backups before relying on customer records.

Railway Hobby has a $5 monthly subscription credited toward resource usage. The total is usage-based, so **$10/month is a budget target, not a fixed quote**. Check the projected bill after the service has been running. A hard spending limit shuts services down when reached, so it cannot guarantee both uninterrupted service and a fixed maximum bill. Budget alerts can warn you without deliberately stopping the service. Hosting cannot guarantee zero outages.

## If deployment still fails

Open **licensing-web → Deployments → failed deployment → Logs**. The canvas screenshot only reports failure; the actual error is in the build/pre-deploy/deploy log.

| Error or stage | Check |
|---|---|
| Missing files or Python modules | GitHub folder layout, `requirements.lock`, Dockerfile and repository root |
| Production configuration error | `ROOT_SECRET`, private `DATABASE_URL`, generated public domain and removal of stale origin/host overrides |
| Runtime role does not exist / login failed | Set the pre-deploy command and make sure it completed; keep `ROOT_SECRET` stable |
| Missing table `licensing_ratebucket` | Upload migration `0008_ratebucket.py`; apply the pre-deploy command before startup |
| Database connection failed | Private database reference and matching project/environment/region |
| Healthcheck 400 | Updated `config/hosting.py`, generated domain and exact allowed hosts |
| Healthcheck 503 | Database or configured rate store availability |
| Process killed / out of memory | Check measured memory, concurrent key-hash work and instance limits; a small worker count is a starting point, not a capacity guarantee |

Do not delete the database or regenerate the root secret to fix an unexplained deployment error. Share the last 30–50 relevant log lines with secrets removed.

Official references: [services and Docker detection](https://docs.railway.com/services), [pre-deploy commands](https://docs.railway.com/deployments/pre-deploy-command), [variable references](https://docs.railway.com/variables/reference), [health checks](https://docs.railway.com/deployments/healthchecks), [serverless settings](https://docs.railway.com/deployments/serverless), [pricing](https://docs.railway.com/pricing/plans) and [cost controls](https://docs.railway.com/pricing/cost-control).
