# Aegis — hosted software licensing

A modern administration website and licensing API for your applications. **One GitHub repository and one website for the dashboard and API.** Host the web service and PostgreSQL on Railway, or use the included Render Blueprint. Cloudflare and a running PC are not required.

## Railway: web + PostgreSQL

For the two-service Railway setup, follow **[RAILWAY.md](RAILWAY.md)**. Shared rate limits use PostgreSQL, so Redis is optional. The guide includes the exact environment variables, pre-deploy command, health path, public domain and always-running settings. Railway does not apply `render.yaml`.

## Render: existing Blueprint option

1. Upload this repository's contents to your GitHub repository root, including `.github`, `Dockerfile` and `render.yaml`. Keep the separately supplied **ADMIN_ACCESS_KEY.txt** private; it is intentionally outside this repository.
2. In Render, select **New → Blueprint**, connect that GitHub repository and choose `render.yaml`. Approve the listed paid Web Service, PostgreSQL and Key Value resources. Render generates the root secret and connection settings automatically.
3. Let deployment finish. Migrations, the restricted database role, your initial administrator key and a starter project are provisioned automatically.
4. Open `https://YOUR-SERVICE.onrender.com/login` and enter the key from **ADMIN_ACCESS_KEY.txt**. No public registration, password setup or MFA enrollment is needed. Admin-key-only authentication is the explicitly selected design.

All server setup runs on Render. You do not run a server on your PC. See [the browser-only deployment guide](docs/DEPLOYMENT.md) if anything fails.

## How customers use it

Create one project for each program. Generate a customer's 32-digit license key and select the projects they purchased. The same key works in those applications; the server denies other projects. A non-revoked named customer can have only one current license. Add later purchases to that license's project access instead of generating another key.

The dashboard provides project creation/settings, license generation, customer references, multi-project grants, expiration/renewal, suspension/revocation, HWID/device resets, device/session limits, audit history, team permissions and CSV exports. The Integration page produces a project-specific C++ snippet and downloads the complete Windows SDK.

## What's inside

| Area | Implementation |
|---|---|
| Website | Responsive dark dashboard, projects, customers, licenses, device controls and integration |
| Admin authentication | Separate high-entropy admin keys, Argon2id verification plus HMAC lookup, secure revocable sessions |
| Customer authentication | 32-digit keys, keyed digests, project grants and P-256 device proof |
| Sessions | Project-bound short JWTs, online revocation, rotating refresh credentials, replay detection |
| Data | PostgreSQL, transactions, device/session integrity guards and protected audit records |
| Limits | Shared PostgreSQL atomic counters or optional Redis; counter failure denies requests |
| Deployment | Docker on Railway/Render, pre-deploy migrations/provisioning, one persistent root secret |
| Windows | WinHTTP, CNG, DPAPI, maintained JSON library, CMake and tests |
| Cloud builds | GitHub Actions builds/tests the Windows SDK and exposes a downloadable artifact |

[Railway deployment](RAILWAY.md) · [Architecture and threats](docs/ARCHITECTURE.md) · [API contract](docs/API.md) · [Render deployment](docs/DEPLOYMENT.md) · [Operations/recovery](docs/OPERATIONS.md) · [Windows SDK](client/README.md) · [Verification](docs/VERIFICATION.md).

No client-side key system can guarantee an application cannot be cracked. A person controlling the customer's machine can patch local checks. Device binding and challenge signatures control online access; they are not proof of an unmodified executable. Enforce permissions before serving valuable resources on the server. This is a custom licensing implementation with specific controls, not a substantiated claim to be a numerical multiple safer than another service.
