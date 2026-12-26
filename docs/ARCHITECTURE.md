# Architecture and threat model

```mermaid
flowchart LR
  A[Admin browser · private admin key] --> W[One web service · Django]
  C[Customer application · license + device proof] --> W
  W --> P[(Private PostgreSQL)]
  W -. optional counters .-> R[(Private Redis)]
  D[Platform pre-deploy initialization] --> P
```

Assumptions: one vendor workspace, many application projects, one current license per named customer, multiple project grants on that key, and shared license expiration/device/session limits. Payment collection is not implemented: after a purchase an authorized operator assigns the purchased project to the customer's existing license. No payment-provider credentials were supplied.

Django 5.2 LTS supplies sessions, CSRF, forms, encoding, password-hash verification, parameterized ORM access and migrations. cryptography supplies maintained P-256, Ed25519, Fernet and HKDF; PyJWT handles tokens. PostgreSQL supplies transactions, constraints and atomic shared rate counters. Redis is an optional counter backend. Windows uses WinHTTP/CNG/DPAPI and a pinned maintained JSON library. Root key derivation uses standard HKDF with distinct purpose labels, not a custom cryptographic primitive.

## Threats and controls

| Threat | Controls and residual risk |
|---|---|
| Brute force / credential stuffing | Customers/admins have separate random 32-digit keys, not reused passwords. Shared address, license and admin limits apply. Admin keys use Argon2id plus HMAC lookup; initial unindexed key verifies with Argon2id before establishing its digest. A stolen admin key grants that role's access: key-only login is not MFA. |
| Stolen licenses / modified clients | Product grants, device key proof, enrollment caps, session controls, explicit retire/reset and revocation. An unused stolen license can enroll first. Device identity does not prove genuine software. |
| Replay / session theft | Random server challenges, payload/action/key binding, atomic single-use consumption, short tokens and rotated refresh credentials with reuse detection. Admin cookies are HttpOnly/Secure/Strict, server-revocable, rotated and time-bounded. Same-user malware remains a threat. |
| IDOR / privilege escalation | Every admin query checks role and project scope. Shared licenses are visible/mutable to scoped staff only when they have all their projects. Sessions are bound to license, device and one project; one project's JWT cannot authorize another. |
| Injection / browser attacks | ORM binding, strict customer JSON schemas, validated forms, autoescaping, CSRF, restrictive CSP, no external scripts/fonts, safe errors and formula-safe CSV. Future unsafe templates/dependencies can weaken this. |
| Spoofed HWIDs / unauthorized transfers | Generated device key rather than raw serials; retired keys, quotas, cooldown and audited resets. Software key stores/VM snapshots can be cloned or invoked by sufficiently privileged software. |
| Automation / DoS / forged headers | Request/response caps, timeouts, bounded pools, shared Redis and explicit proxy trust. No guessed forwarding header is an identity. Render/edge capacity and cost limits remain operational concerns. |
| Secret leakage / compromised admin | Purpose-separated keys, no raw keys in URLs/logs, one-time display, session epochs, recent key confirmation and audited roles. A process/platform compromise can expose runtime secrets; a platform operator controls the deployment. |
| Dependency / operator compromise | Exact Python lock, pinned C++/CI sources, Dependabot, deployment checks, limited runtime role, protected audit and backup procedures. A lock is not proof of provenance; review upgrades and restrict platform access. |

## Keys and project entitlements

Customer keys are exactly 32 ASCII decimal digits, generated with `secrets.randbelow(10**32)` and zero padding. Treat them as strings, preserving leading zeros. Entropy is `log2(10**32)=106.30` bits; online rate controls still matter for abuse and stolen credentials. Keys appear only in HTTPS POST bodies or their initial admin generation result. Search is POST-based so a pasted key is not placed in a URL.

Customer lookup stores HMAC-SHA-256 and key ID; a separate stable HMAC uniqueness index preserves database uniqueness across lookup-key rotations. The original key is not recoverable from the database. Idempotent retries return record IDs, never full keys again. A partial UNIQUE rule permits only one non-revoked license for a nonempty customer reference; bulk unassigned keys remain available. Customer references are vendor-defined business identifiers, not customer login credentials.

A license grants its primary project plus selected projects. `product` in API payloads is the project's public slug, retained for API compatibility. Each session/JWT is bound to exactly one project and its current scopes. Adding a project to an existing license lets that customer use their same key there. Removing a project revokes its sessions and subsequent online checks deny access. Revoking/suspending a license affects every project on it. Scoped administrators must have every granted project before controlling a shared license.

Expiration is an absolute UTC time, a first-successful-activation duration, or the earlier of both. `now >= expiration` denies authorization. Failed activation rolls back first-activation state. Renewal extends an absolute expiration, clears the remaining activation-based duration and cannot resurrect revoked sessions. Suspension revokes sessions; resume permits new sessions. Revocation is permanent, with deliberate replacement permitted afterwards.

Activation, refresh and admin mutations lock the license. Live device/session caps are checked within those transactions and supplemented by PostgreSQL triggers and uniqueness constraints. Device count and concurrent-session allowance apply across the entire license, not per project. One device/project login replaces its prior session for that same device/project, preserving other project sessions. Set a session allowance appropriate to the number of simultaneous applications. A session remains allocated until logout, revocation or refresh expiry; closing an application without logout is not instantaneous server-side presence detection.

## Device binding and sessions

Only a generated P-256 public key/thumbprint is collected as a device signal; no disk, BIOS, MAC, CPU serial or process inventory. Use the same persisted CNG key name across your own programs so one Windows user consumes one enrollment across projects. The optional TPM provider fails if unsupported rather than silently weakening storage. Software-provider keys generally survive ordinary hardware changes but not profile loss/reinstallation; TPM changes can lose TPM-backed keys. VM cloning may duplicate keys. Hashing/HMAC identifiers does not make them anonymous: keys and IP tags are linkable pseudonymous data.

A reset retires selected/all device keys, revokes their sessions, consumes a reset and records a reason code. Default limit is three lifetime resets, seven days apart. A retired key cannot enroll again. The client must deliberately create a new device key/name after a reset. Never silently cycle keys to bypass limits.

Customer operations use 60-second server-generated challenges signed as ECDSA-P256/SHA-256, raw `r||s` base64url. Database row locks consume each challenge atomically. A timestamp alone is not replay protection. Refresh credentials rotate after use; reuse with valid device proof revokes the whole session family. Retain used digests until session cleanup.

Ed25519 JWTs have issuer `PUBLIC_ORIGIN`, audience `licensing-api`, expiration at most 120 seconds, project/scopes, license `sub`, session `sid`, device `did`, key thumbprint `cnf` and random `jti`. Refresh inactivity is 24 hours and session absolute lifetime is seven days. Every authorization rechecks current database state and proof, so committed revocation affects the next authorization; already running requests may finish. A service accepting only an offline JWT would introduce up to 120 seconds of delay and needs its own proof checks; that path is not implemented. There is no offline grace period. Outages deny new authorization.

## Administrator keys and recovery

The selected admin mode is **access key only**. Password/MFA login and public enrollment endpoints are not exposed. One key is pre-issued specifically for this deliverable: only its Argon2id hash/mask is in the repository, and plaintext is supplied separately. Render creates its owner record once; first successful login adds the HMAC index. Normal new keys have both Argon2id and domain-separated HMAC from creation. Customer licenses never authenticate administrators.

Admin keys have the same 106-bit random decimal format, but are separate credentials/tables. The maintained Django Argon2id hasher uses time cost 2, 102400 KiB and parallelism 8. Key theft is equivalent to compromise of that administrator's role. Re-enter the same active key within five minutes for sensitive mutations. Cookies rotate at sign-in/confirmation, idle timeout is 30 minutes and absolute lifetime eight hours. Epochs and credential revocation are checked on every request. Self key rotation revokes old keys and other sessions; owners can manage other staff subject to last-owner/self-change safeguards.

Lost owner access is recovered only through an authenticated Render browser Shell command, which revokes old keys and emits one replacement. There is no email-only or public recovery bypass. Render/GitHub accounts should themselves have strong platform MFA and restricted access.

## Network signals and WARP

The default network policy is off: consumer WARP, Cloudflare One Client and VPN connections are allowed as transports, while all licensing/device/velocity controls apply. A Cloudflare IP never proves trusted identity or membership in your own Zero Trust organization. The application does not infer which client application produced an IP.

An optional IPinfo Custom API `/privacy` adapter supports VPN/proxy/Tor/hosting/relay flags, a 15-minute Redis cache, 1-second connection/2-second read timeouts and a 16 KiB response limit. It transmits only public IP and provider credential. Subscription/privacy notices and verified client-IP attribution are prerequisites. Observe mode audits; enforce mode blocks configured flags, except specifically labeled consumer WARP transport. Labels are fallible: use audited per-license temporary overrides and stay in off/observe mode if unconditional WARP connectivity is required. Provider outage behavior is configurable; Redis authentication/rate outages always deny. This is a risk signal, never device trust.
