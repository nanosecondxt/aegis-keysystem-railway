# API v1

The API and dashboard share one Render origin. HTTPS, normal certificate/hostname verification and UTF-8 JSON are required. No CORS is enabled. Keys never appear in URLs. Bodies cap at 32 KiB; unknown customer fields, duplicate JSON names, invalid types/keys/curve points and malformed UUIDs are rejected. [openapi.json](openapi.json) supplies the machine-readable schemas.

## Projects and one customer key

`product` in the protocol means the public project ID. A license contains a primary project and additional project grants. The same license key can activate any granted project, while every session/JWT remains bound to one project. A project grant removal is enforced by current-state checks and revokes its sessions. All projects share that license's expiration, device quota and session allowance.

## Proof workflow

For every operation, first `POST /api/v1/challenges` with `{"action":ACTION,"payload":PAYLOAD}`. The response is HTTP 200 with string `challenge_id` (UUID), `message` and ISO UTC `expires_at`. For `authorize`/`logout`, also send `Authorization: Bearer ACCESS_TOKEN` on both requests. Other actions authenticate through their payload plus device proof.

The message is `licensing-v1\nUUID\nRANDOM_NONCE\nACTION\nPAYLOAD_HASH`. It is bound to the license/key, action and exact canonical payload. Canonical JSON sorts object keys, uses UTF-8 without whitespace/ASCII escaping and permits no floats/NaN. Allowed payload values are strings/objects. Sign the UTF-8 message using ECDSA P-256/SHA-256; send unpadded base64url of the fixed 64-byte `r||s` signature, each integer unsigned 32-byte big-endian. Public keys are exactly `{kty:'EC',crv:'P-256',x:BASE64URL32,y:BASE64URL32}`. The CNG SDK implements this encoding and checks message/payload binding before signing.

Then POST the operation endpoint with `{"payload":PAYLOAD,"challenge_id":UUID,"signature":BASE64URL_SIGNATURE}`. Single-use consumption is locked/atomic with the operation; expiry is 60 seconds. A timestamp alone is not replay protection. A committed replay returns 409. Do not retry an ambiguous mutation/refresh response; explicit same-device/project license login replaces its previous session safely.

| POST endpoint | Action | Exact payload | Authentication |
|---|---|---|---|
| `/api/v1/activate` | `activate` | `license_key`, `product`, `public_key` | 32 ASCII digits + new/existing device proof |
| `/api/v1/sessions` | `session` | `license_key`, `product`, `device_id` | Key + enrolled device proof |
| `/api/v1/sessions/renew` | `renew` | `refresh_token` | 43-character refresh + device proof |
| `/api/v1/authorize` | `authorize` | `session_id`, `product`, `scope` | Access bearer + device proof |
| `/api/v1/logout` | `logout` | `session_id` | Access bearer + device proof |

All successful operations return 200. Activation/session/renewal return all fields: `access_token` (EdDSA JWT), `token_type:'Bearer'`, `expires_in` (0–120), `refresh_token` (43 unpadded base64url chars), ISO `refresh_expires_at`, UUID `session_id`, UUID `device_id`, and `product`. Authorization returns `authorized:true`, UUID `license_id`, `product`, `scope`, ISO `valid_until`. Logout returns `revoked:true`.

Project IDs match `[a-z0-9_-]{1,48}`; scopes match `[a-z][a-z0-9:_-]{0,63}` and must be granted both by the JWT and current project configuration. Tokens contain issuer/audience/expiration, license, device, session, project, scopes and key binding. Every authorization also consults live database state and proof. There is no offline grace. Redis/database/service outages deny new authorization. Refresh is rotated and reuse revokes the session family. See architecture for exact lifecycle limits.

## Administrator authentication

`GET /login` returns the CSRF-protected key-entry form. `POST /login` uses form fields `access_key` (32 digits) and `csrfmiddlewaretoken`. No username, password, MFA code, customer key or public registration is accepted as an alternate admin login. The credential is a separate administrator access key. `/reauth` requires the same account's active admin key and rotates the browser session. The five-minute confirmation window protects sensitive mutations.

Administrative APIs use the existing HttpOnly browser session, not customer JWTs. Read a hidden CSRF form value from your own same-origin page and send it as `X-CSRFToken` for JSON POSTs. The production cookie is `__Host-admin`, Secure/HttpOnly/SameSite=Strict. Logout is `POST /logout`.

| Endpoint | Permission | Response / body |
|---|---|---|
| `GET /api/v1/admin/licenses` | Full admin session, scoped projects | Newest 100 visible `licenses` |
| `POST /api/v1/admin/licenses` | Owner/admin + recent key confirmation | Required `max_devices`, `max_sessions`, `count`; at least `projects` array or legacy `product`; optional `customer_ref`, `notes`, `duration_days`, `expires_at`. At least one expiration rule. 201 `{licenses,keys,replayed:false}` |
| `GET /api/v1/admin/licenses/{UUID}` | Visible shared license | `{license,devices,sessions}` |
| `POST /api/v1/admin/licenses/{UUID}` | Support for notes, owner/admin otherwise | `action`, reason code and action fields. Non-notes require recent confirmation. 200 `{license,replayed:false}` |

POST mutations require a UUID `Idempotency-Key` header. Fingerprints bind actor and normalized operation. A different operation under the same key is a 409 conflict. Replays return prior record IDs with `replayed:true` and omit one-time secrets. Records persist 30 days; never retry beyond that. Creating a named customer license is limited to count 1; a customer with a non-revoked key must receive additional project grants on it rather than another key. Empty-reference batches support up to 100 keys.

`LicenseRecord` includes `id`, masked `masked`, primary `product`, array `projects`, `status` (`active|suspended|revoked`), nullable ISO `expires_at`/`first_activated_at`, nullable `duration_days`, positive `max_devices`/`max_sessions`, strings `customer_ref`/`notes`, and nonnegative `reset_count`. Device records include `id`, `revoked`, `created_at`. Session records include `id`, `device_id`, `revoked`, `expires_at`. No digest or public-key coordinates are returned in admin record responses.

Mutation actions: `notes` (`notes`,`customer_ref`); `projects` (nonempty project-ID array); `suspend`; `resume`; `revoke`; `renew` (extended ISO `expires_at`); `reset` (optional `device_id`, absent means all); `revoke_sessions` (optional `session_id`, absent means all); `limits` (`max_devices`,`max_sessions`); `network_override` (`override_hours` 1–168). Reason is one of `customer_request`, `suspected_abuse`, `lost_device`, `billing`, `maintenance`, `security_incident`, `correction`.

Projects, team keys, policy, integration and key rotation have validated CSRF-protected dashboard forms. Owners create/edit projects; scoped staff cannot grant outside their assignments. A shared license is visible/mutable to scoped staff only if every granted project is assigned to them. Out-of-scope objects return 404.

## Errors

Application errors are `{error:{code:STABLE_LOWERCASE_CODE}}`, without exception strings or credentials. Malformed upstream/non-JSON responses always mean denial to the native client.

* 400: `invalid_request`, `invalid_public_key`, `invalid_forwarding`, `idempotency_key_required`, `duration_limit`, `policy_limit`, `renewal_must_extend`.
* 401: `invalid_license`, `invalid_access_token`, `invalid_refresh_token`, `invalid_proof`, `challenge_mismatch`, `challenge_expired`, `session_expired`, `session_revoked`, `refresh_reused`, `admin_auth_required`.
* 403: `product_denied`, `scope_denied`, `device_denied`, `session_denied`, `license_expired`, `license_suspended`, `license_revoked`, `network_restricted`, `permission_denied`, `reauth_required`.
* 404: `not_found`, `device_not_found`.
* 405: `method_not_allowed` for customer operations; other unsupported methods are also rejected.
* 409: `device_limit`, `session_limit`, `challenge_replayed`, `idempotency_conflict`, `revocation_permanent`, `reset_limit`, `reset_cooldown`, `reset_devices_first`, `revoke_sessions_first`, `self_change_denied`, `last_owner`, `customer_has_license`, `one_key_per_customer`.
* 413: `request_too_large`; 415: `unsupported_media_type`; 429: `rate_limited` (customer APIs include `Retry-After:60`); 500: `internal_error`; 503: `service_unavailable`, `rate_store_unavailable`, `network_intelligence_unavailable`.

Shared fixed-window limits: customer address/peer `API_IP_RATE` (default 6000/minute), resolved license 120/minute including challenge/operation, administrator address 20/5 minutes and global administrator login 100/5 minutes. Window-boundary bursts may be twice the nominal allowance. Trusted proxy configuration determines whether an address is a customer or aggregate ingress peer; no unverified header bypasses counters.
