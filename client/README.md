# Windows application integration

This is a complete Windows C++20 library and console example using WinHTTP, CNG and nlohmann/json 3.12.0 pinned to its source revision. It builds on MSVC 19.44 / Visual Studio 2022 17.14, CMake 3.24+, x64 and a Windows 10/11 SDK. The example targets Windows 10/11. It has been compiled and unit-tested on Windows; it has not been certified against every enterprise proxy or TPM.

Your licensing server runs entirely on Render. No local compiler is needed for server hosting. The dashboard's Integration page provides a project-specific snippet and full SDK source download. GitHub Actions builds the Windows example/library automatically: open the successful workflow run and download `aegis-windows-cpp` under Artifacts.

If you choose to build the client locally, use Developer PowerShell from the repository root:

```powershell
cmake -S client -B client/build -G 'Visual Studio 17 2022' -A x64
cmake --build client/build --config Release
ctest --test-dir client/build -C Release --output-on-failure
.\client\build\Release\loader_example.exe https://license.example.com
```

Git needs HTTPS access to the pinned JSON repository at configure time. No shared server secret, license key or bypass credential belongs in the executable. The product/project ID and HTTPS origin are public configuration. The example defaults to the automatically created `starter` project; set your own project ID in your program or copy its generated dashboard snippet. There is no TLS-verification-off flag: WinHTTP validates the Windows trust chain and requested hostname. Redirects are rejected to prevent forwarding credentials elsewhere. TLS 1.2 is the configured minimum/negotiated option in this sample. Windows manages root trust and revocation behavior according to its platform policy.

`Client::activate()` accepts an exact ASCII 32-digit key, obtains a challenge, verifies its action/payload hash, signs it with the persisted P-256 key, enrolls the public key, and keeps short-lived access and rotating refresh tokens internally. It returns only public session/device IDs. `session()` signs in a known device with license+proof. `authorize()` renews near expiration and calls the online scope check. `renew()` demonstrates explicit rotation. `logout()` revokes the server session. `main.cpp` demonstrates the entire lifecycle. `license_expired`, `license_suspended`, `license_revoked` and `invalid_license` have explicit user messages.

Calls on the same `Client` are serialized by a cancellation-aware timed mutex so simultaneous refreshes do not accidentally reuse a credential. Use exactly one owner of a persisted refresh credential; coordinating several processes requires a separate broker or a process-shared mutex. Never let two processes load and rotate the same DPAPI file. Destroying a client requires all callers to have returned.

Every public operation accepts `std::stop_token`:

```cpp
std::stop_source source;
// Pass source.get_token() to activate/renew/authorize/logout.
// Another thread can call source.request_stop().
```

Cancellation is cooperative. It is checked before network stages, during response reads, mutex waits and backoff. A synchronous WinHTTP stage can continue for its configured 5-second timeout; Windows DNS/proxy behavior may add platform latency. A 30-second wall-clock check bounds a completed read loop, plus the currently blocked stage. The library does not claim instantaneous cancellation. Responses cap at 32 KiB and JSON nesting at 16; required types, bounds, IDs and product binding are validated. Unexpected errors always deny authorization. Only challenge issuance is retried (at most three attempts, 200/400 ms exponential delay plus 0–199 ms jitter). Mutations and refresh rotation are not retried after ambiguous transport failures. A lost refresh response requires a license-key login with the same device key; this explicitly replaces that device's previous session. No new authorization is accepted while the service is unavailable. There is no offline grace.

The CNG key is per Windows user and named `LicenseControl.CustomerDevice.v1`. Use this same key name across your own applications so one Windows user enrolls one device across their purchased projects. Each application still constructs its own Client with its own project ID. No raw hardware serials are read. Set `tpm=true` in the `Client` constructor for hardware-backed Microsoft Platform Crypto Provider storage; unsupported TPMs fail rather than fall back silently. The key is non-exportable through the ordinary CNG API, but user/admin malware may still invoke it. After a server-side reset, use a new deliberate key-name version; do not automatically cycle keys on errors. Reinstall/profile loss and TPM changes may require a reset.

Persistence is optional; the console example uses memory only for session credentials. If needed:

```cpp
// Use an application directory under the current user's LOCALAPPDATA.
client.persist_refresh(L"C:\\Users\\YourUser\\AppData\\Local\\Vendor\\Licensing\\session.dpapi");
// On a later run, with the same Windows user and CNG device key:
client.restore_refresh(L"C:\\Users\\YourUser\\AppData\\Local\\Vendor\\Licensing\\session.dpapi");
```

Create that directory with an ACL limited to the current user, SYSTEM and administrators. DPAPI uses current-user protection; a different user/machine normally cannot decrypt it. Same-user malware is outside that protection. Each successful refresh must be followed by `persist_refresh` if persistence is enabled; an old saved credential is intentionally rejected as reuse. `restore_refresh` rotates and atomically replaces the saved file. A crash between rotation and storage requires license-key login. Remove the saved file on logout. Store neither the license nor the access token on disk. Strings holding the internal tokens and DPAPI plaintext buffers are zeroed on retirement where practical, but C++/JSON/HTTP libraries make transient copies; comprehensive memory secrecy is not promised.

The console logs only stable error codes/status and successful workflow messages. Do not add HTTP bodies, key strings, tokens, public-key fingerprints or signing buffers to diagnostics. Client checks can be patched. A signed challenge proves use of the enrolled key, not that an unmodified loader is running. Protect actual resources by enforcing permissions on the server; a boolean checked only by Windows code can always be changed locally.


After an administrator retires this same installation's device identity, the user can explicitly rebind with:

```powershell
loader_example.exe https://YOUR-SERVICE.onrender.com --new-device
```

The sample requires typing `REBIND` before deleting its own persisted CNG key and generating a new one. Do this only after a server-side reset or an intentional device replacement. It affects the shared device identity across your own projects. Applications can expose the same consent-based workflow using `DeviceKey::remove_local()` **before constructing a Client**. Do not automatically reset keys on every error; the server still enforces enrollment slots, reset quotas and cooldowns. Clear any persisted old refresh file when replacing the local key. Moving to another Windows installation normally creates a different key naturally.
