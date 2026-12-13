# hotd0g Swift audit

Scope: all 1,620 Swift LOC under `poc/hotd0g/` (9 files), plus the directly
called license server/shim needed to validate exploitability.

## Findings

### Critical — client trusts unauthenticated activation responses

`LicenseManager.swift:143-175` accepts any JSON with `ok == true`, a non-empty
`token`, and non-empty `dk`. It never checks HTTP status, `rsig`, returned key,
server identity, or that `exp` is present and valid. `_XPD` only performs normal
CA validation; it is not certificate pinning (`LicenseManager.swift:290-304`).
The server's response signature is therefore dead data.

**Working PoC:** `python3 audit/exploit_license.py fake-server`, then enter the
printed URL. The script derives a valid encrypted `dk` using the same embedded
client secret, so the app reaches `activated = true` without a server-issued
license. ATS may require an HTTPS wrapper on a physical device.

### Critical — HMAC signing key is shipped in the app

`AntiTamper.swift:154-175` embeds the complete 16-byte `APP_SIGNING_KEY` and
uses a truncated 8-byte MAC. Anyone with the IPA can reproduce signatures and
choose arbitrary device IDs. The server treats the device field as authoritative
(`server/license_server.py:226-268`).

**Working PoC:**
`python3 audit/exploit_license.py forge-request URL VALID_ISSUED_KEY arbitrary-device`.
This creates or reuses an activation slot for a forged device. `VALID_ISSUED_KEY`
is required because the server still checks its database.

### High — unauthenticated bearer-token revocation

`server/license_server.py:300-313` deletes an activation using only `token`.
`LicenseManager.swift:190-210` sends the token without a signature or key. Any
party that obtains a token can destroy that activation; the endpoint does not
verify key/device ownership.

**Working PoC:** `python3 audit/exploit_license.py revoke-token URL TOKEN`.

### High — payload key and payload are recoverable offline

`Accounts3.dat` is AES-GCM, but the decryption key is returned to the client and
held in Keychain (`ContentView.swift:90-102`, `AntiTamper.swift:177-194`). The
same client-embedded HMAC secret lets an analyst derive the session wrapping and
recover `dk`; `_IC`, ptrace checks, and XOR string obfuscation do not provide a
security boundary. A local attacker can patch the `activated`/integrity branch or
extract the key at runtime.

### Medium — secret material and license state are exposed to UI/logs

`ActivationView.swift:10-12` displays the license key. `LicenseManager.swift:70`
logs server input and key length, and `ContentView.swift:573` displays full file
paths. This leaks identifiers and sensitive operational data through screenshots,
logs, and support captures.

### Medium — expiry is advisory only

Expiry sets `isExpired`, but `ContentView.swift:9-13` gates only on `activated`;
the Run action never checks `isExpired`. An expired activation can therefore run
the payload until local state is cleared.

### Medium — filesystem TOCTOU/symlink escape in the shim called by Swift

`Hotd0gShim.m:2106-2130` validates only the lexical path prefix and then calls
`open(... O_TRUNC ...)`. A symlink inside an allowed directory can redirect the
write outside the whitelist. The same lexical check pattern is used by mutations.
`hd_read` at `Hotd0gShim.m:361-378` has no whitelist at all. Fix with `openat` on
an opened/granted directory plus `O_NOFOLLOW`, and enforce canonical ancestry
after resolution.

## Negative checks

`canonicalize` rejects malformed key lengths; `NormalizedPrivatePath` removes
ordinary `..` traversal; mutation names reject `/`, `.`, and `..`. Those checks
do not fix the response-authentication, embedded-secret, or symlink findings.
