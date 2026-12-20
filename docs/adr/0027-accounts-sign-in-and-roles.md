# ADR 0027: Accounts, sign-in and roles in phase 1

- Status: Accepted (decided by Max on 2026-12-15); "No self-registration" amended
  by [ADR 0031](0031-mail-and-self-registration.md), "Brute force" by
  [ADR 0038](0038-sign-in-lock-per-account-and-address.md), dual control by
  [ADR 0040](0040-dual-control-for-ca-revocation-and-floor-exceptions.md),
  "API" and the registration of client certificates after the end-of-phase-1
  audit (2026-12-18), the count per address when Valkey is down on 2026-12-19,
  who gives the CA administrator role and one's own roles by ADR 0040
  (2026-12-20)
- Date: 2026-12-15

## Context

ADR 0009 chose WebAuthn first, TOTP as fallback, optional client certificates,
Argon2id passwords and role-based access. Phase 1 step 5 builds it with four
roles: administrator, CA administrator, RA officer and auditor. This record
settles the details and states what is left for later.

## Decision

- **A second factor for everyone.** Every account signs in to the web pages
  with a password, then a second factor, a WebAuthn credential (security key
  or passkey) or a TOTP application. ADR 0009
  asked this of CA and admin roles only. An RA officer approves certificates and
  an auditor reads the whole log, so no role is left out, and having one rule
  is simpler. An account that has no second factor cannot sign in.
- **No self-registration.** An administrator creates the account (web page, API
  or `aineca-manage user create`). This gives a one-time setup link that
  expires after 72 hours. AINECA stores only its SHA-256. On that link the owner
  chooses a password and adds a factor. A reset, for a lost factor or a leaked
  credential, removes the password, every factor, API token and client
  certificate, ends all sessions and gives a new link. The first administrator
  is created on the command line.
- **Passwords.** At least 12 characters and at most 256, and not the user name.
  They are hashed with Argon2id (m=64 MiB, t=3, p=4) in the PHC format by
  pyca/cryptography. Unknown accounts are checked against a dummy hash, so
  response times do not reveal which names exist. There are no composition
  rules and no expiry (NIST SP 800-63B).
- **TOTP.** RFC 6238 with SHA-1, 6 digits and 30-second steps, which is what
  every authenticator application supports. One step either side is accepted.
  A step that has been used is never accepted again. The seed is sealed with
  AES-256-GCM under a key derived from `secret_key` with HKDF-SHA256, and bound
  to the account by its id. A database dump alone gives no seeds.
- **WebAuthn.** The RP ID and the expected origin come from the `public_url`
  setting only, the public name of AINECA: never from the `Host` header or a
  forwarded header. `public_url` must be https (http only on localhost) and
  have no path. Without it, or when it names an IP address, WebAuthn is off.
  Setup links are built from it too; without it they are shown as a path.
  Attestation is `none`, user verification is preferred, and
  credentials are not resident (discoverable). The sign counter is checked.
  WebAuthn keys belong to the user's authenticator, not to AINECA, so the
  crypto floor does not apply to them: Ed25519, ES256 (P-256) and RS256 are
  offered, in that order of preference. Authenticators only support certain
  algorithms (Windows Hello, for example, often only RS256), and these
  credentials sign no certificate.
- **Reverse proxies.** `trusted_proxies` lists the addresses or networks of
  the reverse proxies. Their `X-Forwarded-For` and `X-Forwarded-Proto` are
  believed only when the request comes straight from one of them. The client
  address is found by walking `X-Forwarded-For` back from the right through
  trusted proxies only, so a client cannot insert an address of its choice.
  Every other forwarded header (host, port, prefix) is removed and never used.
  Gunicorn believes none of them, so there is one rule, in one place. This
  replaces `proxy_fix_hops`, which counted proxies without knowing them.
- **Client certificates, on a listener of their own.** These are optional and
  only for the REST API and the enrolment protocols, never for the web pages.
  A second gunicorn, `aineca-mtls`, terminates TLS itself (TLS 1.2 or later,
  strict X.509 checks) and requires a certificate from the CAs in
  `mtls_client_ca_path`. It listens on its own port, or behind a front proxy
  in TCP passthrough, routed on its own name (SNI), so no HTTP proxy stands
  between the client and AINECA. The application reads the certificate from
  the TLS connection, never from a header, so no proxy configuration can let a
  client forge one. Behind passthrough, the listener believes no forwarded
  header at all. It serves only the API and the protocols; everything else is
  404. AINECA binds a certificate to an account by its SHA-256 fingerprint
  and checks its validity dates. Since the end-of-phase-1 audit, the account
  proves it holds the key: the account page gives a code, good for ten
  minutes, that either comes back over the mTLS listener with the
  certificate, or is signed with the key and uploaded with the certificate
  (Max's choice, 2026-12-18: both ways are offered; certificates registered
  before stay). On the API it is enough on its own. The listener's TLS key
  reaches the `aineca-mtls` service alone, as a systemd credential.
- **Sessions.** The Flask session cookie (signed, `__Host-`, `Secure`,
  `HttpOnly`, `SameSite=Lax`) carries the account id, a session epoch and
  timestamps, and nothing secret. A session ends after 30 minutes idle or 12
  hours in all (both are settings). A password change, a reset, disabling the
  account or "sign out everywhere else" increments the account's epoch, which
  ends all its other sessions. The session is cleared at sign-in, to prevent
  session fixation. Changing one's own factors, password or tokens requires a
  sign-in less than 15 minutes old.
- **Brute force.** After five failures in a row an account is locked for 1, 2,
  4 and up to 60 minutes. Only someone who gives the right password learns that
  the account is locked. An address with 30 failures in 15 minutes gets HTTP
  429; this count is kept in Valkey. While Valkey is down, each web process
  keeps its own count, and both add up once it is back (amended 2026-12-19).
- **API.** The API ignores the session cookie, so it needs no CSRF token.
  A browser presents a registered client certificate by itself, though: so
  any write must send `Content-Type: application/json`, even without a body
  (`multipart/form-data` where a file is expected), or get 415, and a write
  whose `Sec-Fetch-Site` or `Origin` names another site gets 403. It
  accepts bearer tokens (`aineca_` and 43 random characters, stored as SHA-256,
  valid for at most 365 days, revocable, each with the roles of its owner) and,
  on the mTLS listener, registered client certificates. Requests without
  valid credentials get 401, in JSON, with `WWW-Authenticate: Bearer`.
- **Access control is deny by default.** Every view needs a signed-in user,
  except those of the public portal, help, API description, protocols, health
  and sign-in. A blueprint then requires a permission, and a view can require
  more. Roles map to permissions in one table (`aineca/auth/roles.py`), which a
  unit test pins:

  | Permission | Admin | CA | RA | Auditor |
  | --- | --- | --- | --- | --- |
  | Read the accounts | yes | | | yes |
  | Manage the accounts | yes | | | |
  | Read and verify the audit log, request a checkpoint | yes | yes | | yes |
  | Import an offline audit log | yes | yes | | |
  | CA pages (keys, CAs, profiles) | | yes | | |
  | RA pages (requests, revocations) | | | yes | |
  | Demo job (demo mode only) | yes | | | |

  An administrator manages AINECA, not the CAs. Someone who does both holds
  both roles. Roles are not yet scoped per CA. An administrator cannot change
  their own roles or disable their own account, and the last active
  administrator cannot be removed. The CA administrator role is given, and a
  CA administrator reset, on the server or with a CA administrator's agreement
  (ADR 0040, amended on 2026-12-20).
- **Audit.** Sign-in (successful, failed or refused), sign-out, account setup,
  factor and certificate changes, password changes, ending sessions, tokens,
  and the creation, changes and reset of accounts are all recorded in the audit
  chain. Account changes record each changed field before and after; the
  e-mail address and the display name only through a reference, as are the
  subject and issuer of a client certificate added or removed (ADR 0019). Every
  entry names the actor: the user, `<user> (API token <name>)`,
  `<user> (client certificate)`, `anonymous@<address>`, or
  `<system user> via aineca-manage`.
- **Dependencies.** `webauthn` (py_webauthn, by Duo Security, BSD) checks
  WebAuthn registrations and assertions. Its dependencies are cbor2, pyasn1,
  pyasn1-modules, and pyOpenSSL, which comes from PyCA like cryptography. A
  correct WebAuthn verifier (CBOR, COSE keys, attestation formats) is too
  large and too subtle to write here. `segno` (BSD, pure Python, no
  dependencies) draws the TOTP QR code as SVG on the server, so no script and
  no inline image are needed.

## Consequences

- pyOpenSSL pins cryptography to the versions it supports (49 to 51 today). A
  future cryptography upgrade may wait for a pyOpenSSL release.
- An instance upgraded to this version has no accounts. Every page except the
  public ones asks for a sign-in until an administrator is created with
  `aineca-manage user create <name> --role admin`.
- `proxy_fix_hops` is retired: an `aineca.toml` that still sets it stops the
  application with a message naming `trusted_proxies`, which the packaged file
  sets to the local proxy (`127.0.0.1` and `::1`).
- Behind TCP passthrough the mTLS listener only sees the address of the front
  proxy, not the client's: its logs and audit entries show that address. The
  certificate, not the address, identifies the caller there.
- Gunicorn's runtime control socket is turned off: systemd runs both
  services, and the socket would be one more administration interface.
- Per-CA scoping, dual control (two-person approval), a key custodian role,
  OIDC sign-in and account e-mails (a setup link sent by mail) are left for
  later steps. ADR 0009 remains the target for these.
