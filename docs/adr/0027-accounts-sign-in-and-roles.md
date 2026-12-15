# ADR 0027: Accounts, sign-in and roles in phase 1

- Status: Proposed
- Date: 2026-12-15

## Context

ADR 0009 chose WebAuthn first, TOTP as fallback, optional client certificates,
Argon2id passwords and role-based access. Phase 1 step 5 builds it with four
roles: administrator, CA administrator, RA officer and auditor. This record
settles the details and states what is left for later.

## Decision

- **A second factor for everyone.** Every account signs in with a first factor,
  a password or a registered client certificate, then a second factor, a
  WebAuthn credential (security key or passkey) or a TOTP application. ADR 0009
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
- **WebAuthn.** The relying party comes from the `public_url` setting, which
  must be https (http only on localhost) and have no path. Without it, WebAuthn
  is off. Attestation is `none`, user verification is preferred, and
  credentials are not resident (discoverable). The sign counter is checked.
  WebAuthn keys belong to the user's authenticator, not to AINECA, so the
  crypto floor does not apply to them: Ed25519, ES256 (P-256) and RS256 are
  offered, in that order of preference. Authenticators only support certain
  algorithms (Windows Hello, for example, often only RS256), and these
  credentials sign no certificate.
- **Client certificates.** These are optional. The reverse proxy checks the
  chain and passes the certificate in the header named by
  `auth_client_cert_header`. The header may be in RFC 9440 form, PEM escaped as
  nginx does, or base64 DER. AINECA binds a certificate to an account by its
  SHA-256 fingerprint and checks its validity dates. On the web the certificate
  replaces the password but not the second factor. For the API it is enough on
  its own. The proxy must strip the header from incoming requests.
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
  429; this count is kept in Valkey and is skipped if Valkey is down.
- **API.** The API ignores the session cookie, so it needs no CSRF token. It
  accepts bearer tokens (`aineca_` and 43 random characters, stored as SHA-256,
  valid for at most 365 days, revocable, each with the roles of its owner) and
  registered client certificates. Requests without valid credentials get 401,
  in JSON, with `WWW-Authenticate: Bearer`.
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
  both roles. Roles are not yet scoped per CA. An administrator cannot remove
  their own admin role or disable their own account, and the last active
  administrator cannot be removed.
- **Audit.** Sign-in (successful, failed or refused), sign-out, account setup,
  factor and certificate changes, password changes, ending sessions, tokens,
  and the creation, changes and reset of accounts are all recorded in the audit
  chain. Account changes record each changed field before and after. Every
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
- Per-CA scoping, dual control (two-person approval), a key custodian role,
  OIDC sign-in and account e-mails (a setup link sent by mail) are left for
  later steps. ADR 0009 remains the target for these.
