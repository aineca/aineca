# ADR 0009: Authentication and RBAC (AD-9)

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review); phase 1 applies it as [ADR 0027](0027-accounts-sign-in-and-roles.md) says
- Date: 2026-12-13

## Decision

- WebAuthn passkeys as the primary multi-factor method, TOTP as fallback,
  client certificates (mTLS) for CA admins and API clients, and OIDC login as an
  option for organisations with an identity provider.
- Passwords hashed with Argon2id.
- CA and admin roles require MFA with no opt-out.
- RBAC: roles per PKI function (RA officer, CA admin, auditor, key custodian),
  scoped per CA, with dual control (two-person approval) available for
  sensitive actions.

## Consequences

- Phase 0 has no authentication at all: its pages are placeholders, the demo
  job page is off by default, and the application must not be exposed beyond a
  test network until phase 1.
- The API is exempt from cookie-based CSRF protection because it will
  authenticate with client certificates or tokens, never cookies.
