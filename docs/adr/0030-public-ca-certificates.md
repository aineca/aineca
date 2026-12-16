# ADR 0030: CA certificates are public

- Status: Accepted (decided by Max on 2026-12-15)
- Date: 2026-12-15
- Amends: the access rule of [ADR 0029](0029-authorities-and-certificate-profiles.md)

## Context

ADR 0029 keeps everything about the CAs to CA administrators. Yet whoever relies
on a certificate needs the certificates of the CAs above it, and most of them
have no account.

## Decision

- **Anyone may read the CAs' certificates**, without signing in: a page draws the
  certification trees, and offers each CA's certificate and its chain up to the
  root. A read-only section of the API gives the same.
- **Every imported CA is shown**, with its name, subject, key type, expiry date
  and fingerprint. End-entity certificates are not: they can name people.
- **Formats.** PEM and DER. A chain in DER is an unsigned PKCS#7 container, since
  DER holds a single object.
- **Managing CAs is unchanged.** Import, removal and the existing API sections
  still need the CA administrator role.

## Consequences

- The names and subjects of the CAs are visible to whoever reaches AINECA.
  Choose them accordingly, and filter at the reverse proxy if they must stay
  internal.
- A root downloaded from AINECA is only as safe as the connection. The page and
  the help ask to compare its fingerprint with one received by other means.
