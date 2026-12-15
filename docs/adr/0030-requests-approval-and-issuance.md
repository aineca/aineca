# ADR 0030: Subscribers, requests, approval and issuance

- Status: Proposed
- Date: 2026-12-15

## Context

The registration authority takes certificate requests, decides on them, has the
signer issue certificates, and revokes them. Keys stay out of the web tier
(ADR 0006), jobs carry identifiers only (ADR 0005), and certificates are issued
under versioned profiles (ADR 0029). ADR 0027 had four roles, none of them for
the people who ask.

## Decision

- **A subscriber role.** A subscriber files requests and sees their own requests
  and certificates, nothing else. A second factor is required, as for everyone.
- **Officers invite subscribers** with the one-time setup link of ADR 0027, and
  choose the profiles each one may use. This choice is kept outside the profile:
  it says who may ask, not what a certificate contains, so it needs no new
  version. Officers only change or reset accounts whose one role is subscriber.
- **PKCS#10 only.** AINECA never makes a subscriber's key, and refuses a file
  that holds one. Only the key, the subject and the alternative names are read
  from a request, and its signature is verified; any other extension is ignored.
- **One module checks requests**, `aineca.profiles.identity`, when one is filed,
  when it is approved, and in the signer. A server's common name must be one of
  its alternative names, so that it cannot escape the checks on names.
- **An approval covers what the officer saw**: the exact profile version, CA and
  identity. If the profile changed meanwhile, the approval is refused.
- **Nobody approves their own request**, unless the profile says so. The setting
  is versioned, shown in a yellow warning, and has its own audit entry; so does
  each use. The signer enforces it too.
- **The signer trusts only the database.** A job holds a request's number. The
  signer locks the request, reads the PKCS#10 again, checks it against the
  approved version, and refuses if the result differs from what was approved. It
  commits the certificate, the request's state and the audit entry together. A
  request queued twice is issued once.
- **Signers list the public keys they serve** in the database, when they start
  and every ten minutes, so that the web application knows which queue to use.
- **An issued certificate is never changed or deleted**: the database only
  accepts its revocation, once. Revoking for a leaked key also bars that key from
  new requests.
- **The audit log names requests by number** and leaves out comments and
  reasons, since it cannot forget personal data (ADR 0019).

## Consequences

- Whoever controls the web application's database role can forge an approval: the
  signer cannot tell. Officers who sign in with TOTP have no key to sign an
  approval with. The audit chain and the profile's limits bound the damage.
- A dishonest officer can create a subscriber and approve their requests. The
  audit log shows it; approval by two officers, per profile, will prevent it.
- Revocations are recorded but not published until the CRL and OCSP step. The
  pages say so.
- Self-registration, switched on by an administrator and per profile by officers,
  needs a verified e-mail address and waits for e-mail sending.
- The API's reference page is made from the OpenAPI specification on the server.
  Its form sends real calls with a token typed in the page, which is not stored.
