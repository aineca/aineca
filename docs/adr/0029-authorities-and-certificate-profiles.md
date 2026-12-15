# ADR 0029: Authorities and certificate profiles in phase 1

- Status: Accepted (decided by Max on 2026-12-15); access rule amended by
  [ADR 0030](0030-public-ca-certificates.md)
- Date: 2026-12-15

## Context

Certificates are issued under profiles, by the CA of the right hierarchy
(ADR 0002). Phase 1 ships templates, a form editor with validation and
versioning (ADR 0020), and a legacy key exception that is red and audited
(ADR 0016). CAs are created on the command line (ADR 0025), so the web
application must first learn which ones exist.

## Decision

- **CAs are imported as certificates**, from the root down, by a CA
  administrator. An import is refused unless the certificate is a valid CA
  certificate on the crypto floor, signed with SHA-256 or stronger, by a CA
  already imported, of the same hierarchy, that may certify CAs. The operator
  can give the fingerprint from the ceremony record, and a file holding a
  private key is refused. The web application stores the SHA-256 of the public
  key, by which the signer will find the key; it never learns more about it.
- **A profile is a name and a list of versions.** Each change adds a whole new
  version; the database refuses to change or delete one, so that a certificate
  can name the version it was issued under. A profile is disabled, never
  deleted. A change names the version it starts from and is refused if someone
  else changed the profile meanwhile.
- **One module decides what is valid.** `aineca.profiles` depends on neither
  Flask nor the database. The form and the API use it, and the signer will use
  it to build certificates from the stored version.
- **The exception is closed.** It offers EC P-256 and RSA 2048, for end-entity
  keys, and nothing weaker. These types are not `KeyAlgorithm` members, so no
  key store can hold one. A reason is mandatory. Allowing, changing or
  withdrawing the exception has its own audit entry, besides the one for the
  profile's change.
- **Issuing CAs are subordinate CAs.** A root only certifies CAs. A profile
  names one CA per hierarchy, and may be saved without one: it then says that
  nothing can be issued yet.
- **Key usages follow the key.** A profile lists the usages wanted; each
  certificate gets those its key can have (key encipherment for RSA, key
  agreement for EC, signatures only for ML-DSA).
- **Validity** is limited to 1825 days for end-entity certificates.
- **Access.** Both pages and both API sections need the CA administrator role,
  as ADR 0027 already says.

## Consequences

- Extensions with free contents, policies, a live preview and the difference
  between two versions wait for the advanced editor of phase 2.
- CRL and OCSP addresses come with the CRL and OCSP step.
- A CA named by any version of a profile cannot be removed from AINECA.
- Both linters of ADR 0013 check a certificate of each template in CI.
