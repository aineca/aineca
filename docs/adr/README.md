# Architecture decision records

Each record states a decision, why it was taken and what follows from it. The
first fifteen are the architecture decisions AD-1 to AD-15 of the AINECA
roadmap; the next six are the points where the original requirements were
challenged and then settled.

A record is never rewritten once accepted. To change a decision, write a new
record that supersedes it and mark the old one *Superseded by ADR NNNN*.

Statuses:

- **Accepted**: decided by Max (the project owner), with the date.
- **Proposed**: the roadmap's recommendation, applied from phase 0, still open
  to challenge.

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-post-quantum-library.md) | Post-quantum library (AD-1) | Accepted |
| [0002](0002-pqc-hierarchy-strategy.md) | PQC hierarchy strategy (AD-2) | Accepted |
| [0003](0003-crypto-floor-scope.md) | Cryptographic floor scope (AD-3) | Accepted |
| [0004](0004-database.md) | Database (AD-4) | Accepted, SQLite dropped |
| [0005](0005-job-queue.md) | Job queue (AD-5) | Accepted |
| [0006](0006-signer-and-pkcs11.md) | Signer and PKCS#11 (AD-6) | Accepted, ML-DSA in 0024 |
| [0007](0007-software-keystore-passphrase.md) | Software keystore passphrase (AD-7) | Superseded by 0023 |
| [0008](0008-frontend-approach.md) | Frontend approach (AD-8) | Accepted |
| [0009](0009-authentication.md) | Authentication and RBAC (AD-9) | Accepted, phase 1 part in 0027 |
| [0010](0010-audit-log-integrity.md) | Audit log integrity (AD-10) | Accepted, built as 0026 |
| [0011](0011-api-framework.md) | API framework (AD-11) | Accepted, amended |
| [0012](0012-asn1-and-protocols.md) | ASN.1 and protocols (AD-12) | Accepted, protocols later |
| [0013](0013-linting-and-certificate-quality.md) | Linting and certificate quality (AD-13) | Accepted |
| [0014](0014-packaging-on-debian.md) | Packaging on Debian (AD-14) | Accepted |
| [0015](0015-internationalisation.md) | Internationalisation (AD-15) | Accepted |
| [0016](0016-end-entity-key-floor-exception.md) | End-entity keys below the floor | Accepted, amended by 0040 |
| [0017](0017-rsa-floor-3072.md) | RSA floor at 3072 bits | Accepted |
| [0018](0018-ca-key-passphrase-mandatory.md) | Passphrase or HSM mandatory for CA keys | Superseded by 0023 |
| [0019](0019-gdpr-deletion-of-certificates.md) | GDPR deletion and issued certificates | Accepted |
| [0020](0020-profile-editor-scope-phase-1.md) | Profile editor scope in phase 1 | Accepted |
| [0021](0021-cmp-deferred.md) | CMP deferred | Accepted |
| [0022](0022-software-keystore-format.md) | Software key store format | Accepted |
| [0023](0023-passphrase-for-every-software-key-store.md) | A passphrase for every software key store | Accepted |
| [0024](0024-pkcs11-key-store.md) | PKCS#11 key store | Accepted in part |
| [0025](0025-signer-and-ca-ceremonies.md) | Signer service and CA key ceremonies | Accepted, amended by 0026, 0032, 0039 |
| [0026](0026-audit-chain.md) | Audit chain, signed checkpoints and syslog copy | Accepted |
| [0027](0027-accounts-sign-in-and-roles.md) | Accounts, sign-in and roles in phase 1 | Accepted, self-registration in 0031, sign-in locks in 0038, dual control in 0040 |
| [0028](0028-command-line-help-and-completion.md) | Command-line help and shell completion | Accepted |
| [0029](0029-authorities-and-certificate-profiles.md) | Authorities and certificate profiles in phase 1 | Accepted, access rule amended by 0030 |
| [0030](0030-public-ca-certificates.md) | CA certificates are public | Accepted |
| [0031](0031-mail-and-self-registration.md) | Outgoing e-mail, verified addresses and self-registration | Accepted, mail server in 0034 |
| [0032](0032-ca-profiles-and-renewal.md) | CA certificate profiles and renewal of a CA's certificate | Accepted |
| [0033](0033-publishing-revocations.md) | Publishing revocations with CRLs and OCSP | Accepted |
| [0034](0034-mail-server-from-the-web-pages.md) | The mail server, from the file or from the web pages | Accepted |
| [0035](0035-input-validation.md) | One place validates what comes from outside | Accepted |
| [0036](0036-lookalike-letters.md) | Lookalike letters are shown, not refused | Accepted |
| [0037](0037-registration-officers-and-subscribers.md) | Registration officers and subscribers | Accepted |
| [0038](0038-sign-in-lock-per-account-and-address.md) | Sign-in locks per account and client address | Accepted |
| [0039](0039-root-exchange-by-verified-fingerprint.md) | In phase 1, the offline root exchange is checked by fingerprint | Accepted |
| [0040](0040-dual-control-for-ca-revocation-and-floor-exceptions.md) | Two CA administrators to revoke a CA or to open a floor exception | Accepted |
| [0041](0041-approvals-backed-by-the-audit-chain.md) | The signer counts only approvals that the audit chain holds | Accepted |
| [0042](0042-database-roles.md) | Three database roles, and a signer that remembers its checkpoints | Accepted |
| [0043](0043-sessions-on-the-server-and-token-roles.md) | Sessions kept on the server, and API tokens with chosen roles | Accepted |
| [0044](0044-setup-links-by-e-mail.md) | Setup links sent to subscribers by e-mail | Accepted |
| [0045](0045-messages-on-a-request.md) | Messages on a request | Accepted |

## Runtime dependencies

Every runtime dependency is justified in an ADR:

| Package | Why | ADR |
| --- | --- | --- |
| Flask | Web framework | [0008](0008-frontend-approach.md) |
| Flask-WTF | CSRF protection, forms from phase 1 | [0008](0008-frontend-approach.md) |
| markdown-it-py | CommonMark rendering for help and the portal home | [0008](0008-frontend-approach.md) |
| nh3 | HTML sanitiser behind the Markdown renderer | [0008](0008-frontend-approach.md) |
| htmx (vendored file) | Partial page updates without a build chain | [0008](0008-frontend-approach.md) |
| SQLAlchemy, Alembic | ORM and schema migrations | [0004](0004-database.md) |
| psycopg (binary) | PostgreSQL driver | [0004](0004-database.md) |
| rq, redis | Job queue and its Valkey client | [0005](0005-job-queue.md) |
| flask-smorest | REST API and OpenAPI generation | [0011](0011-api-framework.md) |
| Flask-Babel | Translations and locale formatting | [0015](0015-internationalisation.md) |
| gunicorn | WSGI server | [0014](0014-packaging-on-debian.md) |
| prometheus-client | `/metrics` endpoint | [0014](0014-packaging-on-debian.md) |
| python-pkcs11, asn1crypto | PKCS#11 tokens (SoftHSMv2, then USB HSMs); asn1crypto is python-pkcs11's only dependency, also used to put key store signatures into certificates, so it is declared in its own right | [0006](0006-signer-and-pkcs11.md), [0024](0024-pkcs11-key-store.md), [0025](0025-signer-and-ca-ceremonies.md) |
| cryptography | ML-DSA and classical keys, Argon2id and AES-GCM for the software key store and account passwords, X.509 from step 3 | [0001](0001-post-quantum-library.md), [0022](0022-software-keystore-format.md), [0027](0027-accounts-sign-in-and-roles.md) |
| webauthn (py_webauthn) and its cbor2, pyasn1, pyasn1-modules, pyOpenSSL | WebAuthn registration and sign-in checks | [0027](0027-accounts-sign-in-and-roles.md) |
| segno | TOTP QR code drawn as SVG on the server | [0027](0027-accounts-sign-in-and-roles.md) |
