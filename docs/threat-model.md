# AINECA threat model

First STRIDE pass, December 2026, over the architecture in the roadmap. It is
reviewed at the end of every phase and whenever a component, trust boundary or
data flow changes. Mitigations are marked **[P0]** when phase 0 already
implements them, or with the phase that will.

## Scope and assets

AINECA's purpose is to protect the authority to issue certificates. In order of
value:

1. **CA private keys** (root, subordinate, OCSP responder, audit key). Theft or
   misuse means forged certificates that every relying party trusts.
2. **The issuance decision**: profiles, approvals, the RBAC that controls them.
   Abusing it gives the same result as stealing a key, without touching one.
3. **The audit chain**, the evidence of what happened (eIDAS, NIS2).
4. **Revocation status** (CRLs, OCSP). If it is wrong or unavailable, revoked
   certificates stay trusted.
5. **Personal data** of requesters and operators (GDPR).
6. **Availability** of issuance and validation.

## Architecture and trust boundaries

```mermaid
flowchart TB
    people[People in a browser]
    devices[Devices and API clients]
    relying[Relying parties]
    proxy["Reverse proxy: Apache, Nginx, HAProxy or Traefik (TLS)"]
    mtls["aineca-mtls: gunicorn terminating TLS with client certificates"]
    subgraph web["Web tier: gunicorn workers, no keys"]
        portal[Public portal]
        ra[RA]
        caadmin[CA admin]
        admin[Admin]
        api[REST API]
        protocols[Protocols]
    end
    va["VA: CRL and OCSP"]
    queue["Job queue: RQ on Valkey"]
    signer["Signer: only process holding keys"]
    keystore[HSM or software keystore]
    db["PostgreSQL: certificates, profiles, audit chain"]
    root["Offline root instance (air-gapped)"]

    people --> proxy
    devices --> proxy
    devices -. TCP passthrough or own port .-> mtls
    mtls -- API and protocols only --> api
    relying --> proxy
    proxy --> web
    proxy --> va
    web -- signing jobs --> queue
    queue --> signer
    signer --> keystore
    web --> db
    va --> db
    root -. signed files on removable media .-> caadmin
```

Trust boundaries:

| ID | Boundary | Crossing it |
| --- | --- | --- |
| TB1 | Internet or user network to reverse proxy | Every client request |
| TB2 | Reverse proxy to gunicorn (loopback or internal network) | Forwarded HTTP with `X-Forwarded-*` headers, believed from `trusted_proxies` only |
| TB3 | Web tier to Valkey and PostgreSQL | Job data, queries |
| TB4 | Queue to signer (separate process and Unix user) | Signing jobs |
| TB5 | Signer to key store (PKCS#11 or key files) | Signing operations, never key export |
| TB6 | Air gap between the online instance and the offline root | Files on removable media, checked by the SHA-256 written in the ceremony record (ADR 0039); signed bundles later |
| TB7 | Operating system administrators of each host | Everything on that host |
| TB8 | Job worker to the SMTP server, and on to mailboxes | One-time links, addresses |

## STRIDE by element

### Clients and reverse proxy (TB1, TB2)

| Threat | Example | Mitigations |
| --- | --- | --- |
| S | Phishing site imitating the portal; stolen session cookie | TLS with HSTS **[P0]**; `__Host-` session cookie, `Secure`, `HttpOnly`, `SameSite=Lax` **[P0]**; WebAuthn passkeys, phishing-resistant **[P1]** |
| T | Request tampering, CSRF, clickjacking | TLS **[P0]**; CSRF tokens on every form **[P0]**, and a view acts only on POST, never on HEAD **[P1]**; API writes refused when `Sec-Fetch-Site` or `Origin` names another site, and without `Content-Type: application/json` (`multipart/form-data` for files) **[P1]**; `frame-ancestors 'none'` and `X-Frame-Options: DENY` **[P0]** |
| R | User denies having approved a request | Audit hash chain with signed checkpoints **[P1]** |
| I | Sensitive pages cached; referrer leaks; server banners | `Cache-Control: no-store` on HTML **[P0]**; `Referrer-Policy: same-origin` **[P0]**; `server_tokens off` in the Nginx sample **[P0]** |
| D | Request floods; large bodies; password guessing | Request size limit (1 MiB) in app and proxies, 17 MiB for importing a CRL only **[P0]**; gunicorn request-line and header limits **[P0]**; lock per account and client address with growing delays, counted in one statement even for attempts at the same time, the same answer while locked, second factors and API tokens counted too, and a per-address limit on failed sign-ins (ADR 0027, ADR 0038) **[P1]** |
| E | Spoofed `X-Forwarded-For` or `-Proto` to bypass IP rules or HTTPS checks; spoofed `Host` to divert setup links or WebAuthn | Forwarded headers believed only from the addresses in `trusted_proxies` (default none), the client address walked back through trusted hops only, host and port headers dropped; gunicorn believes none **[P1]**; setup links and the WebAuthn RP ID and origin from `public_url` only **[P1]**; gunicorn binds to loopback **[P0]** |

### Web tier: portal, RA, CA admin, admin, API, protocols

| Threat | Example | Mitigations |
| --- | --- | --- |
| S | A false root served in place of AINECA's | TLS with HSTS **[P0]**; the page asks to compare the root's fingerprint with one received by other means (ADR 0030) **[P1]** |
| S | Impersonating an RA officer or CA admin | A second factor (WebAuthn or TOTP) for every account, Argon2id passwords, optional client certificates registered only with proof of their key (over the mTLS listener or by a signature, with a ten-minute code) **[P1]**, one-time setup links stored as hashes, sessions kept on the server and ended by signing out, by idle and absolute timeouts and by password changes (ADR 0027, ADR 0043) **[P1]**; API tokens stored as hashes, limited to 365 days, acting with the roles chosen among their owner's, revocable with a password change or with the other sessions **[P1]**; client certificates for the API and protocols only, read from the TLS connection of the mTLS listener, never from a header **[P1]** |
| T | XSS through Markdown, profile fields or uploaded logos | Strict CSP with per-request nonces, no inline script or style **[P0]**; Jinja autoescaping **[P0]**; Markdown with raw HTML disabled and nh3 sanitising **[P0]**; SVG logos served with a sandbox CSP **[P0]** |
| T | Hostile or malformed input: control characters, huge numbers, oversized or deeply nested bodies | Every request checked before any view, then each field by type, characters, length and range, on the server; unknown JSON fields refused (ADR 0035) **[P1]**; queries always parameterised **[P0]** |
| S | A name that does not show as it is, in a request, a certificate or a log | Invisible and unassigned characters and marks that reverse the reading direction refused in names, and again by the signer before it signs (ADR 0035) **[P1]** |
| I | Reading or writing the messages on someone else's request | Only the request's author, the officers who see it and the administrators, checked on the server for the pages and the API, the same answer as for a request that does not exist; plain text of 2000 characters at most, escaped, no attachment; 20 messages per request and 50 a day per account; e-mail notices hold a link and never the text; the audit chain holds an HMAC of the text, not the text; deleted 30 days after the request closes (ADR 0045) **[P1]** |
| S | A name that passes for another one, with letters that look alike | Subscribers and officers warned on the pages, in the lists and in the API; `xn--` names shown decoded (ADR 0036) **[P1]** |
| R | Changes made without a trace | Every action in the audit chain **[P1]** |
| D | A file, a request or a job made to crash what reads it | Files read in full at the door, one error for whatever goes wrong; every parser fuzzed in the pipeline; worker and signer restarted after any stop (ADR 0035) **[P1]** |
| R | Forging log lines with line breaks or terminal codes | Control, invisible and unassigned characters written as `\uXXXX` in the audit chain and syslog; refused inputs logged without their value (ADR 0035) **[P1]** |
| I | Configuration secrets or keys exposed by the web process | Web tier never loads key store code (unit test) **[P0]**; secrets only from files or environment, masked by `describe()` **[P0]**; `/metrics` restricted at the proxy **[P0]**; HSTS, CSP and other headers on errors too **[P0]**; of the CAs, only certificates are public, never end-entity certificates (ADR 0030) **[P1]** |
| D | Slow signing blocks web workers | Signing always queued, web workers only enqueue **[P0 design]** |
| E | Officer escalates to CA admin; RA approves its own request | Deny-by-default access with one role-to-permission table, pinned by a test that every private route refuses anonymous requests **[P1]**; account changes audited with their before and after values, e-mail addresses and names through a reference (ADR 0019); no one changes their own roles, and the last active administrator stays, even when two are removed at the same moment **[P1]**; the CA administrator role is given, and a CA administrator reset, only on the server or with the agreement of a CA administrator other than the one who proposed it and the account; each time is in the audit log, told to the CA administrators by e-mail and listed on their page for 30 days; an approver who opened or last reset the proposer's account, or the other way round, does not count (ADR 0040) **[P1]**; officers only reach the requests of the profiles a CA administrator attached them to, filtered on the server for the pages and the API **[P1]**; a profile can ask for several approvals, each from a different officer **[P1]**; approving one's own request refused, unless the administrators' switch (off by default) and the profile's officers, outside its versions, allow it and the profile asks for one approval only; the signer checks both again **[P1]**; the signer counts the approvals again **[P1]**; revoking a CA, giving it another issuer, and opening or widening a profile's exception to the floor take two CA administrators, the second one holding the role before the proposal, given by another account; the signer finds both steps in the audit chain before it lists the CA or signs with a key below the floor, and lists only certificates its CA issued; an imported CRL revokes only for its own issuer (ADR 0040) **[P1]**; officers change, disable or reset only the subscribers whose every profile is theirs, see only those of their profiles (those without any are left to administrators and officers of every profile), and a reset by an officer or an administrator is told at the last address the owner confirmed **[P1]**; systemd hardening of the units (no new privileges, read-only system, no capabilities) **[P0]** |

### Outgoing e-mail and self-registration (TB8)

| Threat | Example | Mitigations |
| --- | --- | --- |
| S | Registering with someone else's address | The account is created only from a link sent to that address **[P1]**; the address is marked confirmed only then **[P1]** |
| S | Taking over an account through its owner's mailbox | E-mail never resets an account; changing the address needs a recent sign-in and the same session, and tells the old address **[P1]** |
| S | Setting up someone else's new account from a setup link sent by e-mail | Off by default; only for an account whose one role is subscriber, never set up, whose creator chose e-mail or whose owner registered by themselves; one-time link for 24 hours, stored as a hash, hidden in the logs, never shown to the creator; a new one replaces the old; changing the address or the roles withdraws it; each link recorded before it is sent, its address kept apart (ADR 0044) **[P1]** |
| T | Message altered or redirected on the way | TLS with the server's certificate checked, never clear text except to a relay on the same machine **[P1]**; links built from `public_url` only **[P1]** |
| S | An administrator, or a stolen session, names a mail server of their own to receive its password | The password stays in a file, which names the only server that may receive it; checked when saving and before sending **[P1]**; every change audited **[P1]** |
| I | Finding out who has an account | The registration and setup link pages answer the same for every address; the job worker decides what to send **[P1]** |
| I | Link or address read in the queue or the logs | Jobs carry a row's number, secrets are stored as hashes, errors are reported without addresses **[P1]** |
| D | Flooding a mailbox, or the server | Three messages an hour per address, three setup links a day per account, ten requests an hour per network address on each page **[P1]** |
| E | Strangers obtaining certificates | Off by default, opened by an administrator then per profile by an officer; every request still needs an officer's approval **[P1]** |

### Job queue: RQ on Valkey (TB3)

| Threat | Example | Mitigations |
| --- | --- | --- |
| S | A process with Valkey access enqueues forged jobs | Services refuse to start on a Valkey open without a password **[P1]**; TLS across a network (help); every worker accepts only its allow-listed functions, with no callback, webhook, dependency or repetition **[P1]**; a job only carries a request's number, and the signer checks the request and its approval in the database **[P1]**, counting an approval only with its entry in the audit chain, checked up to it (ADR 0041) **[P1]**; approvals signed by the officer **[later]** |
| T | Malicious job payload runs code in a worker | JSON serializer, never pickle, on every queue **[P0]**; allow-list on every worker, checked before anything is imported **[P1]** |
| R | Lost evidence of who requested a signature | Job state mirrored to PostgreSQL and audit chain (ADR 0005) **[P1]**; a request sent again, a CRL asked for and a checkpoint asked for are recorded and committed before their job is queued **[P1]** |
| I | Job data readable in Valkey | No secrets or personal data in job arguments, only identifiers **[P1 rule]** |
| D | Queue flooding; Valkey restart loses jobs | Demo job page off by default **[P0]**; job TTLs **[P0]**; state mirrored to PostgreSQL **[P1]**; the signer takes up approved requests the queue lost, once each **[P1]** |
| E | Compromised Valkey leads to the signer | Signer validates every job against the database and approval records, not against queue contents alone **[P1]** |

### Signer and key store (TB4, TB5)

| Threat | Example | Mitigations |
| --- | --- | --- |
| S | A fake signer consumes the signer queue | Signer queue per key store; Valkey ACL per role (deployment guide) **[P1]** |
| T | Signing a to-be-signed structure different from the approved one | Signer rebuilds the certificate from the database record and profile, never signs opaque bytes from the queue **[P1]** |
| R | Signature without audit entry | Signer writes the audit entry in the same transaction as the issuance record **[P1]** |
| I | Key theft from disk or memory | Separate `aineca-signer` user with a 0700 state directory **[P0]**; software keys sealed with AES-256-GCM under an Argon2id-derived key, store directory and files refused unless private (ADR 0022) **[P1]**; every software key store has a passphrase of 16 characters or more, unattended ones from a systemd encrypted credential (ADR 0023) **[P1]**; non-exportable keys in PKCS#11, and a token holding an extractable key refuses to open (ADR 0024) **[P1]**; interface has no export operation **[P0]** |
| D | Slow or unplugged HSM | Jobs queue with visible progress **[P0 pattern]**; health checks per signer **[P1]** |
| E | Weak algorithms slipping in | Key store interface cannot express algorithms below the floor **[P0]**; keys loaded from a store checked against the floor and their declared algorithm (ADR 0022) **[P1]**; profile validation **[P1]** |
| T | Key file altered or swapped on disk | Header (label, algorithm, public key, store) authenticated by AES-GCM; the store refuses to open on any mismatch (ADR 0022) **[P1]** |

### PostgreSQL (TB3)

| Threat | Example | Mitigations |
| --- | --- | --- |
| S | Another local user connects as AINECA | Peer authentication over the local socket in the Debian sample config **[P0]** |
| T | Direct edits to issuance records or audit entries | Hash chain with checkpoints signed by the signer detects tampering, and the signer refuses to sign a chain that does not verify (ADR 0026) **[P1]**; the signer's own database role can only append audit entries, read approved requests and the settings, add certificates and set a request's state **[P1]**; issued certificates cannot be changed or deleted, only revoked once **[P1]**; the web tier's role owns no table and only appends to the audit chain, whose head moves only with its entries, and to the personal values it refers to (ADR 0042, ADR 0019) **[P1]** |
| R | Audit entries deleted | Append-only triggers, consecutive numbering and a locked chain head, signed checkpoints (ADR 0026) **[P1]**; copy of every entry to syslog for a central server, never holding AINECA up: given up at once on a local socket, after two seconds over the network **[P1]**; offline verifier **[P2]** |
| S | Chain rewritten and re-signed with a forged key stored in the database | Verification lists the fingerprints of the keys that signed checkpoints, to compare with the ceremony record (ADR 0026) **[P1]**; offline verifier with a pinned key **[P2]** |
| T | Chain rewritten and re-signed with the real key by whoever owns the database | The signer keeps its last checkpoint outside the database and refuses to sign behind it; each checkpoint is also an audit entry, copied to syslog (ADR 0042) **[P1]** |
| I | Personal data in backups and dumps | The audit chain holds e-mail addresses, names (of accounts, tokens and keys), certificate names and the mail server's user name and sender only through a reference, their values kept apart where they can be erased (ADR 0019) **[P1]**; pseudonymisation after retention (ADR 0019) **[P2]**; backup guide **[P2]** |
| D | Connection exhaustion | Connection pooling with pre-ping **[P0]** |
| E | SQL injection | SQLAlchemy bound parameters only **[P0]**; bandit **[P0]** |

### VA: CRL and OCSP

| Threat | Example | Mitigations |
| --- | --- | --- |
| S | Forged OCSP responses | Responses signed by a delegated responder key under the floor, in a key store of its own; its certificate lasts 30 days (ADR 0033) **[P1]** |
| S | Someone with write access to the database has their own OCSP key certified | The CAs' signers certify only the keys they find themselves in the OCSP key store on their machine (ADR 0033) **[P1]** |
| T | Replay of an old "good" response | Responses valid for 24 hours; no nonce, since they are signed in advance (ADR 0033) **[P1]** |
| T | An older or forged CRL imported for an offline root | Signature, issuer and dates checked, number always higher, and no known revocation left out (ADR 0033) **[P1]** |
| E | A revoked CA still trusted through another certificate for its key | One CA per key: a known key is refused at import, a new certificate updates its CA, and the certificates it replaced are kept and listed in the CRLs with the CA when it is revoked **[P1]**; a CA is imported or updated only if the whole path above it holds (not revoked, not expired, levels allowed, same hierarchy) **[P1]** |
| T | Answer altered on the way, as it travels over plain HTTP | CRLs, certificates and OCSP responses are signed; nothing else is served under `/pki/` **[P1]** |
| I | Revealing which certificates are queried | OCSP requests are not logged, by the application or in the proxy samples **[P1]** |
| D | OCSP flood takes revocation offline | Pre-signed responses, cacheable for an hour **[P1]**; VA scales on its own behind the proxy **[P5]** |
| D | A signer stops, and CRLs or responses expire | Renewal well before the end (CRL: 1 day out of 7; OCSP: 12 hours out of 24), shown on the CA's page **[P1]**; a CRL is built in time that grows with its length, tested with 70,000 entries **[P1]** |

### Offline root (TB6)

| Threat | Example | Mitigations |
| --- | --- | --- |
| S | Forged CSR bundle carried to the root | The root signs a request only when given the SHA-256 that `create-request` printed on the subordinate's side (ADR 0025) **[P1]**; bundles signed by the issuing CA admin's key and verified on the root, postponed (ADR 0039) |
| T | CA profile altered on the way to the ceremony | The command needs the file's SHA-256, written apart in the ceremony record, and checks the content against the same rules as the web pages (ADR 0032) **[P1]** |
| T | Another CA put in place of a known one | An update needs the same public key, name and key identifier, and a valid signature; the audit log keeps the former certificate (ADR 0032) **[P1]** |
| T | Bundle altered on the medium | SHA-256 of the request and of the certificate, written in the ceremony record and required at the other end (ADR 0039) **[P1]**; signatures over the whole bundle later |
| R | Ceremony without record | Ceremony steps and fingerprints appended, chained and synced to the key event log (ADR 0025, 0026) **[P1]**; imported into the online audit chain after a check of the whole file, the refusal itself recorded **[P1]**; imported entries carry the `offline.` prefix, only the actions `aineca-signer` writes are taken, unchained lines only at the start of a log that a chained line covers, and a log has at most 2,000 lines **[P1]** |
| I | Root key copied during a ceremony | Key locked except during ceremonies; passphrase or HSM; LUKS USB only as backup medium **[P1]** |
| E | Malware via removable media | Minimal instance, no network, plain-file bundle format parsed strictly **[P1]** |

### Supply chain and build (all components)

| Threat | Example | Mitigations |
| --- | --- | --- |
| T | Compromised or typo-squatted dependency | Few dependencies, each justified in an ADR **[P0]**; lock files with hashes, `--require-hashes` at build and install **[P0]**; vendored files verified against registry integrity hashes **[P0]**; CI actions pinned by commit **[P0]** |
| I | Known vulnerable dependency shipped | pip-audit in CI and pre-commit **[P0]**; CycloneDX SBOM per build **[P0]**; disclosure process in SECURITY.md **[P0]** |
| E | Package scripts abused | Maintainer scripts install offline from shipped wheels only **[P0]** |

## Residual risks

- **The CA role is global.** A CA administrator manages every CA and every
  profile, and attaches the officers; per-CA scoping comes later (ADR 0027).
  Someone who is both CA administrator and RA officer can attach themselves to
  a profile: the audit log shows it. Give each role to as few people as possible.
- **One approval by default.** A dishonest officer can invite a subscriber and
  approve their requests. The audit log shows it; asking for several approvals
  in the profile prevents it.
- **Officers detached from a profile** still decide on the requests filed before
  that. To stop someone at once, disable the account or remove its RA role.
- **The web tier's database role** can forge an approval only by also writing
  its entry in the audit chain, where it stays: officers do not sign them yet
  (phase 2), so the signer cannot tell a forged entry from a true one. It
  cannot erase what the audit chain holds (ADR 0042), and the profile's limits
  bound the damage.
- **Whoever owns the database** (a PostgreSQL superuser, root) can still rewrite
  the chain before the signer's last checkpoint; verification shows it, and the
  syslog copy elsewhere keeps the checkpoints. Roles shared by configuration
  lose this protection, which the signer says at each start.
- **`trusted_proxies` too wide** (a whole network where clients also live)
  lets those clients choose their address in the audit log and dodge the
  per-address limit. List the proxies themselves.
- **The mTLS listener** runs gunicorn's own TLS, directly or behind TCP
  passthrough. Behind passthrough it sees the front proxy's address, not the
  client's. It checks the chain and dates of client certificates, and AINECA
  refuses those it revoked itself. For a certificate of another PKI, removing it
  from its account is what stops it.
- **The time a revocation takes to be seen** depends on clients: up to a day with
  OCSP, a week with a CRL, and never for programs that check neither.
- **The TOTP seed key** derives from `secret_key`: whoever holds both the
  database and `secret_key` can compute codes. Passwords stay Argon2id hashes.
- **The per-address limit** is counted by each web process on its own when
  Valkey is down, so an address gets that many more tries; the lock per account
  and client address, in PostgreSQL, still applies.
- **Many addresses** slow a password guesser address by address only (ADR
  0038); the second factor, required for every account, still stands: wrong
  answers to it are also counted for the whole account, which someone who
  has the password can therefore lock for up to an hour at a time.
- **The signer** opens its key store and runs the key ceremonies (ADR 0025).
  Its job allow-list holds the audit checkpoint, the issuance of an approved
  request, and the publication of CRLs and OCSP responses. A job names a request
  or a CA by its number, nothing more.
- **Valkey protection.** The web services, the worker and the signer refuse to
  start while Valkey runs commands for anyone without a password: a reserved
  socket with no network port, or a password, is required. Split deployments
  also need TLS. Whoever is in Valkey's group, or holds its password, can still
  queue the workers' own jobs.
- **The security contact** security@aineca.org depends on the domain becoming
  active.

## Review log

| Date | Change |
| --- | --- |
| 2026-12-14 | First STRIDE pass over the roadmap architecture (phase 0). |
| 2026-12-14 | Phase 1 key stores and ceremonies: software and PKCS#11 stores, offline root (ADR 0022 to 0025). |
| 2026-12-15 | Phase 1 audit chain: checkpoints, signer database role, offline log import, syslog copy (ADR 0026). |
| 2026-12-15 | Phase 1 accounts: second factor for all, roles, API tokens, client certificates (ADR 0027). |
| 2026-12-15 | Trusted proxies by address; WebAuthn and links from `public_url` only; mTLS on its own listener for the API and protocols (ADR 0027). |
| 2026-12-15 | CA certificates and certification trees open to anyone (ADR 0030). |
| 2026-12-15 | Outgoing e-mail, verified addresses and self-registration (ADR 0031). |
| 2026-12-15 | CA certificate profiles carried as files, renewal of a CA's certificate (ADR 0032). |
| 2026-12-15 | CRL and OCSP: delegated key trusted from its store, no nonce, offline CRLs (ADR 0033). |
| 2026-12-16 | Mail server set from the web pages, its password bound to one server (ADR 0034). |
| 2026-12-16 | CA profile files fetched with a one-time token: short life, header only, fingerprint checked by the ceremony (ADR 0032). |
| 2026-12-16 | Input validation in one place, checked again by the signer; encoded logs (ADR 0035). |
| 2026-12-16 | Warning about letters that look like others (ADR 0036). |
| 2026-12-16 | Limits by real client (/64 for IPv6), forwarded header logged, missing proxy reported (ADR 0031). |
| 2026-12-17 | Three database roles, head moved by the owner only, signer's checkpoints kept outside the database (ADR 0042). |
| 2026-12-17 | The signer counts an approval only with its audit entry (ADR 0041). |
| 2026-12-17 | Audit chain verified in one snapshot; syslog copies bounded in time. |
| 2026-12-17 | HEAD requests answered as GET, never as POST. |
| 2026-12-17 | Sign-in locks per account and address; second factor and API tokens counted (ADR 0038). |
| 2026-12-17 | Sessions kept on the server, so that signing out ends them; API tokens with chosen roles. |
| 2026-12-17 | Registration officers see and reset only the subscribers of their profiles; a reset subscriber is told. |
| 2026-12-17 | The last administrator kept under concurrent changes; a name taken meanwhile answered as taken. |
| 2026-12-17 | One CA per key, earlier CA certificates revoked with it, whole path checked at import and update. |
| 2026-12-17 | Large CRLs built and imported in bounded time and size. |
| 2026-12-17 | The signer runs its jobs in its own process, each in a context of its own, with the key store it opened; a job stuck past its time limit restarts the signer. |
| 2026-12-17 | An approval counts only from an active officer, for an active subscriber, and not from who opened the account in the last 14 days; a request can be withdrawn until signed. |
| 2026-12-17 | Keys reported as compromised are listed, read by the signer too; a revoked certificate's reason can become a key compromise; the key's other certificates are offered for revocation. |
| 2026-12-17 | What nobody can act on is shown: revocation requests without an active officer, profiles that cannot issue (refused at filing), requests refused by the signer. |
| 2026-12-18 | Certificates under a revoked CA are shown so and refused on the mTLS listener; one-time link secrets are hidden in the access log; unknown HTTP methods share one metrics series. |
| 2026-12-18 | Self-approval needs the administrators' switch, off by default, as well as the profile's officers, outside its versions; the signer checks both again. |
| 2026-12-18 | Taking the officer role away detaches the account from its profiles and their open requests; a reset is confirmed, and a disabled account's link opens only once it is enabled. |
| 2026-12-18 | A signer counts as serving its keys for 30 minutes after it last listed them; it takes up approved requests the queue lost; workers forgotten by Valkey register again. |
| 2026-12-18 | Imported offline entries are marked `offline.`, limited to ceremony actions, chained lines and 2,000 lines; sending a request again, asking for a CRL and asking for a checkpoint are recorded before the job is queued. |
| 2026-12-18 | API writes must declare JSON (or a form for files) and are refused when a browser sends them from another site. |
| 2026-12-18 | A client certificate is registered only with proof of its key: a ten-minute code sent over the mTLS listener, or signed with the key. |
| 2026-12-18 | Headers, cookies, raw bodies and numbers of the address are read only through the central checks. |
| 2026-12-18 | Services leave no core file and run with a system call filter and no writable executable memory; signer services cannot change the key stores and write only their own state. |
| 2026-12-18 | A CA certificate whose issuer's key no signer here holds is imported or replaced only with the fingerprint from its ceremony record. |
| 2026-12-18 | Each signer reads its own settings in `/etc/aineca-signer`, never the web tier's secret key or mail password. |
| 2026-12-18 | RSA keys need a public exponent between 65537 and 2^256 − 1; the secret key needs 32 bytes or more; API answers are kept by no cache; the command wrappers give root's commands a terminal of their own. |
| 2026-12-18 | Revoking a CA, and opening or widening an exception to the floor, take two CA administrators, checked again by the signer. |
| 2026-12-19 | Failed sign-ins from an address are counted by each web process while Valkey is down; metrics answer only under their plain path; the sample Nginx configuration limits API and OCSP requests per address. |
| 2026-12-19 | Services write their logs as one JSON object per line, each value escaped, one-time link secrets hidden. |
| 2026-12-19 | A subscriber's setup link may go by e-mail when administrators allow it (ADR 0044). |
| 2026-12-19 | Messages on a request between its author and the registration authority (ADR 0045). |
| 2026-12-20 | The CA administrator role and a CA administrator's reset take the server or a CA administrator's agreement; no one changes their own roles. |
