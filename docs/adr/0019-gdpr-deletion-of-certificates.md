# ADR 0019: GDPR deletion and issued certificates

- Status: Accepted (agreed by Max on 2026-12-13)
- Date: 2026-12-13

## Context

GDPR self-service deletion cannot delete issued certificates. A certificate
already in CRLs, Certificate Transparency logs, backups and the audit chain
cannot be erased.

## Decision

Self-service "delete" means: revoke the certificates, stop processing, and
pseudonymise personal data in the database after the retention period. Audit
entries are pseudonymised rather than removed. The privacy notice must say so.

## Consequences

- The data model (phase 1) separates personal data from certificate records so
  it can be pseudonymised without breaking the audit chain (ADR 0010).
- Retention jobs (phase 2) run on the job queue.

## Amendment (2026-12-18)

The audit chain cannot be changed, so it holds no value that must be erasable.
An account's e-mail address and display name, in the entries that create or
change an account, and the subject and issuer of a client certificate added or
removed, are replaced by a reference and an HMAC-SHA256 of the value under a
random key. The value, its key and which field it is go into
`audit_personal_values`, with the account they belong to. The subject of a
certificate presented with an unknown code belongs to no known account: such
rows are erased by their age. Erasing the row pseudonymises the entry: the
reference and the HMAC tell nothing of the value without the key. While the row
is there, the HMAC shows whether it still holds the value recorded. The user
name stays in the chain, to tell who did what, and so does the address of a
failed sign-in, kept as evidence. The web tier may read and add these rows,
neither change nor erase them: an account with such rows is not deleted, and
the erasing is the retention job of phase 2, recorded as it erases. Entries
written before keep their values.

On 2026-12-19 the same goes for the names people give their API tokens and
security keys, and for the mail server's user name and sender address, often a
person's. A token's or key's name belongs to its account; the mail server's
user name and sender belong to none, and are erased by their age. A token's name
stays in the actor of the entries written with it (ADR 0027), as the owner
decided: the help asks to name tokens for what they do. The fingerprints of
the names an account gave its tokens (`api_token_names`, ADR 0043) are to be
erased by the retention job with the account's data.
