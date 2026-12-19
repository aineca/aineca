# ADR 0026: Audit chain, signed checkpoints and syslog copy

- Status: Accepted (decided by Max on 2026-12-15); the import of offline logs
  made stricter after the end-of-phase-1 audit (2026-12-18)
- Date: 2026-12-15

## Context

ADR 0010 chose a hash-chained, append-only audit table with checkpoints
signed by an audit key. Phase 1 step 4 builds it: every action on a key or a
CA must be recorded, offline ceremonies included, and each entry must also
reach a central log server (syslog, read by a SIEM such as Wazuh) without
syslog ever blocking an operation.

## Decision

- **Entries.** `audit_entries` holds `seq` (consecutive from 1), `time`
  (UTC), `actor`, `action` (such as `key.generate`), `outcome` (`done`,
  `requested`, `failed` or `refused`), `target` (such as
  `key:<store>/<key id>` or `ca:<subject>`), `details` (JSON), `prev_hash`
  and `hash`. The hash is SHA-256 over `AINECA audit entry v1\n` followed by
  the canonical JSON of the entry's fields and the previous hash (keys
  sorted, no spaces, UTF-8, no floating-point numbers). The first entry
  follows 32 zero bytes.
- **Appending.** A single `audit_head` row, locked `FOR UPDATE`, gives the
  next number and the previous hash, so concurrent writers stay in order and
  numbering has no gaps. An entry is written in the same transaction as the
  action it records: a rolled-back action leaves no entry.
- **Append-only.** PostgreSQL triggers refuse `UPDATE`, `DELETE` and
  `TRUNCATE` on the entries and checkpoints. The table owner can disable
  them, so they protect against mistakes and the application, not against
  the database administrator; the hash chain and the checkpoints do that.
- **Checkpoints.** The signer that holds the audit key (`audit_keystore`,
  `audit_key_id`) runs the allow-listed job
  `aineca.signer.jobs.sign_audit_checkpoint`. It recomputes the chain since
  the previous checkpoint and refuses to sign (recording `audit.checkpoint`
  `refused`) when it does not verify. Otherwise it signs the statement
  `AINECA audit checkpoint v1\n` + canonical JSON of the last entry's number
  and hash, the time and the SHA-256 of the previous statement, so
  checkpoints are chained too. The prefix keeps the statement from passing
  for DER. The statement, public key, mechanism and signature are stored, so
  verification needs no key store. A systemd timer requests a checkpoint
  every ten minutes when entries are waiting; the web page and the API can
  ask for one at once.
- **Verification** runs in the web tier and on the command line: every hash,
  link and the head, then every checkpoint's entry hash, chaining and
  signature. It lists the fingerprints of the keys that signed checkpoints,
  to be compared with the ceremony record, because the database could hold a
  forger's public key next to a re-signed chain. Verification runs inside the
  request: fine for the volumes of phase 1; a job will take over if it grows
  slow. The offline verifier of ADR 0010 comes with phase 2.
- **The signer writes to the database.** Ceremonies on the signer host and
  `aineca-signer serve` record their steps directly in the chain. The signer
  connects as its own PostgreSQL role, `aineca-signer`, by peer
  authentication and without a password (or as `signer_database_url` says,
  for a remote database). The package's `postinst` creates the role;
  `db upgrade` and `db grant-signer` give it SELECT and INSERT on the entries
  and checkpoints and UPDATE of the head's two columns, and take away
  anything else. It reads because it recomputes the chain before signing it.
  The job queue is in Valkey and needs no database right.
- **Ceremonies record their request first** (`requested`), then the result
  (`done` or `failed`). When the request cannot be recorded, nothing is done:
  no key or certificate exists without a trace.
- **Offline machines** have no database: `aineca-signer --audit-log FILE`
  appends chained JSON lines. Each line carries the same fields and hash as a
  chain entry, plus `prev`, the SHA-256 of every byte before the line, so a
  changed, removed or reordered line is found. Importing the file (web, API)
  checks it whole before adding anything; each new line becomes a chain entry
  that keeps the original line and its file position, and a line already
  imported (same SHA-256) is skipped. An imported entry's action and actor
  start with `offline.`, so that it never passes for an entry of AINECA's
  own; a log holds only the actions `aineca-signer` writes, and at most
  2,000 lines. Lines written before this ADR, without a hash, are imported
  and flagged as unchained, only at the start of a log that a chained line
  then covers.
- **Syslog copy.** After commit, each entry is sent to syslog; a rollback
  sends nothing. The default target is journald (native protocol: the JSON
  entry as `MESSAGE`, the structured data as journal fields and as a ready
  RFC 5424 element in `AINECA_SD`); `unix:`, `udp:` and `tcp:` (RFC 6587
  octet counting) send RFC 5424 frames with the structured data element
  `aineca@32473` and the JSON entry as message. Facility (default
  `authpriv`) and element identifier are settings. TLS to the central server
  (RFC 5425) is left to rsyslog, which already does it well, rather than
  carrying certificates in AINECA. A failure is logged and never raised; the
  first failure and the recovery are recorded in the chain itself
  (`audit.syslog.failed`, `audit.syslog.restored` with the number lost).
  The database chain stays the reference.

## Consequences

- No new runtime dependency: hashing, JSON and syslog use the standard
  library, signatures pyca/cryptography.
- The audit key is held like any CA key (ADR 0003, 0006, 0023) and must be
  recorded at its ceremony; losing it only stops new checkpoints.
- The chain can only grow. Retention (ADR 0010) and GDPR pseudonymisation
  (ADR 0019) will cut at a signed checkpoint, in a later step.
- Until authentication (phase 1 step 5), web actions are recorded as
  `anonymous@<client address>`.
- RFC 3161 time stamps on checkpoints stay optional and are not built yet.

## Amendment (2026-12-19)

The job foreseen above takes over now, before the chain grows slow: the pages
and the API ask the general job worker to verify the chain
(`aineca.audit.verification.run`, on its allow-list) and show the result when it
is done. One verification waits or runs at a time, which the database holds to.
What it found is kept in the database (`audit_verifications`, 30 days), not in
Valkey, which whoever can write to it could change. A verification whose job is
lost or runs past two hours counts as stopped, and another may be asked for.
The API answers 202 and gives the address to follow. `aineca-manage audit
verify` still runs the check itself.
