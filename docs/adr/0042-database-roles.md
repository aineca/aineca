# ADR 0042: Three database roles, and a signer that remembers its checkpoints

- Status: Proposed (decided by Max on 2026-12-17)
- Date: 2026-12-17
- Completes: [ADR 0026](0026-audit-chain.md)

## Context

The web tier's PostgreSQL role owned the tables. A table's owner can turn its
triggers off, so that role could change or delete audit entries, recompute
the chain and delete the checkpoints. The signer then signed the rewritten
chain with the real audit key, and the verification answered "ok", with the
same key fingerprint. Only the copy in syslog on another machine showed it.

The signer's role could also move the head of the chain itself, and so stop
every later entry.

## Decision

- **Three roles.** `aineca-owner` owns the tables and runs the migrations;
  `aineca` is the web tier's, also used by `aineca-worker` and the `audit` and
  `user` commands; `aineca-signer` is the signer's. With PostgreSQL on the same
  machine each one is a system user and a role of the same name, signing in by
  peer authentication, without password. `aineca-manage db` runs as
  `aineca-owner`, every other command as `aineca`.
- **The web role owns nothing.** It reads and writes AINECA's tables, but on the
  audit chain it may only read and add entries: no change, no deletion, no
  checkpoint, no truncation, no schema change. `db upgrade` gives it these
  rights again each time, as it does for the signer.
- **The head of the chain moves only with its entries.** A function of the
  owner locks the head; a trigger of the owner moves it when an entry that
  follows it is added, and refuses one that does not. Neither the web tier nor
  the signer may write the head.
- **The package hands over older installations.** When PostgreSQL is local and
  the web role still owns the tables or the database, the package gives them to
  `aineca-owner`, then the web role its rights. `aineca-manage db handover`
  prints the same SQL, for a database on another machine. `db upgrade` refuses
  to run as a role that does not own the tables.
- **Shared roles are said, not refused.** One role for everything still works,
  for development and for databases whose administrator decides so, but `db
  upgrade` and the signer say it each time they start.
- **The signer remembers its last checkpoint outside the database.** It writes
  the checkpoint's entry number and the SHA-256 of its statement in its own
  state directory (`/var/lib/aineca-signer`). It refuses to sign while the
  latest checkpoint in the database is not that one, or the next one it signed
  itself if it stopped before writing it down. The refusal is recorded.
- **Each checkpoint is also an entry.** The signer adds an `audit.checkpoint`
  entry with the checkpoint's number, hash and statement hash, so that its
  copy reaches syslog. These entries alone are no reason to sign again.

## Consequences

- Whoever controls the web tier can still add false entries, but no longer
  change or delete one, nor the checkpoints: the signed checkpoints and the
  syslog copy keep what was there.
- Whoever owns the database (a PostgreSQL superuser, root) can still rewrite
  everything, but the signer refuses to sign past its last checkpoint, and the
  syslog copy elsewhere keeps the checkpoints' hashes.
- A new system user, `aineca-owner`, and a new setting, `owner_database_url`.
- A signer whose state directory is lost starts again from what the database
  holds: keep `/var/lib/aineca-signer` in the backups.
