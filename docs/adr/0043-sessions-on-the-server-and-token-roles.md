# ADR 0043: Sessions kept on the server, and API tokens with chosen roles

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review;
  findings M3 and M9)
- Date: 2026-12-17
- Amends: [ADR 0027](0027-accounts-sign-in-and-roles.md) (sessions and API tokens)

## Context

ADR 0027 keeps a web session in the signed cookie alone: signing out only
empties the browser's copy, so a copy taken before stays valid until its
timeouts. Its API tokens act with every role of their owner, and outlive a
password change.

## Decision

- **A session has a row on the server.** The cookie also carries a random
  secret; the server keeps its SHA-256 with the account. Signing out, signing
  in again in the same browser, a password change, "sign out everywhere
  else", a reset or disabling the account delete the rows concerned, and a
  cookie whose row is gone opens nothing. Rows older than the longest session
  are deleted as sessions start, without waiting on rows other requests hold.
- **A session issued again keeps its age.** After a password change or "sign
  out everywhere else", the browser gets a new session with the time of the
  sign-in it came from, so that the 12-hour limit holds. "Sign out everywhere
  else" needs a sign-in less than 15 minutes old, like the other changes.
- **A token acts with chosen roles.** Its owner ticks at least one of their
  roles when making it; it acts with those of them that the owner still holds.
  Tokens made before the change keep the roles their owner held then.
- **Tokens can go with a password change.** Changing the password revokes the
  account's tokens unless the box is unticked; "sign out everywhere else"
  revokes them only when the box is ticked. Each revoked token is in the audit
  log.

## Consequences

- The cookie now carries a secret: whoever copies it holds the session until
  it ends, as before, but no longer after.
- Every web request reads one more row, by primary key.
- A token whose owner loses a role loses it too, and gets it back if the
  owner does.
- Client certificates on the mTLS listener still act with all their owner's
  roles.

## Amendment (2026-12-19)

The audit log names a token by its name when it acts (ADR 0027), so that name
stays in the chain, as the owner decided. An account gives each name once: two
names are the same when they differ only in case, compatible forms (such as
full-width letters), letters that look like Latin ones, small or capital,
characters drawn as nothing, or runs of spaces, blanks such as the braille blank
counting as spaces (`aineca.tokennames.fold`). A name that shows nothing is
refused. Latin letters and digits are not merged with each other: l, I and 1, or
O and 0, stay apart. `api_token_names` keeps a SHA-256 fingerprint of the
account and each name its tokens had, also once they are revoked or expired.
Short names can be found from it by trying them: it is personal data, which the
retention job (phase 2) is to erase with the account's data; the account's row
stays, so that job deletes these rows itself. Changing how names fold needs a
migration that derives the table again. Names of tokens created before were
taken from today's tokens and from the audit entries that created the others.
