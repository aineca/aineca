# ADR 0038: Sign-in locks per account and client address

- Status: Proposed (decided by Max on 2026-12-17)
- Date: 2026-12-17
- Amends: "Brute force" in [ADR 0027](0027-accounts-sign-in-and-roles.md)

## Context

ADR 0027 locks an account after five failures in a row, whoever made them.
Anyone who knows a user name can then keep that user out, from anywhere, for
as long as they like. While an account was locked, attempts were not counted
either, and the answer told whether the password was right.

## Decision

- **The lock holds a pair: an account and a client address.** After five
  failures in a row for an account from one address, that pair is locked for
  1, 2, 4 and up to 60 minutes. The same account from another address is not
  locked. There is no longer a lock on the account as a whole.
- **The client address** is the one ADR 0031 defines: read through the
  proxies of `trusted_proxies` only, and an IPv6 client counts for its /64
  network.
- **A locked pair still counts, and tells nothing.** An attempt on a locked
  pair is counted and recorded, and gets the same answer whether the password
  is right or wrong.
- **The second factor counts too.** A wrong code or WebAuthn answer is a
  failure of the same pair, and the counting holds when attempts arrive at the
  same time.
- The limit per address (HTTP 429 after 30 failures in 15 minutes) stays.

## Consequences

- Locking someone out now needs their address, or their network for IPv6.
- Someone trying passwords from many addresses is slowed down address by
  address only. The second factor, required for every account, still stands
  between them and the account, and every failure is in the audit chain.
- The lock is kept per pair in the database, not in Valkey, so that it holds
  when Valkey is down. Locks on whole accounts are dropped by the upgrade.
