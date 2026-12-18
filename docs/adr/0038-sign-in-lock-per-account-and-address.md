# ADR 0038: Sign-in locks per account and client address

- Status: Accepted (decided by Max on 2026-12-17; no delay shared by an
  account's addresses, decided on 2026-12-18)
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
  pair is counted and recorded, and gets exactly the answer of a wrong
  password, whether the password is right or wrong. Unknown and disabled names
  are counted and locked the same way, so a lock shows no account.
- **The second factor counts too.** A wrong code or WebAuthn answer is a
  failure of the same pair, and the counting holds when attempts arrive at the
  same time.
- **The second factor is also counted per account.** A sign-in waiting for
  its second factor ends after three wrong answers: the password must be given
  again, under the pair's lock. The second factor must come from the address
  the password came from. Wrong second-factor answers for one account from
  several addresses are recorded as such in the audit log
  (`auth.login.spread`, once per account and quarter of an hour), which the
  administrators read. After ten wrong second-factor answers for one account
  from anywhere, its second factor is locked like a pair (1 minute up to an
  hour): only someone who has the password can cause this lock.
- **Attempts are taken one by one.** Each attempt holds its pair's row
  until it is counted, so attempts sent at the same moment cannot all pass
  before the count. A WebAuthn challenge is also kept on the server and taken
  once.
- **A running lock is not made longer.** Attempts while locked are counted
  and get the answer of a wrong password, but only the next lock is longer.
- **Locks expire.** A pair's count is forgotten after 24 hours without a
  failure, once its lock has run out.
- **Other secrets count too.** A wrong API token, and a wrong current password
  on the account page, count against the address; the latter also against the
  pair. They are recorded once per address and quarter of an hour.
- The limit per address (HTTP 429 after 30 failures in 15 minutes) stays.

## Consequences

- Locking someone out now needs their address, or their network for IPv6.
- Someone trying passwords from many addresses is slowed down address by
  address only. The second factor, required for every account, still stands
  between them and the account: ten wrong answers from anywhere lock it for
  a while, and every failure is in the audit chain.
- No delay is shared by all the addresses of one account for the password
  (decided on 2026-12-18): the second factor, counted per account, stands
  there instead.
- The second factor must come from the address the password came from: a
  client whose address changes between the two (several proxy exits, IPv4
  then IPv6) is asked to sign in again.
- The lock is kept per pair in the database, not in Valkey, so that it holds
  when Valkey is down. Locks on whole accounts are dropped by the upgrade.
