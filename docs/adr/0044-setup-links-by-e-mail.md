# ADR 0044: Setup links sent to subscribers by e-mail

- Status: Accepted (decided by Max on 2026-12-19)
- Date: 2026-12-19
- Amends: "E-mail never recovers an account" in
  [ADR 0031](0031-mail-and-self-registration.md)

## Context

An administrator or a registration officer who creates a subscriber's account
gets its setup link on screen and must hand it over themselves. With many
subscribers, that is slow, and the link often ends up in an e-mail anyway,
written by hand. ADR 0031 mails a setup link only to a self-registered account
never set up.

## Decision

- **An administrators' switch, off by default.** It needs outgoing e-mail.
  While it is off, links go by hand as before, and a message already queued is
  not sent.
- **For subscribers only.** Whoever creates an account, in the pages or the
  API, may tick **Send the setup link by e-mail** (`send_link`), unticked by
  default, when the account's one role is subscriber and it has an address.
  An account with another role always gets its link by hand: whoever reads its
  mailbox would get its rights.
- **Nobody else gets a working link.** The link made with the account is
  withdrawn; the job worker makes the one it sends, stored as a hash only. The
  page says where it went, without the link. If the message cannot be queued
  once the account is saved, no link is shown either: the owner asks for one
  from the sign-in page later, or whoever created the account resets it.
- **A change withdraws it.** Changing the account's address or roles before it
  is set up withdraws a link sent by e-mail, whoever asked for it: it went to a
  mailbox that may be the wrong one, for an account that held a subscriber's
  rights only. Nothing is sent to the new address unless its owner asks, and
  only if the creator chose e-mail: a new address of a self-registered
  account is not confirmed, so only a reset gives it a link.
- **A link handed over stays.** While a link given by hand (on creation or by a
  reset) works, none goes by e-mail, which would replace it. A reset also ends
  links by e-mail for an account whose creator chose them.
- **A short life.** A link sent by e-mail works once, for 24 hours, against 72
  for one handed over. A new link replaces the one before.
- **A new link on request.** The sign-in page offers **Get a setup link**. A
  link goes only to an active account whose one role is subscriber, that was
  never set up (no password, never signed in), whose address is the one typed,
  and whose creator chose e-mail or whose owner registered by themselves. An
  account reset after use never gets one this way: an officer or an
  administrator hands that link over, as ADR 0031 says.
- **The page never says who has an account.** Its answer is the same for every
  address; the job worker decides whether to send.
- **Limits.** Three messages an hour per address, as for every message; three
  setup links a day per account; ten requests an hour per network address on
  the page.
- **Every link is in the audit log before it is sent**, as
  `user.setup-link.mail` with the outcome `requested`, by who asked for it (the
  account's creator, or `anonymous@<address>` from the page), on the account;
  a failed send is recorded as `failed`, and a link the job worker no longer
  makes (limit reached, account no longer waiting) as `refused`. The address is kept apart, where it can be erased,
  with a keyed digest in the chain, as for other personal values (ADR 0019).
  The link's secret is hidden in every log, as the other one-time links.

## Consequences

- Whoever reads the mailbox first can set the account up: the box says so,
  and the account starts with no certificate; officers still approve each
  request.
- Whoever creates the account still counts as having opened it for the rules
  on approving its owner's requests, even though they never saw the link.
- Four columns are added: what a message is for and who asked for it, whether
  the account's creator chose e-mail, and whether its waiting link was handed
  over. Links waiting at the upgrade count as handed over.
