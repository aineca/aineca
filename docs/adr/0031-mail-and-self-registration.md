# ADR 0031: Outgoing e-mail, verified addresses and self-registration

- Status: Accepted (decided by Max on 2026-12-16, with the rules on client addresses
  below); where the mail server is set amended by
  [ADR 0034](0034-mail-server-from-the-web-pages.md); one chosen profile and the
  reset notice decided on 2026-12-18; one account per confirmed address decided
  on 2026-12-19; setup links for subscribers by e-mail amended by
  [ADR 0044](0044-setup-links-by-e-mail.md)
- Date: 2026-12-15
- Amends: "No self-registration" in [ADR 0027](0027-accounts-sign-in-and-roles.md)

## Context

ADR 0027 left account e-mails and self-registration for later. Subscribers now
exist, and an organisation may want them to create their own accounts.

## Decision

- **Two switches.** Administrators allow self-registration at all; it is off by
  default. Registration officers open it, profile by profile, among the profiles
  they are attached to. Neither is part of a profile's versions.
- **It only gives the right to ask.** A self-registered account is a subscriber
  under one of the open profiles, which the person chooses when they create it
  (decided on 2026-12-18; until then it got every open profile). An officer may
  give it others among the profiles the officer is attached to. It needs a second factor, and officers
  approve each of its requests.
- **An address is proved by a link** that works once, for 24 hours. The address
  comes first, the account after: an unproved address creates nothing. Opening
  the link changes nothing by itself, since mail filters open links too.
- **The portal never says who has an account.** Its answer is the same for every
  address; only the message differs.
- **E-mail never recovers an account.** A reset still goes through an officer or
  an administrator. The one setup link sent by mail is for a self-registered
  account that was never set up (and, since
  [ADR 0044](0044-setup-links-by-e-mail.md), for a subscriber's account never set
  up whose creator chose e-mail).
- **A reset is told to its owner.** When an officer or an administrator resets
  an account, the last address its owner confirmed gets a message saying so,
  without the setup link, even if another address was typed since (decided on
  2026-12-18, as built in phase 1; see also
  [ADR 0037](0037-registration-officers-and-subscribers.md)).
- **Changing one's address** needs a recent sign-in, a link opened from the new
  address in the same account's session, and tells the old address. An address
  typed by someone else is marked as not confirmed.
- **Only the job worker sends.** The queue carries a row's number. The worker
  reads the address from the database and makes the link's secret itself, so
  that the secret is stored as a hash only and never queued.
- **Encrypted SMTP only**, STARTTLS or TLS, with the server's certificate checked.
  Clear text is accepted for a relay on the same machine. The standard library's
  `smtplib` is enough: no new dependency.
- **Server, sender and password stay in the configuration file.** The database
  holds the administrators' switch and how the last message went.

## Consequences

- The job worker now also runs RQ's scheduler, to send again a message that the
  server refused for now.
- Limits: three messages an hour per address, not counting those that could not be
  sent, and ten requests an hour per network address.
- **Limits count real clients, never the reverse proxy.** A client's address is read in
  `X-Forwarded-For` through the proxies of `trusted_proxies` only, since anyone can send
  that header; an IPv6 client counts for its /64 network. The access log gives the
  client, the peer that really connected and the header as it came. When a proxy seems
  to be missing from the setting, the log and the Settings page say so: until it is
  added, all its users share one limit.
- A message is refused, not queued, when no job worker runs to send it. A test message
  goes to any address an administrator types, once, and shows the server's answer.
- The trace of a message, which holds the address, is deleted after two days, when
  the next message is asked for.
- Whoever reads a mailbox can register, whatever its domain: an officer must check
  who they are before approving a request.

## Amendment (2026-12-19)

An address that its owner has confirmed belongs to one account only, as Max
decided: self-registration, a change of address and an account made by an
administrator or an officer all refuse an address another account has confirmed,
whatever the letter case, and the database holds to it. An address with a + part,
such as `ana+admin@example.org`, is another address: a person who needs two
accounts gives each its own. The upgrade stops while two accounts share a confirmed
address, and says so.
