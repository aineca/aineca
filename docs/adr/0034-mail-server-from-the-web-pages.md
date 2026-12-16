# ADR 0034: The mail server, from the file or from the web pages

- Status: Proposed (Max asked for both ways on 2026-12-16, and decided that the
  password stays in a file)
- Date: 2026-12-16
- Amends: "Server, sender and password stay in the configuration file" in
  [ADR 0031](0031-mail-and-self-registration.md)

## Context

The mail server could only be set in the configuration file, by someone with
access to the machine, and changing it needed a restart. Secrets only come from
files or the environment; that rule stays.

## Decision

- **One source at a time.** If the configuration file names a server
  (`smtp_host`), all its mail settings apply and the web page only shows them.
  Otherwise administrators set the server, port, encryption, user name and sender
  from the web pages or the API. The two are never mixed, so that what the page
  shows is what is used.
- **A change made from the web applies to the next message**, without a restart.
  It is recorded in the audit log with the values before and after.
- **The same rules for both**: STARTTLS or TLS with the certificate checked, and
  clear text only to a relay on the same machine, without a login.
- **The password is never typed in a page, nor stored in the database.** It comes
  from `smtp_password_file`.
- **The file names the only server that may receive the password**
  (`smtp_password_host`). Otherwise an administrator of the web pages, or someone
  using their session, could name a server of their own and be sent the password.
  The rule is checked when saving, and again by the job worker before it sends.

## Consequences

- A server that asks for a login still needs one change in the file, once.
- Moving to another server with a login needs the file too.
- An administrator can have messages, and the one-time links they carry, go
  through a server of their choice. They can already create accounts and give out
  setup links; the audit log shows the change.
- The portal's home page now reads the database to know whether to offer
  registration. It stays up, without that offer, when the database is out of reach.
