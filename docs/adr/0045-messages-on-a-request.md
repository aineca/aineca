# ADR 0045: Messages on a request

- Status: Accepted (decided by Max on 2026-12-19)
- Date: 2026-12-19

## Context

An officer who needs something from a subscriber before approving a request,
such as a missing name or a reason, can only reject it and let them file it
again, or reach them by other means, outside the record. A subscriber who
wonders about a request waiting has no way to ask.

## Decision

- **A thread on each request,** between its author and the registration
  authority, in the request's pages and in the API.
- **Who reads and writes.** The request's author, the active officers who see
  the request (those of its profile, or of every profile, and those it was
  attached to when filed), and the administrators, on their own page
  (**Administration → Messages on a request**) and API calls. Nobody else: a
  CA administrator, an auditor, another subscriber or an officer of another
  profile gets the same answer as for a request that does not exist. An
  author who is no longer a subscriber still reads the thread with their
  certificates, but no longer writes. The author's pages do not name the
  officers or administrators, as for approvals.
- **Plain text only.** At most 2000 characters, checked by the central rules
  for texts of several lines (ADR 0035): no control character, no HTML or
  Markdown interpreted, shown as written, escaped; no attachment. The form asks
  never to write a private key or a password.
- **While the request is open:** waiting, approved or refused by the signer.
  Once issued, rejected or withdrawn, the thread is read only.
- **Limits.** Each account writes at most 20 messages on one request, and 50 a
  day on all of them; beyond, the answer is 429.
- **Notices without the text.** When the author writes, the officers who see
  the request are told by e-mail, if their address is confirmed; when anyone
  else writes, the author is. The notice holds a link to the request and
  never the message, so that the text stays behind the sign-in and its
  second factor. One notice per message and recipient, in the writer's
  language (accounts keep none of their own); a retry tells only those it
  missed, and the writer's limits bound them. An author who can no longer
  open their requests' pages is not told. No outgoing e-mail, no notice: the
  message stands.
- **Audit.** Each message is recorded (`request.message`) with who wrote,
  when, the request, the message's number and an HMAC-SHA256 of its text
  under a random key kept with the message, never the text. The digest shows
  whether a text is the one recorded while the message exists, and nothing
  once it is deleted, as for other personal values (ADR 0019).
- **Kept 30 days after the request closes:** after its certificate is
  issued, or after it is rejected or withdrawn (decided by Max). The general
  job worker deletes them: each worker, in the maintenance RQ runs when it
  starts and about every ten minutes, asks for a purge unless one was asked
  for within the hour, so that a run that fails or is killed stops nothing.
  The pages and the API show none past that time, even before the deletion.
  Deleting an account leaves its messages without author, until they go with
  the request. This is shorter than what ADR 0019 plans for requests
  themselves, whose retention job comes in phase 2.

## Consequences

- A new table, `request_messages`, and the time a request was rejected or
  withdrawn (`certificate_requests.closed_at`), so that the 30 days count from
  it.
- Two new jobs on the general worker's allow-list: the notice, carrying the
  message's number and a language, and the purge, with no argument.
- Officers and administrators read what subscribers write, and the other way
  round: nothing private should go there, and the pages say so.
- A message is not a decision: approving, rejecting and their reasons are
  unchanged.
