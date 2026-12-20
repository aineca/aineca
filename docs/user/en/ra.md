# Registration authority

Registration officers check that each certificate request matches its profile
and that the requester is who they claim to be, then approve or reject it. They
also manage the subscribers' accounts and revoke certificates. The
[Registration](/ra/) pages need the registration officer role.

You only see the requests and certificates of the profiles you are attached to.
A [CA administrator](ca) attaches you to some profiles, or to all of them. Until
then, the list of requests is empty.

## Subscribers

A subscriber is an account that requests certificates for itself. To invite one:

1. Open [Subscribers](/ra/subscribers/), then **Invite a subscriber**.
2. Choose a user name, and tick the certificate profiles the subscriber may use.
   Only your own profiles are offered. Without a profile, they cannot request
   anything.
3. Give the setup link to the subscriber through a channel you trust. It works
   once, for 72 hours. They choose a password and a second factor.

If administrators allow it, the form also offers **Send the setup link by
e-mail**, unticked by default. Tick it and type the subscriber's address: AINECA
sends the link there, working once for 24 hours, and does not show it to you.
Whoever reads that mailbox first can set the account up, so tick it only for an
address you trust. If the link does not arrive, the subscriber can ask for a new
one from the sign-in page, or you can reset the account and give the link
yourself.

On a subscriber's page you can change their profiles, name and e-mail address,
disable the account, or reset it when a factor is lost (tick the box to
confirm; a disabled account's link opens once it is enabled). Disabling an account does not revoke
its certificates.

You see the subscribers that have one of your profiles, 50 at a time by user
name (**Next subscribers**). You change, disable
or reset only those whose every profile is yours; for the others, ask an
administrator or an officer of all their profiles. A subscriber with no
profile is reached only by an administrator or an officer attached to every
profile, so a subscriber you create gets at least one of your profiles. If the
account has another role too, you can only choose its profiles: an
administrator does the rest. When you or an administrator reset an account,
AINECA tells its owner by e-mail, at the last address they confirmed, even if
someone typed another one since. People who register by themselves choose one
of the open profiles, and get that one only: an officer can give them others
among the profiles the officer is attached to.

Next to an e-mail address, *confirmed* means that its owner proved they read it.
An address that you type is *not confirmed*, until its owner confirms it from
their account page.

### Self-registration

If an [administrator](admin) allows it, people can create their own subscriber
account. Under **Self-registration**, at the bottom of
[Subscribers](/ra/subscribers/), tick the profiles they may use. Only your own
profiles are offered, and the choices of other officers for theirs stay.

A confirmed address proves that the person reads that mailbox, nothing more: check
who they are before you approve their first request. Closing a profile does not
withdraw it from the accounts that have it already.

## Deciding on a request

[Requests](/ra/) first shows those to decide on, with their number: those
waiting for approval, and those the signer refused, which the officers approve
again once the cause is fixed. The page of a request
shows what the certificate will say, who asks, and other requests made with the
same key.

AINECA has already checked that the request is signed by its own key, and that
its key and names fit the profile. It cannot check who the person is, nor that
they control these names: **that is your part**.

- **Approve and issue** sends the request to the signer, which checks
  everything again and issues the certificate, usually within seconds. The page
  follows its progress.
- **Reject** needs a reason, which the subscriber reads.

If the profile changed since the request was filed, the page shows what the
certificate would say now, and you approve that.

### Lookalike letters

Some letters look like others: the Cyrillic "а" and the Latin "a" are drawn alike, so
"Example Ltd" may be another name than the one you read. AINECA accepts them, since
they belong to real names, but marks the request **Lookalike letters** and lists each
one on its page. It also shows how programs may display a domain name that starts with
`xn--`.

Ask the subscriber why the name is written so. Without a good reason, reject the
request. The warning does not cover everything: `l` and `1`, or `rn` and `m`, also look
alike.

### Several approvals

A profile can ask for the approval of several officers. The page then shows how
many are still missing, and who approved already. The last approval sends the
request to the signer. You can only approve a request once. One officer is enough
to reject it.

The first approval settles the version of the profile: if the profile changes
meanwhile, the next officers still approve the same certificate. If the signer
refuses the request, everyone approves again.

A request keeps the officers and the number of approvals its profile had when it
was filed. If you were attached to the profile later, the request shows in your
list, but the earlier officers decide.

### Your own request

You cannot approve your own request, unless the profile allows it. This is only
possible when one approval is enough. A CA administrator decides it on the
profile's page; the Subscribers page lists your profiles that allow it, under
**Approving your own requests**, and it counts only while an administrator
allows self-approval in the settings. The profile's page then shows a yellow
warning. The audit log then says that the requester approved the request.

For an account you created or reset less than 14 days ago, or whose address you
changed before it was set up, you gave out its setup link, or could have. Under a profile that asks for one approval, your approval counts as
the subscriber's own: another officer approves it. Under a profile that asks for
several, you may be one of the approvers, but never without an officer who did
not create or reset the account: the request's page says so. The audit log
says that you opened the account.

An approval counts only while its officer's account is active and holds the
officer role, and while the subscriber's account is active. When an
administrator disables one of them, resets the officer's account, or takes away
the officer role, the requests concerned go back for approval, by every officer
again. Before it signs, the signer checks again that the accounts are active
and that the officers still hold the role; a reset is checked only here.

### Messages

At the bottom of a request's page, you and its author can write to each other
while it is open: ask for a detail rather than rejecting it. Every officer who
sees the request reads the thread; the author sees "Registration authority",
not your name. Plain text only, at most 2000 characters, 20 messages per
request and 50 a day for each account. When the author writes, the officers
who see the request are told by e-mail, with a link and never the text. A
message is not a decision: approve or reject as usual. Messages are deleted 30
days after the request is issued, rejected or withdrawn.

## When the certificate does not come

- **No signer serves the key of this profile's CA**: the signer that holds the
  CA's key has not started since AINECA was installed or updated. An
  administrator checks `systemctl status aineca-signer@<store>`.
- **approved, being signed** for more than a minute: the signer or Valkey is
  probably stopped. Once they run again, the signer takes the request up by
  itself within about twenty minutes; **Send to the signer again** does it at once.
  The certificate is never issued twice.
- **refused by the signer**: the page shows why. Once this is solved, you can
  approve the request again.
- **approval(s) without their entry in the audit chain**: the signer counts an
  approval only if the audit log holds the officer's decision, for this very
  request as it was approved. A request approved, even in part, before AINECA
  was updated is refused this way: every officer approves it again. Otherwise
  the request or its approval was changed in the database by other means: an
  administrator checks the audit log, since this is a sign of intrusion.
- **the audit chain does not verify**: approving again does not help. An
  administrator runs `aineca-manage audit verify`; no certificate is issued
  until the chain is sound.
- **A subscriber cannot file a request**, because too few officers can approve
  it: a CA administrator attaches more officers to the profile.

## Revoking a certificate

Open the certificate from [Certificates](/ra/certificates), choose a reason and
revoke it. A revocation cannot be undone. If you choose *The key leaked*, AINECA
lists the key as compromised: it refuses it in new requests, and the signer signs
nothing more for it, even a request approved already.

The certificate's page then lists the other valid certificates of the same key,
among your profiles, and revokes them too in one go. Those under profiles you are
not attached to are counted there, and listed under **Certificates to revoke** on
the home page of their officers, until they are revoked.

A key can leak after its certificate was revoked for another reason, or expired.
On that certificate's page, **Report the key as compromised**: the revocation
reason becomes a key compromise, with the same date, and the key is listed. Do
the same for the key's other certificates revoked for another reason.

Programs learn of a revocation only through the addresses the certificate
names, and the certificate page says which apply:

- its CRL and OCSP: AINECA publishes the revocation within minutes, also when
  the signer comes back after a while away;
- a CRL made in a ceremony: the revocation reaches it at the next ceremony;
- none, for a certificate issued before the validation address was set:
  nothing tells programs of its revocation.

Programs may keep the former answer for a while: a day at most with OCSP, a
week with a CRL. If it is urgent, also remove the certificate from where it is
accepted.

### Requests from subscribers

Subscribers can ask to revoke their own certificates. Their requests are under
[Revocation requests](/ra/revocations), for the profiles you are attached to. Open
the certificate, then:

- **revoke it** to accept. The reason given by the subscriber is already chosen; you
  can change it;
- or say why it stays valid, and **refuse the revocation**. The subscriber reads
  your answer and can ask again.

One officer is enough to revoke, even under a profile that asks for several
approvals. If a key leaked, do not wait. When a certificate whose key leaked
expires before a decision, its request stays in the list: open it and **report
the key as compromised**, so that no certificate is signed for it again
(`POST /api/v1/registration/certificates/<number>/key-compromise` through the
API). Requests for other reasons end with the certificate.

## Audit log

The [audit log](/admin/audit/) records `request.create`, `request.approve`,
`request.reject`, `request.cancel`, `request.send` (sent to the signer again), `certificate.issue`, `certificate.revoke`,
`certificate.key-compromise`, `request.start-over`, `revocation.request`, `revocation.refuse`,
`subscriber.profiles` and `profile.self-registration`. It names requests by their number. Comments, reasons
and notes stay with the request only, since the log can never forget what
it holds.
