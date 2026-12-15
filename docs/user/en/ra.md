# Registration authority

Registration officers check that each certificate request matches its profile
and that the requester is who they claim to be, then approve or reject it. They
also manage the subscribers' accounts and revoke certificates. The
[Registration](/ra/) pages need the RA officer role.

## Subscribers

A subscriber is an account that requests certificates for itself. To invite one:

1. Open [Subscribers](/ra/subscribers/), then **Invite a subscriber**.
2. Choose a user name, and tick the certificate profiles the subscriber may use.
   Without a profile, they cannot request anything.
3. Give the setup link to the subscriber through a channel you trust. It works
   once, for 72 hours. They choose a password and a second factor.

On a subscriber's page you can change their profiles, name and e-mail address,
disable the account, or reset it when a factor is lost. Disabling an account
does not revoke its certificates.

If the account has another role too, you can only choose its profiles: an
administrator does the rest.

## Deciding on a request

[Requests](/ra/) first shows those waiting for approval. The page of a request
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

You cannot approve your own request, unless the profile allows it. A CA
administrator decides this in the profile, where a yellow box warns about it.
The audit log then says that the requester approved the request.

## When the certificate does not come

- **No signer serves the key of this profile's CA**: the signer that holds the
  CA's key has not started since AINECA was installed or updated. An
  administrator checks `systemctl status aineca-signer@<store>`.
- **approved, being signed** for more than a minute: the signer or Valkey is
  probably stopped. Once they run again, use **Send to the signer again**. The
  certificate is never issued twice.
- **refused by the signer**: the page shows why. Once this is solved, you can
  approve the request again.

## Revoking a certificate

Open the certificate from [Certificates](/ra/certificates), choose a reason and
revoke it. A revocation cannot be undone. If you choose *The key leaked*, AINECA
also refuses that key in new requests.

**AINECA does not publish revocations yet.** It records them, but programs that
check a certificate will only learn of them once AINECA publishes CRLs and
answers OCSP requests. Until then, also remove the certificate from where it is
accepted.

## Audit log

The [audit log](/admin/audit/) records `request.create`, `request.approve`,
`request.reject`, `request.cancel`, `certificate.issue`, `certificate.revoke`
and `subscriber.profiles`. It names requests by their number. Comments, reasons
and notes stay with the request only, since the log can never forget what
it holds.
