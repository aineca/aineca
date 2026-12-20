# REST API

What the web pages do is also possible through the REST API, with the same
roles, except setting up an account and its second factors, which need a
browser.

The [API reference](/api/) lists every call, with its fields, the role it needs
and a `curl` example. It also has a form to try each call: paste an API token,
fill in the form and send. These calls are real. The page is made from the OpenAPI
3.1 specification, available at `/api/openapi.json`.

## Authentication

Except `/api/v1/health`, every call needs credentials of an account. The API
ignores the browser's session, so a signed-in page cannot be used to call it.

- **API token.** Create one on your account page, under **API tokens**. Send
  it in the `Authorization` header:

  ```sh
  curl -H "Authorization: Bearer aineca_..." https://pki.example.org/api/v1/me
  ```

  A token acts with the roles chosen when it was created, among those its
  owner still holds, until it expires (at most 365
  days) or is revoked. AINECA keeps only a hash of it: a lost token cannot be
  shown again, create a new one. The audit log names the token used, such as
  `max (API token backup script)`, and keeps that name: name a token for what
  it does, not for whose it is. An account gives each name once.
- **Client certificate.** When the administrator has set up the mTLS
  address (its own port or name, such as `https://mtls.pki.example.org`), a
  certificate registered from your account page, with proof of its key,
  authenticates each call made there by itself, with no token:

  ```sh
  curl --cert robot.pem --key robot.key https://mtls.pki.example.org/api/v1/me
  ```

  That address serves only the API and the enrolment protocols. On the usual
  address, certificates are not looked at. To register a certificate there,
  send the code given by **Register a certificate** on your account page:

  ```sh
  curl --cert robot.pem --key robot.key -H "Content-Type: application/json" \
    -d '{"code": "…"}' https://mtls.pki.example.org/api/v1/certificate-registrations
  ```

Every call that changes something (`POST`, `PUT`, `PATCH`, `DELETE`) sends
`Content-Type: application/json`, even when it has no body; calls that send a
file use `multipart/form-data` (`curl -F`). Any other type is answered with
`415`. A call that a browser sends from a page of another site, as current
browsers show in their `Sec-Fetch-Site` or `Origin` header, is answered with `403`. Scripts and
programs send neither header and are not concerned. The examples on the API
page already include the right type.

Without valid credentials the answer is `401`, with a
`WWW-Authenticate: Bearer` header; with credentials but without the role
needed, it is `403`. Errors are JSON objects with `code`, `status` and,
when there is one, `message`.

## Endpoints

| Path | What it does | Who |
| --- | --- | --- |
| `/api/v1/health` | Whether AINECA, its database and its job queue work | anyone |
| `/api/v1/ca-certificates` | The CAs' certificates in PEM; `/api/v1/ca-certificates/<name>` adds the `chain` | anyone |
| `/api/v1/me` | Your account, roles and permissions | everyone |
| `/api/v1/me/tokens` | Your tokens; `DELETE /api/v1/me/tokens/<id>` revokes one | everyone |
| `/api/v1/users` | Accounts: list, create (returns the setup link, or sends a subscriber's with `send_link`), read, change, reset | administrators; auditors read |
| `/api/v1/settings` | Self-registration, setup links by e-mail and the mail server: read, change (`PATCH`) | administrators |
| `/api/v1/admin/requests/<number>/messages` | The messages on any request: read, write | administrators |
| `/api/v1/authorities` | CAs: list, import, read, update the certificate (`PUT`), remove | CA administrators |
| `/api/v1/ca-profiles` | CA profiles; `/versions` adds the `file` for the ceremony and its `file_sha256`; `POST …/versions/<n>/downloads` makes a command that fetches it once | CA administrators |
| `/api/v1/profiles` | Certificate profiles: list, create, read, change (`PUT`, with the `base_version` it starts from), enable or disable (`PATCH`), `/versions`, `/approval` (officers and number of approvals), and `/templates` to start from | CA administrators |
| `/api/v1/officers` | Registration officers: list with their profiles, attach to every profile (`PATCH`) | CA administrators |
| `/api/v1/my/...` | Your profiles, requests (list, file, follow, withdraw, `…/messages`: read and write) and certificates | subscribers |
| `/api/v1/registration/...` | Requests (approve, reject, send to the signer again, `…/messages`: read and write) and certificates (revoke) of the profiles you are attached to; `/open-profiles`: those open to self-registration | Registration officers |
| `/api/v1/subscribers` | Subscribers: list, invite (returns the setup link, or sends it with `send_link`), read, change, reset | Registration officers |
| `/api/v1/audit/...` | Audit log: entries, verification, checkpoints, import | see [Administration](admin) |

## Lists

The lists of requests, certificates, accounts, subscribers, officers and
revocation requests come a page at a time: 50 entries unless `limit` asks for
up to 500, also for a program that used to read them whole. Those of
requests and certificates, newest first, continue with `before`, the
smallest id received; those of accounts, subscribers and officers, by user
name, with `after`, the last name received; revocation requests, oldest
first, with `after`, the largest id received. An answer shorter than the limit
is the last page.

## What is accepted

Each field has a limit, shown in its description: longest text, smallest and largest
number. Beyond it, or with an unknown field, the answer is 422. When the values
are right but clash with other accounts or with who asks, such as an address
another account has confirmed, or the last active administrator, the answer is
409. Filing the same certificate request again while the first one waits returns
the first one.

Texts holding control characters, or marks that reverse the reading direction, are
refused with 400. Names also refuse line breaks, invisible characters and code points
that Unicode has not yet given a character. Nothing is cut or corrected: the message
names the field to change.

Letters that look like others, such as a Cyrillic "а", are accepted. Requests and
subscribers list them in `lookalikes`: show them to whoever decides.

## Downloading the CAs' certificates

No token is needed. The files of the [Authorities](/authorities/) page have fixed
addresses, for scripts:

```sh
curl -fO https://pki.example.org/authorities/root/certificate.pem
curl -fO https://pki.example.org/authorities/issuing/chain.pem
```

In DER, they are `certificate.crt` and `chain.p7b` (PKCS#7).

## Requesting a certificate

With a subscriber's token in `$TOKEN`, and `jq` installed:

```sh
jq -n --rawfile csr www.csr '{profile: "web-server", csr: $csr}' \
  | curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      -d @- https://pki.example.org/api/v1/my/requests
```

The answer holds the request's `id`. Read `/api/v1/my/requests/<id>` until its
`status` is `issued`: its `certificate` is then the number to read at
`/api/v1/my/certificates/<number>`, whose `chain` is ready for a web server.

An officer approves with the profile version their decision is based on, so that
a profile changed meanwhile is noticed:

```sh
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"profile_version": 1}' \
  https://pki.example.org/api/v1/registration/requests/12/approval
```

If the profile asks for several approvals, the `status` stays `pending` until
`approvals_given` reaches `approvals_required`.
