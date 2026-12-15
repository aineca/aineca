# REST API

What the web pages do is also possible through the REST API, with the same
roles, except setting up an account and its second factors, which need a
browser.

The API is described by an OpenAPI 3.1 specification, available at
`/api/openapi.json`.

## Authentication

Except `/api/v1/health`, every call needs credentials of an account. The API
ignores the browser's session, so a signed-in page cannot be used to call it.

- **API token.** Create one on your account page, under **API tokens**. Send
  it in the `Authorization` header:

  ```sh
  curl -H "Authorization: Bearer aineca_..." https://pki.example.org/api/v1/me
  ```

  A token acts with the roles of its owner, until it expires (at most 365
  days) or is revoked. AINECA keeps only a hash of it: a lost token cannot be
  shown again, create a new one. The audit log names the token used, such as
  `max (API token backup script)`.
- **Client certificate.** When the administrator has set up the mTLS
  address (its own port or name, such as `https://mtls.pki.example.org`), a
  certificate registered on your account page authenticates each call made
  there by itself, with no token:

  ```sh
  curl --cert robot.pem --key robot.key https://mtls.pki.example.org/api/v1/me
  ```

  That address serves only the API and the enrolment protocols. On the usual
  address, certificates are not looked at.

Without valid credentials the answer is `401`, with a
`WWW-Authenticate: Bearer` header; with credentials but without the role
needed, it is `403`. Errors are JSON objects with `code`, `status` and,
when there is one, `message`.

## Endpoints

| Path | What it does | Who |
| --- | --- | --- |
| `/api/v1/health` | Whether AINECA, its database and its job queue work | anyone |
| `/api/v1/me` | Your account, roles and permissions | everyone |
| `/api/v1/me/tokens` | Your tokens; `DELETE /api/v1/me/tokens/<id>` revokes one | everyone |
| `/api/v1/users` | Accounts: list, create (returns the setup link), read, change, reset | administrators; auditors read |
| `/api/v1/authorities` | CAs: list, import, read, remove | CA administrators |
| `/api/v1/profiles` | Certificate profiles: list, create, read, change (`PUT`, with the `base_version` it starts from), enable or disable (`PATCH`), `/versions`, and `/templates` to start from | CA administrators |
| `/api/v1/audit/...` | Audit log: entries, verification, checkpoints, import | see [Administration](admin) |
