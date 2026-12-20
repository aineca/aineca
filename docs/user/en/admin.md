# Administration

Administrators manage AINECA itself: accounts and roles, and the settings.
Auditors read the list of accounts and the audit log, and change nothing; the
settings are for administrators only.

Planned features:

- the logo shown at the top left of every page, as a setting;
- the audit log's retention period.

## Accounts and roles

**Administration › Users and roles** lists the accounts, their roles and their
state, 50 at a time by user name (**Next accounts**). Administrators create and
change accounts; auditors only read the list.
The roles are described on the [Your account](account) page.

### The first administrator

A new installation has no account: every page except the public ones asks for
a sign-in. Create the first administrator on the server:

```sh
sudo aineca-manage user create max --role admin --name "Max Dupont"
```

The command prints a one-time setup link. Open it in a browser to choose a
password and add a second factor. Later accounts are created from the web
page or the API.

Set `public_url` in `/etc/aineca/aineca.toml` to the address users type,
such as `https://pki.example.org`, without a path (see *Public address*
below). Without it, security keys and passkeys are not offered, only
authenticator applications, and setup links are shown as a path to add to
AINECA's address.

### Creating an account

**Create an account** asks for a user name (lower-case letters, digits, dots,
dashes and underscores), a display name, an e-mail address and the roles.
AINECA then shows the setup link, once. Give it to its owner through a
channel you trust, such as in person or by phone: whoever opens it first sets
up the account. It expires after 72 hours. For an account whose one role is
subscriber, you may instead tick **Send the setup link by e-mail**, when it is
allowed (see [Setup links by e-mail](#setup-links-by-e-mail)).

An address that its owner has confirmed belongs to that account only, whatever
the letter case. A person who needs two accounts, such as one to administer
and one for their own certificates, gives each its own address: with a +
part, `ana+admin@example.org` is another address than `ana@example.org`.

### Changing, disabling and resetting

On an account's page you can change its name, e-mail address and roles, or
clear **The account may sign in** to disable it. Disabling ends its sessions
and stops its API tokens. You never change your own roles: another
administrator does it, or the server with `aineca-manage`. To protect AINECA
from a lock-out, you cannot disable your own account, and the last active
administrator stays one. Disabling an officer or a subscriber, or taking away
the officer role, sends the certificate requests concerned back for approval;
the page lists them. Taking the officer role away also detaches the account
from its profiles and from the open requests filed under them: giving the role
back later attaches it to none. An account that loses the subscriber role keeps
**My certificates** in the web pages while it owns certificates: it can still see
them, download them and ask for their revocation, but not request new ones. Its
API tokens and client certificates keep only the roles they were given.

**Reset and make a setup link** is for a lost security key or phone, or a
credential that may have leaked. It removes the password, second factors, API
tokens and client certificates, ends every session, and gives a new setup
link. Tick the box first: nothing removed comes back. If credentials leaked,
disable the account, reset it, then enable it: its link opens only once it is
enabled, within the 72 hours. A link that expired, was used, or belongs to a
disabled account says so, and asks for a new one.

The same actions are available on the command line: `aineca-manage user
list`, `create`, `update` (`--role`, `--no-roles`, `--enable`, `--disable`)
and `reset`. Every change, from wherever it comes, is recorded in the audit
log with its values before and after. Resetting a registration officer sends
the requests they approved, still waiting, back for approval, as disabling does.
On the pages and through the API, whoever creates or resets an account is, for
14 days, taken as its owner when approving its certificate requests: under a
profile that asks for one approval, they approve only if self-approval is
allowed; under one that asks for several, they may be one of the approvers,
beside an officer who did not. The command line names nobody, so give the
setup links it prints to their owners yourself.

### CA administrators

A CA administrator takes part in the decisions that need two of them, such as
revoking a CA. The role is given, and a CA administrator reset, in two ways
only:

- **On the server**, with `aineca-manage user create --role ca`, `user update
  --role ca` or `user reset`: done at once.
- **In the pages or the API, with the agreement of a CA administrator.**
  Ticking **CA administrator** for an account, or resetting a CA administrator,
  makes a proposal; the account keeps its other roles, and a CA administrator
  resets nothing yet. Another CA administrator, neither you nor the account
  itself, approves it under **Certification › Second approvals**, where the proposal shows which CA administrators' setup
  links you had. For a reset, you get the new setup link at once: it opens
  nothing until the reset is approved, then works for 72 hours. Until then,
  you may withdraw the proposal from the account's page.

Each time, the CA administrators whose address is confirmed get a short
e-mail, in English and French, and the same page lists the CA administrators
named or reset in the last 30 days. A CA administrator whose account you
opened or last reset does not approve your proposals, nor do you approve
theirs.

### Sessions and sign-in limits

`auth_idle_minutes` (30 by default) and `auth_session_hours` (12) set when a
session ends. After five failed sign-ins in a row for an account from one
client address (its /64 network for IPv6), that account is locked from that
address, from one minute up to an hour; other addresses are not locked out,
and unknown names lock the same way. A wrong password, an attempt while
locked, a wrong second factor and a wrong current password on the account page
all count. An address with 30 failures in a quarter of an hour is refused for
a while, wrong API tokens included. All of this is in the audit log as
`auth.login` `failed`; wrong API tokens and current passwords once per address
and quarter of an hour (`auth.token`, `auth.password.change`). When wrong
second factors for one account come from several addresses, someone has its
password: the audit log says so with `auth.login.spread`, once per account
and quarter of an hour. After ten wrong second factors for one account from
anywhere, its second factor is locked too, from one minute up to an hour; a
reset of the account ends the locks.

A page that waits for the signer and asks again by itself does not keep the
session open. While Valkey cannot be reached, each web process counts the
failures of an address on its own. Other requests to the API and to OCSP have
no limit in AINECA: the sample Nginx configuration `aineca.conf` limits them
per address (`limit_req`). Do the same with another proxy. The proxy does not
see the requests of the mTLS listener: limit them with the firewall if it can
be reached from far.

### The secret key

The package makes `/etc/aineca/secret_key` once. It signs sessions and seals
the seeds of authenticator apps. Replacing it signs everyone out, and no
authenticator app can be checked any more: their owners sign in with a
security key, or an administrator resets their account.

## E-mail and self-registration

### Outgoing e-mail

AINECA sends messages to confirm an address, when someone creates their own
account or changes their address. It works without e-mail; these two functions
are then closed.

The mail server is set in one of two places. Both need `public_url` in the
configuration file.

- **From the web pages**, in [Settings](/admin/settings): the change applies to
  the next message, without a restart.
- **In the configuration file**: if it has `smtp_host`, the file decides
  everything, and the page only shows the settings.

#### From the web pages

Fill in the server, the encryption, the port and the sender, then **Save**. Send a test
message from the same page. **Stop sending e-mail** removes the server.

If the server asks for a user name and a password, put the password on the machine
first: it is never typed in a page. In `/etc/aineca/aineca.toml`, without
`smtp_host`:

```toml
smtp_password_file = "/etc/aineca/smtp_password"
smtp_password_host = "smtp.example.org"
```

`smtp_password_host` names the only server that may receive this password. The
**Server** typed in the page must be the same name. Protect the file and restart the
services as described below, then type the user name in the page.

To move from the file to the pages, remove `smtp_host`, `smtp_username` and
`mail_from` from the file, and add `smtp_password_host` if it keeps a password:
without it AINECA refuses to start.

#### In the configuration file

In `/etc/aineca/aineca.toml`:

```toml
smtp_host = "smtp.example.org"
smtp_port = 587
smtp_security = "starttls"          # or "tls" (often port 465)
smtp_username = "aineca"
smtp_password_file = "/etc/aineca/smtp_password"
mail_from = "AINECA <pki@example.org>"
```

Put the password alone in its file, readable by root and the `aineca` group
(`chown root:aineca`, `chmod 640`). Leave out the user name and password if the
server asks for none, and `smtp_password_host`, which is for the web pages only.
Then restart the services:

```sh
sudo systemctl restart aineca-web aineca-worker
```

#### In both cases

The connection is always encrypted, and the server's certificate checked with the
certificates this machine trusts. If an internal CA issued it, add its root to
the machine (see [Public portal](portal)). No encryption (`"none"`) is accepted only
for a relay on this machine (`localhost`), such as Postfix.

#### When no message arrives

**Test message**, in [Settings](/admin/settings), sends to any address and says within
seconds what happened. Your own account needs no address for that. If the page says:

- **the job worker is not running**: the `aineca-worker` service sends the messages, not
  the web application, so the mail server sees no connection. Run
  `sudo systemctl enable --now aineca-worker`;
- **does not answer on port…**: a firewall blocks the connection, or the encryption is
  not the one for this port. STARTTLS goes with port 587, TLS with port 465;
- **refuses connections**: wrong port, or the mail server does not listen on this
  address;
- **the certificate is not accepted**: the server's name must be in its certificate, and
  this machine must trust the CA that issued it;
- **the server refuses…**: the mail server was reached, and its own answer follows;
- **does not have the same configuration**: `aineca-worker` still uses the configuration
  file as it was when it started. Run `sudo systemctl restart aineca-worker` after each
  change of the file, including the password's.

If the server accepted the message, look in its own log. `sudo journalctl -u aineca-worker`
has the details on this side.

Other messages that fail are tried again after 1, 5 and 15 minutes. They do not count in
the limit of three messages an hour to one address. Each change made from the page is in
the audit log as `settings.change`.

### Self-registration

By default, only administrators and registration officers create accounts. With
self-registration, people create their own subscriber account from the portal.
Nobody can register until:

1. outgoing e-mail works;
2. an administrator ticks **Allow self-registration** in
   [Settings](/admin/settings);
3. a [registration officer](ra) opens at least one certificate profile to it.

The person proves that they read their e-mail address, then chooses a user name
and one of the open profiles, then a password and a second factor. They can only
request certificates under that profile until an officer gives them others, and
an officer still approves every request.

The portal never says whether an address already has an account: only a message to
that address does. AINECA sends at most three messages an hour to one address.
Clearing the box closes registration at once; existing accounts stay.

The audit log records `settings.change`, `profile.self-registration.allow` and
`withdraw`, and `user.email.confirm`.

## Setup links by e-mail

Ticking **Allow setup links by e-mail for subscribers** in
[Settings](/admin/settings) lets whoever creates a subscriber's account send its
setup link by e-mail, and lets a subscriber who never set their account up ask
the sign-in page for a new one. It is off by default and needs outgoing e-mail.

- Only an account whose one role is subscriber gets its link this way; any other
  account gets it by hand.
- A link sent works once, for 24 hours, and nobody else sees it: the page only
  says where it went. A new link replaces the one before.
- The sign-in page answers the same for every address. A link goes only to an
  active subscriber's account never set up, whose creator chose e-mail or whose
  owner registered by themselves. An account reset after use never gets one:
  its link is handed over.
- AINECA sends at most three messages an hour to one address, three setup links
  a day to one account, and answers ten requests an hour from one network
  address.
- The audit log records each link as `user.setup-link.mail` before it is sent,
  with the address kept apart where it can be erased.
- Changing the address or the roles of an account not yet set up withdraws a
  link sent by e-mail. Nothing is sent to the new address: if the account's
  creator chose e-mail, its owner asks the sign-in page for a new link;
  otherwise, or in any case, you reset the account and give the link yourself.
  An account registered by its owner gets no link at a new address until it
  is reset, since that address is not confirmed. While a link given by hand works, none goes by e-mail; after a
  reset, an account whose creator chose e-mail gets its links by hand only.

Whoever reads the mailbox first can set the account up. Clearing the box stops
the links still waiting to be sent.

## Messages on a request

**Administration → Messages on a request** opens the thread between a
request's author and the registration authority, for any request, by its
number; administrators may read and write there, as in the API
(`/api/v1/admin/requests/<number>/messages`). They are not told of new
messages by e-mail. Each message is recorded in the audit log
(`request.message`) with who wrote and an HMAC of its text, never the text.
Messages are deleted 30 days after their request is issued, rejected or
withdrawn: the job worker asks for that about once an hour, while it runs.

## Self-approval

A CA administrator may let the officers of a profile approve their own requests
under it, when one approval is enough (see [profiles](ca)). That choice
counts only while the box **Allow self-approval in the profiles that say so** is
ticked here; it is not when AINECA is installed. Untick it and no officer
approves their own request any more, whatever the profiles say: requests filed
meanwhile need another officer attached to their profile (attach one, or turn
the setting on again), and the signer refuses those approved before; approve
them again once another officer can.
The audit log records `settings.change` with `setting:self_approval`. The API
reads and changes it as `self_approval` in `/api/v1/settings`.

## The job queue (Valkey)

The web pages put jobs in Valkey; `aineca-worker` sends the e-mails and each
`aineca-signer` signs. Whoever can write to Valkey could make them run other
code. So the services only run their own jobs, and **they refuse to start while
Valkey runs commands for anyone without a password**: the journal then says
`Valkey runs commands for anyone`.

On the same machine, the simplest is Valkey's socket, for its group only. In
`/etc/valkey/valkey.conf`:

```text
port 0
tls-port 0
unixsocket /run/valkey/valkey-server.sock
unixsocketperm 770
```

`port 0` and `tls-port 0` matter: a socket kept for a group is no use while a
network port lets anyone in. AINECA checks this with `CONFIG GET`: if you rename
or forbid that command, give Valkey a password instead. Put no ACL
(`setfacl`) on the socket: AINECA reads only its mode. The package puts `aineca` and `aineca-signer` in the `valkey`
group, and its `redis_url` is this socket. If Valkey was installed after
AINECA:

```sh
sudo adduser aineca valkey
sudo adduser aineca-signer valkey
sudo systemctl restart valkey-server aineca-web aineca-mtls aineca-worker 'aineca-signer@*'
```

With Valkey on another machine, or on a port, give it a password
(`requirepass`), and put the address with its password in a file that only
root and the `aineca` group can read:

```sh
echo 'redis://:<password>@valkey.example.org:6379/0' | sudo tee /etc/aineca/redis_url
sudo chown root:aineca /etc/aineca/redis_url
sudo chmod 640 /etc/aineca/redis_url
```

Then, in `/etc/aineca/aineca.toml`, replace the `redis_url` line with
`redis_url_file = "/etc/aineca/redis_url"`. The signers read their own copy:
put the same file in `/etc/aineca-signer`, readable by root and the
`aineca-signer` group, and name it in each `/etc/aineca-signer/<store>.toml`
(`redis_url_file = "/etc/aineca-signer/redis_url"`). When the password changes,
change both copies together: nothing compares what the files hold. Across a
network, also use TLS (`rediss://`). A file named in an address, such as a CA
certificate for TLS, is copied into `/etc/aineca-signer` the same way: the
signers cannot read `/etc/aineca`, and an upgrade lists the settings that still
point there. An account of Valkey's own ACLs (`redis://aineca:<password>@…`)
needs a password too: AINECA refuses one that accepts any (`nopass`).

## Reverse proxy, public address and client certificates

### Public address

`public_url` is the address users type, such as `https://pki.example.org`.
Setup links and security keys (WebAuthn) are built from this setting only,
never from the address a request claims (its `Host` header): a key
registered for `pki.example.org` works nowhere else, and a forged request
cannot obtain a link to another site. An IP address is not a public name:
with one, security keys are not offered.

Forms are accepted only when the browser says they were sent from this
address (its `Origin` or `Referer` header), whatever `Host` header the
proxy passes on. A form refused this way, or because the session cookie did
not come back, shows an error page that says so, and the reason is logged
(`journalctl -u aineca-web`, "form refused"). The session cookie needs
HTTPS: AINECA opened over plain HTTP, other than on `localhost`, cannot keep
a session.

Browsers are told to use only HTTPS for two years (`hsts_max_age`, in
seconds; 0 sends nothing), for the names below the public one too. Set
`hsts_subdomains = false` when sites under the same name still use plain
HTTP; browsers that already saw the header keep it until it runs out.

### Address for checking certificates

`validation_url` is the address where programs find the CRLs, the CAs' certificates
and the OCSP answers:

```toml
validation_url = "http://pki.example.org"
```

It is plain **HTTP**, without the `s`: what it serves is public and signed, and a
program could need these very files to check an HTTPS server. Set it before issuing
the first certificates: it is written in each of them and can no longer be changed
there. Until it is set, certificates do not say where to check them. Set it in
`/etc/aineca/aineca.toml` and in every `/etc/aineca-signer/<store>.toml`: the
signers write it in the certificates. Restart the signers after changing it:
`sudo systemctl restart 'aineca-signer@*'`.

It can be the same name as `public_url`. The proxy must then forward `/pki/` over
HTTP and redirect the rest to HTTPS, as the samples in
`/usr/share/doc/aineca/examples/deploy/` do. To check it:

```sh
curl -I http://pki.example.org/pki/ca/<CA name>.crt
```

The answer must be `200`, not a redirect.

OCSP requests tell which certificates your users meet, so AINECA does not log them.
The samples ask the proxy not to log them either.

### Trusted proxies

AINECA runs behind a reverse proxy, which tells it the client's address and
whether it used HTTPS, in the `X-Forwarded-For` and `X-Forwarded-Proto`
headers. Any client can send these headers too, so AINECA believes them
only from the proxies listed in `trusted_proxies`:

```toml
# The proxy on this machine (the default of the package):
trusted_proxies = ["127.0.0.1", "::1"]
# Traefik on another machine, then Nginx on this one:
trusted_proxies = ["10.0.0.10", "127.0.0.1", "::1"]
```

List the proxies themselves, never a network where clients also are.
Without this setting no forwarded header is believed: every request then seems to
come from the proxy, in the logs, and all users share the same limits on sign-in
attempts and registrations. Headers naming the host, port or prefix are always
ignored. This setting replaces `proxy_fix_hops`, which
AINECA now refuses.
When upgrading, the package says so if `proxy_fix_hops` is still in
`/etc/aineca/aineca.toml`.

To check, open [Settings](/admin/settings): **Your address, as AINECA sees it** must be
the one of your own machine, not a proxy's. If it is a proxy's, add that address to
`trusted_proxies` and restart `aineca-web`. Each proxy must also pass the header on and
add the address it sees, as the samples do (`$proxy_add_x_forwarded_for` in Nginx).

In the access log (`journalctl -u aineca-web`), each request has the client's
address in `client`, then `peer`, who really connected, and `forwarded_for`, the
header as it came: a client can write anything there, so use it for investigations
only (see *Service logs* below).

One-time links (account setup, sign-up, e-mail change) carry their secret in the
address: AINECA writes `[hidden]` in its place, in the address and the referrer.
The error log of a request that failed hides them too. A proxy in front writes
its own log, which the samples do not clean: leave out `/setup/`, `/register/`
and `/account/email/` from it, as the samples do for `/pki/`, or clean them, in
the address and the referrer.

### Behind a proxy that terminates TLS

When another proxy (the NetBird reverse proxy, Cloudflare Tunnel, a load
balancer) receives the browsers' HTTPS connections and forwards plain HTTP
to Nginx on this machine, let Nginx state the public name and the scheme
itself: such proxies often pass on the backend's address as `Host`. The
sample `/usr/share/doc/aineca/examples/deploy/nginx/aineca-behind-proxy.conf`
does this. In it:

- Nginx listens only on this machine's address on the private link (its
  NetBird address), and accepts only the front proxy's address (`allow`,
  then `deny all`): it tells AINECA that every request came over HTTPS.
- `set_real_ip_from` with the front proxy's address takes the client's
  address from the proxy's `X-Forwarded-For`, for the logs and the limits. It must be
  the address Nginx sees, the one on the private link.
- `public_url` is the name browsers use, and `trusted_proxies` can stay
  `["127.0.0.1", "::1"]`: AINECA hears only the local Nginx. Without
  `set_real_ip_from`, also list the front proxy's address there.

The mTLS listener cannot be reached through such a proxy, since it ends the
TLS connection the client certificate belongs to.

### Client certificates

Client certificates are for programs: the REST API and, later, the enrolment
protocols. They do not sign in to the web pages, where people use a password
and a second factor.

They are checked by a listener of their own, the `aineca-mtls` service. Its
gunicorn terminates TLS itself and accepts only a client certificate issued
by the CAs you choose; AINECA reads that certificate from the TLS connection,
never from a header, and serves only the API and the protocols there. Each
user registers their certificate on their account page; it then identifies
them by itself.

The listener is reached on a port of its own, such as
`https://pki.example.org:8443`, or on a name of its own, such as
`mtls.pki.example.org`, through a front proxy in **TCP passthrough**: the
proxy routes the connection by the name the client asks for (SNI) without
decrypting it.

1. Put the listener's certificate and the client CAs in `/etc/aineca/mtls/`,
   readable by the `aineca` group, and its private key in
   `/etc/aineca/mtls/privkey.pem`, readable by root only: systemd passes it
   to `aineca-mtls` alone.
2. In `/etc/aineca/aineca.toml`:

   ```toml
   mtls_bind = "[::]:8443"
   mtls_cert_path = "/etc/aineca/mtls/fullchain.pem"
   mtls_client_ca_path = "/etc/aineca/mtls/client-ca.pem"
   ```

3. `sudo systemctl enable --now aineca-mtls`, then restart `aineca-web` so
   that account pages offer to register certificates.

The listener requires TLS 1.2 or later and checks the certificate's chain
and dates, and AINECA refuses the certificates that it issued and revoked. For a
certificate from another PKI, AINECA neither fetches that PKI's CRLs nor asks its
OCSP responder: when it is revoked there, remove it from its account, which is
what stops it.
Behind passthrough, the listener sees the address
of the front proxy, not the client's.

### Example with Traefik

`/usr/share/doc/aineca/examples/deploy/traefik/aineca.yml` puts Traefik
(at 10.0.0.10) in front of AINECA (at 10.0.0.20): it terminates TLS for the
web pages and passes the mTLS name through. With gunicorn bound to the
private address (`AINECA_GUNICORN_BIND=10.0.0.20:8000` in
`/etc/default/aineca`):

```toml
public_url = "https://pki.example.org"
trusted_proxies = ["10.0.0.10"]
mtls_bind = "10.0.0.20:8443"
```

The Traefik part, in its file provider:

```yaml
http:
  routers:
    aineca:
      rule: "Host(`pki.example.org`)"
      entryPoints: [websecure]
      service: aineca
      tls:
        certResolver: letsencrypt
  services:
    aineca:
      loadBalancer:
        servers:
          - url: "http://10.0.0.20:8000"
tcp:
  routers:
    aineca-mtls:
      rule: "HostSNI(`mtls.pki.example.org`)"
      entryPoints: [websecure]
      service: aineca-mtls
      tls:
        passthrough: true
  services:
    aineca-mtls:
      loadBalancer:
        servers:
          - address: "10.0.0.20:8443"
```

Traefik replaces the `X-Forwarded-*` headers clients send, as long as its
entry point has no `forwardedHeaders.trustedIPs`. The listener's certificate
for `mtls.pki.example.org` lives on the AINECA machine, since Traefik never
decrypts that traffic. Let only Traefik reach ports 8000 and 8443.

## Audit log

The [audit log](/admin/audit/) records every action on a key or a CA: key
stores created, keys generated and destroyed, CA certificates and requests
signed, CRLs signed or imported, OCSP keys certified and answers signed, the signer
service starting and stopping, and the audit log's own
verifications, checkpoints and imports. Each entry says who acted, on what,
when, and whether it worked. The same entries are available from the API
under `/api/v1/audit/`.

Each entry contains the SHA-256 hash of the one before it, so an entry that
is changed, removed or moved breaks the chain. The database also refuses to
change or delete entries. Every ten minutes, the signer signs a
*checkpoint*: a statement fixing the chain up to its latest entry, signed by
the audit key. Someone with access to the database can neither alter old
entries without breaking the chain, nor rebuild the chain without the audit
key.

**Verify the chain** recomputes every hash and checks every checkpoint
signature. Compare the audit key fingerprints it shows with the ones written
down at the key ceremony: a fingerprint you do not know means someone signed
with another key. The same check runs on the command line with
`aineca-manage audit verify`, which exits with status 1 when the chain does
not verify. The check reads the chain as it stood when it started: entries
written meanwhile are left for the next one.

From the pages and the API, the job worker runs the verification, since a long
chain takes longer than a page may wait: the page shows that it waits, then
that it runs, then what it found. One verification runs at a time; asking
again meanwhile shows the one under way. If the job worker is not running, the
verification waits for it. If it stops before the end, the page says so: ask
for another one. In the API, `POST /api/v1/audit/verifications` answers 202
with the verification, and `GET /api/v1/audit/verifications/<id>` follows it
until its `state` is `done` (or `stopped`). The command line runs the check
itself, without the job worker. Each verification is kept 30 days. While a
long verification runs, the messages the job worker sends, such as password
reset links, wait for it to finish.

### E-mail addresses and names

An entry cannot be changed, while a person's data must be erasable. So the
entries hold the user name, which says who did what, but not the e-mail address
nor the display name of an account, nor the subject or issuer of a client
certificate, nor the name given to a token or a security key (a token's name
stays, though, in the actor of the entries the token writes), nor the mail
server's user name and sender address. In their place, an entry holds a
reference and an HMAC of the value; the value itself is kept beside the chain,
under **Personal values** on the entry's page, and in the `personal` field of
the API. Once a value is erased, the entry no longer tells it, and the chain
still verifies. A value changed after the fact shows as *altered*.

Erasing comes with the retention rules of a later version: AINECA does not
erase these values yet, and the web pages cannot. Entries written by earlier
versions keep the values they held. The copy sent to syslog holds only the
reference too, but earlier copies, and backups of the database, keep what they
held until their own retention ends.

### Setting up the audit key and checkpoints

No checkpoint is signed until you do this: `aineca-manage audit verify` then
says `checkpoints checked: 0`. Afterwards, every ten minutes, a timer asks the
signer that holds the audit key to sign the entries added since the last
checkpoint, if there are any.

1. Create the audit key in a store of the online signer, and write down its
   identifier and fingerprint in the ceremony record:

   ```sh
   sudo aineca-signer generate-key issuing audit-2026 ec-p384
   ```

2. In `/etc/aineca/aineca.toml`, and in every `/etc/aineca-signer/<store>.toml`:

   ```toml
   audit_keystore = "issuing"          # the store that holds the audit key
   audit_key_id = "<key identifier>"   # printed by generate-key
   ```

3. Restart the signer and start the checkpoint timer:

   ```sh
   systemctl restart aineca-signer@issuing
   systemctl enable --now aineca-audit-checkpoint.timer
   ```

The signer connects to PostgreSQL as its own role, `aineca-signer`, without a
password. It may append audit entries and checkpoints, read the approved requests
with their profile and CA, add certificates, and read the schema's version, which
it checks as it starts. It cannot read the accounts, nor approve a request. The package creates this role when
PostgreSQL runs on the same machine, and `aineca-manage db upgrade` renews
its rights. For a database on another machine, create a role there, run
`sudo aineca-manage db grant-signer <role>` and set `signer_database_url_file`
in `/etc/aineca/aineca.toml` and in each signer's file,
`/etc/aineca-signer/<store>.toml` (see "Database roles" below).

**Sign a checkpoint now** on the audit log page asks for one at once, for
example before an inspection.

Each request for a checkpoint is recorded (`audit.checkpoint`, requested)
before it goes to the signer. While a checkpoint the timer asked for still
waits, as when the signer is stopped, the timer asks for no other, so a long
outage does not fill the log.

### Offline root machine

A machine without a database, such as the offline root machine, records its
key ceremonies in a key event log instead: give `--audit-log FILE` to each
`aineca-signer` command (see the CA help page). That file is chained the same
way. Bring it back on removable media and import it from
[Import a key event log](/admin/audit/import), or with the API. An import
checks the whole file first: if any line was changed, nothing is imported and
the refusal is itself recorded. Importing a newer copy of the same file adds
only its new lines. During a ceremony, a wrong passphrase or PIN typed for a key
store is recorded too (`keystore.open`, failed), as is a locked PIN.

Imported entries are kept apart from AINECA's own: their action and their
actor start with `offline.`, such as `offline.ca.create-root` by
`offline.max via aineca-signer create-root`. A
log holds only the steps `aineca-signer` records (key stores, keys, root and
subordinate certificates, requests, CRLs, key destructions, starts and
stops, and syslog outages), each line chained to the one before; any other line refuses the
whole file. Lines written before logs were chained are kept only at the start
of a log that a chained line then covers. A log holds at most 2,000 lines:
when it grows past that, start a new file on the offline machine
(`--audit-log` with another name), and import each.

## Copy of the audit log to syslog

Each audit entry is also sent to syslog, so a central log server or a SIEM
such as Wazuh receives it as it happens. The audit log in the database stays
the reference; syslog only holds a copy. When syslog cannot be reached, the
action still goes ahead: the first lost copy is recorded in the audit log
(`audit.syslog.failed`), and so is the return to normal
(`audit.syslog.restored`, with the number of copies lost). A receiver that
stops reading holds nothing up: on this machine (journald, a Unix socket), a
copy that does not fit is given up at once. A receiver over the network gets
two seconds; after such a wait, or a name that does not resolve, copies are
given up for 30 seconds. Copies given up are counted in
`audit.syslog.restored`.

Each message follows RFC 5424, with the application name `aineca-audit`, the
action as message identifier, structured data `[aineca@32473 seq=… action=…
outcome=… actor=… target=… hash=…]`, and the whole entry as JSON in the
message. Successful actions are sent with the *notice* severity, failed or
refused ones with *warning*.

Settings in `/etc/aineca/aineca.toml`:

- `audit_syslog`: where to send the copy. `journald` (the default) sends it to
  the local journal, where rsyslog picks it up; the entry's fields are also
  journal fields (`AINECA_ACTION`, `AINECA_OUTCOME`, and so on).
  `unix:/dev/log` sends it to the local syslog socket; `udp:host:port` or
  `tcp:host:port` to a syslog relay; `off` sends nothing.
- `audit_syslog_facility`: the facility, `authpriv` by default.
- `audit_syslog_sd_id`: the structured data identifier, `aineca@32473` by
  default.

AINECA does not encrypt the copy itself: sending it to the central server
over TLS (RFC 5425) is rsyslog's job. Install `rsyslog-gnutls`, put the
central server's CA certificate and this machine's client certificate in
`/etc/rsyslog.d/tls/`, and add `/etc/rsyslog.d/60-aineca.conf`:

```text
global(
  DefaultNetstreamDriver="gtls"
  DefaultNetstreamDriverCAFile="/etc/rsyslog.d/tls/ca.pem"
  DefaultNetstreamDriverCertFile="/etc/rsyslog.d/tls/client.pem"
  DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/tls/client.key"
)
# Leave this line out if /etc/rsyslog.conf already loads imjournal.
module(load="imjournal" StateFile="imjournal.state")

# RFC 5424, with AINECA's structured data taken from the journal fields.
template(name="AinecaAudit" type="string"
  string="<%PRI%>1 %TIMESTAMP:::date-rfc3339% %HOSTNAME% %APP-NAME% %PROCID% %$!AINECA_ACTION% %$!AINECA_SD% %msg%")

if $programname == "aineca-audit" then {
  action(type="omfwd" target="logs.example.org" port="6514" protocol="tcp"
         TCP_Framing="octet-counted" Template="AinecaAudit"
         StreamDriver="gtls" StreamDriverMode="1"
         StreamDriverAuthMode="x509/name"
         StreamDriverPermittedPeers="logs.example.org"
         queue.type="LinkedList" queue.filename="aineca-audit"
         queue.saveOnShutdown="on" action.resumeRetryCount="-1")
  stop
}
```

The disk queue keeps messages while the central server is unreachable.

### Wazuh

On the central log server, receive over TLS and write the JSON messages to
a file of their own, one entry per line:

```text
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1"
       StreamDriver.AuthMode="x509/certvalid")
input(type="imtcp" port="6514")

template(name="AinecaJson" type="string" string="%msg%\n")
if $app-name == "aineca-audit" then {
  action(type="omfile" file="/var/log/aineca/audit.json" template="AinecaJson")
  stop
}
```

Have Wazuh read that file as JSON, in `ossec.conf` (agent or manager):

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/aineca/audit.json</location>
</localfile>
```

Every entry carries `"aineca_audit": 1`, which the rules below match. Put
them in `/var/ossec/etc/rules/aineca.xml` on the manager:

```xml
<group name="aineca,">
  <rule id="100500" level="3">
    <decoded_as>json</decoded_as>
    <field name="aineca_audit">^1$</field>
    <description>AINECA: $(action) $(outcome) by $(actor) on $(target)</description>
  </rule>
  <rule id="100501" level="10">
    <if_sid>100500</if_sid>
    <field name="outcome">^failed$|^refused$</field>
    <description>AINECA: $(action) $(outcome) by $(actor) on $(target)</description>
  </rule>
  <rule id="100502" level="12">
    <if_sid>100500</if_sid>
    <field name="action">^key.destroy$|^audit.syslog.failed$</field>
    <description>AINECA: $(action) by $(actor) on $(target)</description>
  </rule>
</group>
```

Test them with `/var/ossec/bin/wazuh-logtest`, then restart the manager.

## Database roles

AINECA uses three PostgreSQL roles, so that the web pages cannot rewrite the
audit chain, even if someone takes control of them:

| Role | Who uses it | What it may do |
| --- | --- | --- |
| `aineca-owner` | `aineca-manage db` | Owns the tables, runs the migrations, gives the rights |
| `aineca` | the web pages, `aineca-worker`, `aineca-manage audit` and `user` | Reads and writes AINECA's tables, but only appends to the audit chain and to the personal values it refers to |
| `aineca-signer` | `aineca-signer` | Appends audit entries and checkpoints, issues, publishes |

Only the owner of a table can turn off what refuses to change an audit entry,
so the web role owns nothing. The head of the chain moves only when an entry
that follows it is added: no role can set it anywhere else.

With PostgreSQL on the same machine, the package creates `aineca-owner` (a
system user and its role, without password) and `aineca-signer`. On an
installation made when the web role owned the tables, it hands them over to
`aineca-owner` at the upgrade, then gives `aineca` its rights back.

For a database on another machine, create the three roles there, make
`aineca-owner` the owner of the database, and give the address of each, with
its password, in a file named in `/etc/aineca/aineca.toml`:
`owner_database_url_file` and `signer_database_url_file`, and the latter in
each signer's file, `/etc/aineca-signer/<store>.toml`, too. Only the process that uses a login reads its
file, so the web pages never hold them: make each file readable by its user
alone, for example
`sudo install -o root -g aineca-owner -m 0640 owner-url /etc/aineca/owner-url`,
and `sudo install -o root -g aineca-signer -m 0640 signer-url /etc/aineca-signer/signer-url`
for the signers. To hand over the tables of an
older installation, give the output of `aineca-manage db handover` to `psql`
as a superuser, in AINECA's database, then run `aineca-manage db upgrade`.

`aineca-manage db upgrade` and the `grant-*` commands refuse to work while the
web role still owns the tables, the database or the schema `public`, or may
create in it: it could then undo what guards the audit chain.

### The signer's note of its last checkpoint

The signer that signs audit checkpoints writes the last one down in
`/var/lib/aineca-signer-state/<store>/audit-checkpoint-<store>.json`, outside
the database. It refuses to sign when the latest checkpoint in the database is
not that one: someone who removed checkpoints to rewrite the chain is stopped
there. Back up `/var/lib/aineca-signer-state` with the key stores in
`/var/lib/aineca-signer`. After restoring the database from a
backup older than the last checkpoint, the signer refuses, rightly: once you
have checked with `aineca-manage audit verify` that the restored chain is
intact, delete that file, and the signer starts again from the latest
checkpoint in the database.

When roles are shared, AINECA still works, but `aineca-manage db upgrade` and
the signer say so each time they start: the protection of the audit chain then
rests on the signed checkpoints and the syslog copy alone.

## Service logs

`aineca-web`, `aineca-mtls`, `aineca-worker` and each `aineca-signer@` write their
logs to the system journal, one JSON object per line: `time` (UTC), `level`,
`service`, `logger` and `message`, and after a failure, `exception` with its
traceback. A line break or a control character sent by a client stays inside its
value, so no one can add a line of their own. A log collector reads the fields
without a pattern. A service that refuses to start says why in plain text, as do
the errors of the logging itself; to read both yourself:

```sh
journalctl -u aineca-web -o cat | jq -R 'fromjson? // .'
```

A request in the access log also has `request`: `client`, `method`, `path`,
`query`, `protocol`, `status`, `bytes`, `referrer`, `user_agent`, `duration_ms`,
`peer` and `forwarded_for`. Its `message` keeps the usual line of a web server.
Requests to the OCSP responder are not logged; the metrics count them.

The commands an administrator runs (`aineca-signer` ceremonies, `flask`) still
write plain text for a person to read. `AINECA_GUNICORN_LOG_LEVEL` in
`/etc/default/aineca` sets the lowest level the web services write (`info` by
default).

## Upgrading AINECA

Install the new package the same way as the first time:
`sudo apt install ./aineca_<version>_amd64.deb`. The package builds the new
version's Python environment beside the one in use, and switches to it only once
it is complete. If the build fails, the services go on with the version before,
the package stays half-configured, and the message says why: fix the cause, then
run `sudo dpkg --configure -a`.

When the new version needs its database migrations, the package stops the
services instead of restarting them on the old schema, and prints what to run,
for example:

```sh
sudo aineca-manage db upgrade && sudo systemctl start aineca-web.service aineca-worker.service
```

Run it as printed: the list holds the services that were running. A signer that
cannot read its settings file is left out of it, and named apart. Migrate while
the services are stopped: code of the version before must not write to the new
schema. Until the machine restarts, the package remembers what it stopped: once
the schema is right, `sudo dpkg-reconfigure aineca` or the next upgrade starts
them again. If someone started one of them since, even to stop it again, the
package forgets the whole list and starts none.

If they start before the migrations, for example at a reboot, the web pages,
the mTLS listener, the job worker, the audit checkpoint and the signers refuse
to run on a schema other than their own, and say why in the journal. A signer
checks before it opens its keys: a signer role made by hand needs
`sudo aineca-manage db upgrade` once, or `db grant-signer <role>`, to read the
schema's version, and the package says when it cannot. The enabled services keep trying, and run once
the schema is right. They start unchecked only when the database is out of
reach as they start: they wait for it 5 seconds, unless `connect_timeout` in
its address or a positive `PGCONNECT_TIMEOUT` says otherwise.

`aineca-manage db status` says at any time whether the schema is the one this
version needs: exit status 0 when it is, 3 when migrations wait, 4 when the
database comes from a later version of AINECA, and 1 when it cannot be read.
After going back to an earlier package (status 4), its services stay stopped:
install the later version again, and it starts them. Package versions from
before this check leave the environments `/opt/aineca/venv-*` behind when they
replace this one: remove them by hand.

The environment of the version before goes at the next upgrade, or later if a
process still runs from it. `aineca-manage db upgrade` ends by saying whether the
database is up to date.

### Removing AINECA

`apt purge aineca` removes the settings, the secret key and the web tier's files.
It never deletes the signers' private keys, the encrypted passphrases that open
them or the signers' notes (`/var/lib/aineca-signer`,
`/var/lib/aineca-signer-state`, `/etc/aineca/credentials`), nor the database,
and it says which of these are left. Delete them yourself once the keys are no
longer needed, after a backup if they still are.

## Command line

`aineca-manage` runs the server-side commands: `db` for the database schema,
as the `aineca-owner` user, then `audit` for the audit chain and `user` for
accounts when no administrator can sign in, as the `aineca` user. Run it as
root (`sudo aineca-manage ...`) or as that user: from any other account it
stops and says so, since the database accepts only them. `aineca-manage --help` lists them, and every
command has a `--help` with its options and real examples, such as
`aineca-manage user create --help`. The help and the messages are in French
when the locale is French (`LANG=fr_FR.UTF-8`, or `LANGUAGE=fr`), and in
English otherwise; a script that reads them sets `LANGUAGE=en`.

The package installs completion for bash and zsh: press Tab to complete
commands, options and their values. `aineca-manage user reset` and
`aineca-manage user update` complete the user names as root or `aineca`. zsh shows the descriptions in the
locale's language. In zsh, completion needs `compinit`, which most
configurations already load; in bash, the `bash-completion` package.

## Logo

The logo at the top left has a version for each theme. The settings page does
not hold them yet: the server operator replaces them in `/etc/aineca/aineca.toml`:

- `logo_path`: the logo for the light theme;
- `logo_dark_path`: the logo for the dark theme. When it is not set,
  `logo_path` is used in both themes.

Each one is a PNG, WebP or SVG file, displayed 40 pixels high. Without these
settings, the AINECA logos are shown.
