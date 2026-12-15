# Administration

Administrators manage AINECA itself: accounts and roles, and the settings.
Auditors see the same pages, but read only.

Planned features:

- settings, including the logo shown at the top left of every page;
- the audit log's retention period.

## Accounts and roles

**Administration › Users and roles** lists the accounts, their roles and their
state. Administrators create and change accounts; auditors only read the list.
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
such as `https://pki.example.org`, without a path. Setup links use it, and
security keys and passkeys work only on that exact address: without it, they
are not offered and only authenticator applications can be used.

### Creating an account

**Create an account** asks for a user name (lower-case letters, digits, dots,
dashes and underscores), a display name, an e-mail address and the roles.
AINECA then shows the setup link, once. Give it to its owner through a
channel you trust, such as in person or by phone: whoever opens it first sets
up the account. It expires after 72 hours.

### Changing, disabling and resetting

On an account's page you can change its name, e-mail address and roles, or
clear **The account may sign in** to disable it. Disabling ends its sessions
and stops its API tokens. To protect AINECA from a lock-out, you cannot remove
your own administrator role or disable your own account, and the last active
administrator stays one.

**Reset and make a setup link** is for a lost security key or phone, or a
credential that may have leaked. It removes the password, second factors, API
tokens and client certificates, ends every session, and gives a new setup
link.

The same actions are available on the command line: `aineca-manage user
list`, `create`, `update` (`--role`, `--no-roles`, `--enable`, `--disable`)
and `reset`. Every change, from wherever it comes, is recorded in the audit
log with its values before and after.

### Sessions and sign-in limits

`auth_idle_minutes` (30 by default) and `auth_session_hours` (12) set when a
session ends. After five failed sign-ins in a row an account is locked, from
one minute up to an hour; an address with 30 failures in a quarter of an hour
is refused for a while. Both are recorded in the audit log as
`auth.login` `failed` or `refused`.

### Client certificates

Accounts can also present a client certificate, issued by a CA you choose
(AINECA's own, later). The reverse proxy checks the certificate and passes it
to AINECA in a header; AINECA only matches it with the certificates the users
registered on their account page. On the web it replaces the password, not
the second factor; on the API it is enough on its own.

1. In the proxy, trust the client CA, ask for certificates without requiring
   them, and pass the verified certificate in `X-Client-Cert`. The sample
   configurations in `/usr/share/doc/aineca/examples/deploy/` have the lines
   ready, commented out. For Nginx:

   ```nginx
   ssl_client_certificate /etc/ssl/aineca/client-ca.pem;
   ssl_verify_client optional;
   ...
   proxy_set_header X-Client-Cert $ssl_client_escaped_cert;
   ```

2. Make sure the proxy **always** replaces or removes that header in incoming
   requests, as the samples do: otherwise anyone could send one.
3. In `/etc/aineca/aineca.toml`, set
   `auth_client_cert_header = "X-Client-Cert"` and restart `aineca-web`.

AINECA reads the header in the forms of RFC 9440 (`:base64:`, HAProxy), of
Nginx (escaped PEM) and of Apache (PEM), and as plain base64 DER.

## Audit log

The [audit log](/admin/audit/) records every action on a key or a CA: key
stores created, keys generated and destroyed, CA certificates and requests
signed, the signer service starting and stopping, and the audit log's own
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
not verify.

### Setting up the audit key and checkpoints

1. Create the audit key in a store of the online signer, and write down its
   identifier and fingerprint in the ceremony record:

   ```sh
   sudo -u aineca-signer aineca-signer generate-key issuing audit-2026 ec-p384
   ```

2. Let the signer write to the audit log. It connects to PostgreSQL as its
   own user, with only the rights it needs:

   ```sh
   sudo -u postgres createuser aineca-signer
   sudo -u aineca aineca-manage db grant-signer aineca-signer
   ```

3. In `/etc/aineca/aineca.toml`:

   ```toml
   signer_database_url = "postgresql+psycopg://aineca-signer@/aineca"
   audit_keystore = "issuing"          # the store that holds the audit key
   audit_key_id = "<key identifier>"   # printed by generate-key
   ```

4. Restart the signer and start the checkpoint timer:

   ```sh
   systemctl restart aineca-signer@issuing
   systemctl enable --now aineca-audit-checkpoint.timer
   ```

**Sign a checkpoint now** on the audit log page asks for one at once, for
example before an inspection.

### Offline root machine

A machine without a database, such as the offline root machine, records its
key ceremonies in a key event log instead: give `--audit-log FILE` to each
`aineca-signer` command (see the CA help page). That file is chained the same
way. Bring it back on removable media and import it from
[Import a key event log](/admin/audit/import), or with the API. An import
checks the whole file first: if any line was changed, nothing is imported and
the refusal is itself recorded. Importing a newer copy of the same file adds
only its new lines.

## Copy of the audit log to syslog

Each audit entry is also sent to syslog, so a central log server or a SIEM
such as Wazuh receives it as it happens. The audit log in the database stays
the reference; syslog only holds a copy. When syslog cannot be reached, the
action still goes ahead: the first lost copy is recorded in the audit log
(`audit.syslog.failed`), and so is the return to normal
(`audit.syslog.restored`, with the number of copies lost).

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

## Logo

The logo at the top left has a version for each theme. Until the settings
page exists, the server operator can replace them in `/etc/aineca/aineca.toml`:

- `logo_path`: the logo for the light theme;
- `logo_dark_path`: the logo for the dark theme. When it is not set,
  `logo_path` is used in both themes.

Each one is a PNG, WebP or SVG file, displayed 40 pixels high. Without these
settings, the AINECA logos are shown.

[All help topics](index)
