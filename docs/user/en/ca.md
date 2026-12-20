# Certification authority

CA administrators manage the certification authorities themselves.

AINECA runs two hierarchies side by side: a classical one (elliptic curve
P-384) that every client accepts today, and a post-quantum one (ML-DSA-87).
A CA never certifies a key of the other hierarchy.

AINECA only accepts strong keys for its CAs: elliptic curve P-384 or larger,
RSA 3072 bits or larger, or ML-DSA (post-quantum).

The [Certification](/ca/) pages need the CA administrator role. They list the
CAs, the CA profiles and the certificate profiles. The CAs themselves are created on the command
line, in a key ceremony (see below). Key ceremonies with key custodians
are planned.

## Authorities

After a ceremony, import the certificate of each CA with
[Import a CA certificate](/ca/import), the root first, then the subordinate
CAs. AINECA checks the certificate, its signature, its issuer and the strength
of its key, and the whole path up to the root: every CA above must be neither
revoked nor expired, and allow that many levels of CAs below it. A CA must be
allowed to sign CRLs, and have no critical extension that AINECA does not know.
A key that another CA already has is refused: a new certificate for that key
updates the CA that has it.

Copy the `certificate sha256` from the ceremony record into the form: if the
file was replaced on the way, the import is refused. The fingerprint is required
when no signer of this instance holds the key that signed the certificate, as
for a root and the CAs it signs on the offline machine: the fingerprint, written
down at the ceremony and carried apart from the file, is then the only proof
that the file is the one signed there. The same holds when a CA's certificate is
replaced. Only import certificates, never a private key.

As soon as it is imported, a CA appears on the public
[Authorities](/authorities/) page, where anyone can see its name, subject and
fingerprint, and download its certificate and its chain, without an account.
When a signer of this instance holds its key, its first CRL is asked for at
once, without waiting for the signer's next round.

The page of a CA shows its fingerprints, its validity and what it publishes about
revocations, and offers the same downloads. **Remove** makes AINECA forget a CA imported by
mistake, as long as no other CA and no profile version uses it. The CA's key
is not destroyed and its certificate stays valid.

### Renewing a CA's certificate

A CA's certificate can be renewed before it expires, or after, with the same key
and the same name:

1. Run the ceremony again with the same key and the same `--subject`:
   `create-root` for a root; `create-request`, then `sign-subordinate`, for a
   subordinate CA. Write the result to a new file.
2. On the CA's page, choose **Update the certificate** and import the new one.

The certificates that the CA issued stay valid, its profiles go on, and the new
certificate is published at the same addresses. The audit log records `ca.update`
and keeps the former certificate. AINECA keeps it too: it stays valid until it
expires, so revoking the CA lists it as well, in the CRL of the CA that issued
it.

A certificate from another issuer changes the CA's chain of trust: two CA
administrators decide it. **Update the certificate** then proposes it, with its
SHA-256, and a second CA administrator approves it on the CA's page or under
**Second approvals**; the checks are made again then. In the API, `PUT
/api/v1/authorities/<name>` answers `202` with the proposal.

AINECA refuses a certificate for another key, another name or another key
identifier, one older than the certificate in place, and one that forbids the CAs
below it. It checks the path above the CA as for an import. A CA with a new key is another CA: import it under another name, then
choose it in the profiles.

## CA profiles

A CA profile says what the certificate of a root or of a subordinate CA contains.
The key ceremony reads it from a file, so it also works on the offline root
machine. It is optional: without one, the ceremony follows the rules given under
**Without a profile** below.

1. Open [CA profiles](/ca/ca-profiles/), then **Create a root profile** or
   **Create a subordinate CA profile**.
2. Choose the key types, the fields of the name, and the validity: at most
   30 years for a root, 15 for a subordinate CA. Fixed fields, such as your
   organisation's name, are added to the CA's name in the ceremony.
3. Choose how many levels of CAs may come below. An issuing CA needs none. An
   intermediate CA, between the root and issuing CAs, needs 1.
4. For a subordinate CA, you can give the addresses of the revocation list and of
   the certificate of the CA that signs. They stay in the certificate for its
   whole life, and changing them needs a new one.

Each change makes a new version, with its own file. The profile's page offers the
file and shows its SHA-256. Write this fingerprint in the ceremony record, apart
from the file, then add both to the command:

```sh
aineca-signer create-root root-p384 root-p384-2026 --subject "CN=Example Root P-384" \
  --profile root-v1.json --profile-sha256 <fingerprint> --out root-p384.pem
```

The command refuses any other file, a name or a key the profile does not allow,
and more years than it allows. Give the subordinate CA's profile to both
`create-request` and `sign-subordinate`. The ceremony record and the audit log
name the profile, its version and its fingerprint.

### Fetch the file with a command

When the ceremony's machine reaches AINECA, **Make a download command** on the
profile's page saves carrying the file. Run the command there: it downloads the file
under the name `<profile>-v<version>.json` and checks its SHA-256.

- The command works once, within 15 minutes, and for this version only. If it answers
  *401*, make another.
- It needs no account on that machine. Whoever has the command can read the profile, so
  do not publish it.
- If the machine does not trust AINECA's certificate, add
  `--cacert <file of the CA>` after `curl`.
- Still write the fingerprint down from the page, in the ceremony record.
- Keep the machine of a root in use off the network: run the command on another
  machine, then carry the file.

The audit log records `ca-profile.download.allow`, then `ca-profile.download.use` with
the address of the machine.

A disabled profile no longer offers its file, but files downloaded before still
work.

### Without a profile

A root has no limit on the levels of CAs below it, and is valid for 20 years. A
subordinate CA certifies no other CA, and is valid for 10 years. `--years`
chooses another validity. No address is written into the certificate.

## Certificate profiles

A profile says what a certificate may contain, for how long, and which CA
issues it. It is for people, servers and programs; the CAs themselves follow
[CA profiles](/ca/ca-profiles/). [Registration officers](ra) choose which
subscribers may use it.

The list says **ready** when a profile can issue now. Otherwise it says why:
disabled, below the crypto floor, no issuing CA, CA revoked, CA expired, no signer
holding the CA's key (or none for 30 minutes), or too few officers attached; a CA reason may concern one of
its hierarchies only. A request is refused while the CA for its kind of key is
revoked or expired, or no signer holds that CA's key. The CAs' page also lists
the subscribers' revocation requests that no active officer can decide on:
attach one to their profile.

1. Open [Certificate profiles](/ca/profiles/), then **Create a profile**.
2. Choose a template: TLS server, TLS client, e-mail (S/MIME) or code signing.
   It fills the form in, and you can change everything.
3. Choose the issuing CA. There is one per hierarchy: the post-quantum CA
   certifies ML-DSA keys, the classical CA all the others. A root cannot be
   chosen, since it only certifies CAs.
4. For each field of the subject and each kind of alternative name, say whether
   it is not allowed, optional or required. A subject field can also have a
   fixed value, such as your organisation's name.
5. Under **Domains**, list the domains that DNS names, e-mail addresses and the
   hosts of URIs must belong to. An empty list accepts any domain. Under
   **Networks**, list the networks that IP addresses must belong to, such as
   `192.0.2.0/24`, also when written in a URI. An empty list accepts any
   address. URIs may be `http`, `https`, `spiffe` or `urn` ones, without a user
   name. A URI's host is held to the domains, or to the networks when it is an
   address; a profile with domains but no networks refuses addresses there.
   URNs have no host, so the domains do not limit them.

Certificates are valid for at most 1825 days (five years).

### Versions

Each change makes a new version, and earlier versions are kept as they were.
The page of a profile lists them, with their date and author. From an earlier
version, **Start a new version from this one** brings its content back.

If someone else changes the profile while you are editing it, your change is
refused instead of overwriting theirs.

A profile cannot be deleted. **Disable** it, and nothing can be issued under it
any more.

### Who approves requests

Under **Who approves requests**, the page of a profile says which registration
officers decide, and how many of them must approve each request: one by
default. An officer only sees the requests of the profiles they are attached
to. A new profile has no officer of its own, and nobody can request a
certificate under it until you attach one.

[Registration officers](/ca/officers/) lists every officer with their profiles,
and lets you attach one to every profile, later ones included.

- Each approval comes from a different officer, and never from the requester when
  several are needed.
- A profile cannot need more approvals than it has active officers. A change that
  would break this is refused.
- Requests already filed keep the officers and the number of approvals they had.
  To stop an officer at once, an administrator disables the account or removes
  its role.
- These settings are not part of the profile's versions. The audit log records
  each change, before and after, as `profile.approval`,
  `officer.every-profile.allow` or `officer.every-profile.withdraw`.

### Officers approving their own requests

Normally an officer cannot approve their own request. A CA administrator may
allow it for a profile, with the box **An officer may approve their own request
under this profile** under **Who approves requests** on the profile's page, for
example when it has only one officer. The profile's officers see it on their
[Subscribers](ra) page but do not change it. It is not part of the profile's
versions, and it is only possible when one approval is enough: a profile that
allows it cannot ask for more until the box is unticked. Nobody else then checks
these requests, so the profile's page shows a yellow warning. The audit log
records `profile.self-approval.allow` or `profile.self-approval.withdraw`.

It counts only while an administrator allows self-approval, in the
[settings](admin): it is off when AINECA is installed. Off, no officer approves
their own request, whatever the profile allows, and the profile's page says so.
Versions saved before this setting left the profile's versions keep their old
value in their stored content, as history only.

### Keys below the crypto floor

By default a profile only accepts strong keys: elliptic curve P-384 or larger,
RSA 3072 bits or larger, or ML-DSA. Some clients cannot make such keys. For
them, a profile can make an exception for EC P-256 or RSA 2048 keys, and for
nothing weaker. An RSA key's public exponent must lie between 65537 and
2^256 − 1, with or without an exception.

The exception needs a reason. The profile is then shown in red, and the
[audit log](/admin/audit/) records the exception as `profile.legacy.allow`,
with your name and the reason. It records `profile.legacy.withdraw` when you
remove it. The keys of AINECA itself never have an exception.

Opening or widening an exception takes two CA administrators. When you save a
profile that allows a key type below the floor that it did not, nothing is saved
yet: it is proposed, and a second CA administrator approves it on the profile's
page or under **Second approvals**; the new version is made then. The same goes
for enabling a profile that has an exception, a new one included: such a profile
is created disabled. Only the one who proposed may withdraw it; any other change
to the profile, disabling it included, ends the proposal, and so does disabling
or resetting the proposer's account, or taking its role away. Narrowing or
closing an exception, or disabling the profile, takes one CA administrator.

The second CA administrator must have held the role before the proposal, given
by another account than the proposer's; their account must not have been opened
or last reset by the proposer, nor reset since the proposal. The proposal shows each
setting that changes, before and after. Check it with its author by other means
than AINECA before approving it. The signer signs a certificate for
a key below the floor only when the audit log holds both steps, by two different
accounts, for the version in force or an earlier one that later versions only
narrowed, and the profile was not enabled again since. After the upgrade that
brought this rule, an exception already in place waits for its second approval:
its profile's page offers **Propose this exception** (on the API,
`POST /api/v1/profiles/<name>/exception`). Until a second CA administrator
approves it, the profile issues no certificate for a key below the floor: plan
both steps right after the upgrade.

## Key stores

Private keys live in key stores, which only the signer service opens. The web
pages never see a key. Each store has its own signer service,
`aineca-signer@<name>`, with its own settings file,
`/etc/aineca-signer/<name>.toml` (owner root, group `aineca-signer`, mode
0640); the signers never read `/etc/aineca/aineca.toml`. That file holds the
store's table, and the settings the signer shares with the web pages:
`public_url`, `validation_url`, the database and Valkey, `ocsp_keystore`,
`audit_keystore`, `audit_key_id`, the `audit_syslog` settings and
`demo_mode`. Keep them as in `aineca.toml`: the package says so when they
differ. An example is in `/usr/share/doc/aineca/examples/signer.toml`. The
tables:

```toml
[keystores.issuing]
backend = "software"            # keys encrypted with a passphrase

[keystores.issuing-hsm]
backend = "pkcs11"              # keys in a hardware security module
module = "/usr/lib/softhsm/libsofthsm2.so"
token_label = "aineca-issuing"
```

A software store lives in `/var/lib/aineca-signer/<name>` unless
`directory` says otherwise. Its passphrase needs at least 16 characters.
ML-DSA keys go in software stores: hardware modules do not offer ML-DSA yet.

The signer services, `aineca-signer@<name>`, read the stores but cannot
change or delete them: only the key ceremonies write to a store. Each service
writes only its own state, in `/var/lib/aineca-signer-state/<name>`. The
signer services also leave no core file (memory image), and the system
refuses them the system calls that ordinary services do not need.

### Starting the signer without a person present

The signer service, `aineca-signer@<name>`, reads the store's passphrase or
PIN from a credential encrypted by systemd. The credential is tied to the
machine (and to its TPM when there is one), so the secret is never stored in
clear. Create the credential as root:

```sh
systemd-ask-password "Passphrase:" \
  | systemd-creds encrypt --name=keystore-secret - /etc/aineca/credentials/issuing.cred
systemctl enable --now aineca-signer@issuing
```

Without this credential, or with a damaged store, the service refuses to
start.

## Key ceremonies

Run the ceremonies as root, for example `sudo aineca-signer …`: the command
switches to the signer user, `aineca-signer`, so the files it reads or writes
must be within that user's reach. Each step prints values to write in the ceremony record (key identifiers and SHA-256
fingerprints) and records them in the [audit log](/admin/audit/). If no
credential is available, the command asks for the passphrase.

Each step is recorded twice: as *requested* before anything is done, then with
its result. If the request cannot be recorded, for example because the database
refuses the signer, the command stops and nothing is done.

On an offline root machine, give each root key store its file,
`/etc/aineca-signer/<store>.toml`, which declares only that store. With no database there, give `--audit-log FILE` before the
command, for example
`aineca-signer --audit-log /var/lib/aineca-signer/key-events.jsonl init-store root-p384`.
Each step is then added to that chained file, which you import into the
audit log afterwards.

Work in a directory that `aineca-signer` can write, and give full paths: a
file in your own home directory or in root's is out of its reach. The steps
below use this one, made once on each machine:

```sh
sudo install -d -o aineca-signer -g aineca-signer -m 0700 /var/lib/aineca-signer/ceremony
C=/var/lib/aineca-signer/ceremony
```

Only `aineca-signer` and root can open it: copy files in and out with `sudo`,
for example `sudo install -o aineca-signer -m 0600 issuing-v1.json $C/` and
`sudo cp $C/root-p384.pem /media/usb/`.

1. Create the store and the key, on the offline root machine (with
   `--audit-log`, left out here):

   ```sh
   sudo aineca-signer init-store root-p384
   sudo aineca-signer generate-key root-p384 root-p384-2026 ec-p384
   sudo aineca-signer create-root root-p384 root-p384-2026 \
     --subject "CN=Example Root P-384,O=Example,C=FR" --years 25 --out $C/root-p384.pem
   ```

2. Back online, import `root-p384.pem` first, as explained under
   **Authorities** above. Its page then shows, under **Addresses in
   certificates**, the addresses of its CRL and of its certificate: put them
   in the profile of the subordinate CA (see **CA profiles**), and copy the
   profile's file to `$C` on both machines.

3. Create the subordinate CA's key and request on the online signer:

   ```sh
   sudo aineca-signer generate-key issuing issuing-p384 ec-p384
   sudo aineca-signer create-request issuing issuing-p384 \
     --subject "CN=Example Issuing CA P-384,O=Example,C=FR" \
     --profile $C/issuing-v1.json --profile-sha256 <profile sha256> --out $C/issuing-p384.csr
   ```

   Write down the printed `request sha256`.

4. Carry the request to the root machine and sign it there. Give the
   fingerprint you wrote down: if the request was swapped on the way, the
   signature is refused.

   ```sh
   sudo aineca-signer sign-subordinate root-p384 root-p384-2026 \
     --issuer $C/root-p384.pem --request $C/issuing-p384.csr \
     --request-sha256 <request sha256> --profile $C/issuing-v1.json \
     --profile-sha256 <profile sha256> --out $C/issuing-p384.pem
   ```

Back online, import the root machine's key event log from
[Import a key event log](/admin/audit/import), then `issuing-p384.pem`.

Without a profile, the subordinate CA's certificate gives no address for the
root's CRL: programs cannot find out if it is revoked, and its page here says
so.

Repeat the ceremony with `ml-dsa-87` keys, in their own root store, for the
post-quantum hierarchy. `aineca-signer list-keys <store>` lists a store's keys.
`aineca-signer destroy-key <store> <key> --reason "…"` destroys a key for good,
after you type its identifier. Keys cannot be exported.

### Changing a store's passphrase

Stop the store's signer, then run `aineca-signer change-passphrase <store>`. It
reads the current passphrase where the signer reads it, or asks for it, then
asks twice for the new one, and seals every key again under it. Only once it
has succeeded, write the new passphrase where the signer reads it, then start
the signer again. If that place already holds the new one, add `--ask-current`
to type the current one. The step is recorded in the audit log, or in the key
event log on an offline machine.

If the change stops half-way, as when the machine stops, the store does not
open: run the command again with the same two passphrases to finish it. Never
delete `keystore.json.previous` meanwhile: it alone opens the keys not yet
sealed again. Backups taken before the change still need the old passphrase.

### Help and completion

`aineca-signer --help` lists the commands, and each command has a `--help`
with its options and real examples, such as `aineca-signer sign-subordinate
--help`. The help and the messages follow the locale: French with
`LANG=fr_FR.UTF-8` or `LANGUAGE=fr`, English otherwise. The field names of a
step's report (`key id`, `public key sha256`...) stay in English, as in the
audit chain, so that witnesses compare the same words.

In bash and zsh, Tab completes the commands, options, algorithms and file
names, and also the names of the key stores and of their keys when you are
root: from an ordinary account, even with `sudo`, these names are not
offered. Key names are read
without the passphrase or PIN: the labels of a software store's key files, and
the public key objects of a token.

## Publishing revocations

AINECA tells programs which certificates are revoked in two ways:

- a **CRL** (certificate revocation list) for each CA: a signed file that lists
  its revoked certificates;
- **OCSP**: a signed answer about a single certificate, for programs that ask.

Each certificate says where to find them. An administrator first sets this address
once, before the first certificates are issued: see *Address for checking
certificates* in the [administration help](/help/admin). The page of each CA shows
what is published and the addresses.

### CRL of a CA in service

There is nothing to do. The signer that holds the CA's key makes a new CRL every
day, and as soon as a certificate is revoked. Each CRL is valid for a week, which
leaves time to repair a signer that stopped. If the page of the CA says that a new
CRL is due for more than ten minutes, check the signer:
`systemctl status aineca-signer@issuing`. Once the CA has expired, the signer
makes no more CRLs for it, and its page says so.

A signer that cannot sign a CRL, certify its OCSP key or sign OCSP responses
tries again every ten minutes, and says so each time in the system journal
(`journalctl -u aineca-signer@issuing`). The audit log records the failure
(`crl.sign`, `ocsp.certify` or `ocsp.sign`, failed) once, then once a day while
it lasts for the same reason. A failure for another reason, after a success,
after the signer restarts, or after OCSP responses were signed, is recorded at
once.

A revocation, once in a CRL, stays there until the certificate has expired. The
signer writes down the last CRL it signed for each CA in its state directory,
`/var/lib/aineca-signer-state/<name>/crl-*.der`, and lists again whatever that
CRL listed, even if the database lost it: the audit entry of the new CRL
(`crl.sign`) then names these serial numbers under `restored`. Look into it: the
database was restored from an older backup, or someone changed it. Back up that
directory with the key stores. If one of these files is not a CRL of its CA, the
signer makes no more CRLs for that CA and records why; once you know why, put
back the file from the backup, or delete it.

### CRL of an offline root

A root whose key store is offline needs a CRL too: it lists the CAs that the root
revoked, usually none. Make the first one right after the root, on the offline
machine:

```sh
aineca-signer create-crl root-p384 root-p384-2026 --issuer root-p384.pem \
  --first --out root-p384-1.crl
```

Then open the page of the root and choose **Import a CRL**. The file may hold up
to 16 MiB, in PEM or DER. The sample proxy configurations allow it on that page
and on the API: a proxy of your own needs the same exception.

A running signer lists the keys it serves every five minutes, even while Valkey
is out of reach. One that has not done so for 30 minutes no longer counts: its
CAs show *no signer*, and you can import a CRL made in a ceremony for them, for
instance once a signer has been removed. Requests are still filed and approved
for 7 days; the signer takes those approved within the last 7 days up when it is
back, the older ones are for an officer to send again.

A CRL made this way is valid for 180 days (`--days`, 400 at most). Make the next one
before it ends, always from the last one, so that nothing is forgotten:

```sh
aineca-signer create-crl root-p384 root-p384-2026 --issuer root-p384.pem \
  --previous root-p384-1.crl --out root-p384-2.crl
```

### Revoking a CA

Revoke a CA if its key leaked, or if you replace it. It cannot be undone: the CA
issues nothing any more, and programs refuse every certificate it issued.

- If its issuer is offline, make the issuer's next CRL with
  `--revoke issuing-p384.pem --reason ca_compromise`, then import it on the
  issuer's page.
- If a signer serves its issuer's key, two CA administrators revoke it: one uses
  **Propose to revoke** on the page of the CA, with the reason; a second one
  approves it on the same page or under **Second approvals**, and the CA is
  revoked at once. Only the one who proposed may withdraw it; the proposal ends
  if the proposer's account is disabled or reset, or loses the role. The second
  must have held the role before the proposal, given by another account than
  the proposer's, and their account must not have been opened or last reset by
  the proposer, nor reset since: name the second CA administrator before an
  emergency. The signer lists a certificate of a CA in its CRL only when the
  audit log holds both steps, by two different accounts, for that CA or for a
  CA of the same key revoked with it.

A signer lists in its CRL only the certificates its CA issued. A CRL imported
from a ceremony revokes the CA, and lists it, only for its own issuer: if a
signer serves one of the CA's other issuers, the CA's page offers to revoke it
there too, by two CA administrators. A compromised key keeps its reason there.
The new certificate of a renewal keeps the CA's name encoded exactly as before.
AINECA keeps a CA whose key a signer holds or held: **Imported by mistake?** is
refused for it.

A CA revoked before two CA administrators were needed stays listed by every
issuer. If a signer finds no record of its revocation that it accepts, the CA's
page says so, and two CA administrators revoke it again there.

Its earlier certificates, those that an update replaced, are revoked with it. If
one was issued by another CA, that CA's next CRL lists it too once two CA
administrators revoke it. A CRL made in a
ceremony that revokes a CA for `ca_compromise` or `key_compromise` must list
every certificate of its key (repeat `--revoke`), or the import is refused.
Another CA with the same key, imported before AINECA refused that, is revoked
with it for these two reasons.

Revoking only an earlier certificate, for instance as `superseded`, leaves the
CA in service.

The CAs below a revoked one say *a CA above is revoked*, and every certificate
they issued shows *CA revoked* instead of *valid*, on the pages and in the API
(`ca_revoked`). Such a certificate no longer opens the API on the mTLS listener,
even before the proxy learns of the revocation.

A root cannot be revoked: remove it from the machines that trust it.

### Setting up OCSP

OCSP answers are signed by a key of their own, in a key store that holds nothing
else. The CAs certify this key by themselves, for 30 days at a time.

1. Give the store its settings file, `/etc/aineca-signer/ocsp.toml`, and name
   it in `/etc/aineca/aineca.toml` and in every signer's file:

   ```toml
   ocsp_keystore = "ocsp"

   [keystores.ocsp]
   backend = "software"
   ```

   `ocsp_keystore` goes above the first `[keystores.…]` table. The signers of
   the CAs need the `[keystores.ocsp]` table too: they read the OCSP keys from
   that store to certify them.

2. Create the store, and one key per hierarchy:

   ```sh
   sudo aineca-signer init-store ocsp
   sudo aineca-signer generate-key ocsp ocsp-p384-2026 ec-p384
   sudo aineca-signer generate-key ocsp ocsp-mldsa-2026 ml-dsa-65
   ```

3. Give its passphrase to systemd, then start its signer and restart the others:

   ```sh
   systemd-ask-password "Passphrase:" \
     | sudo systemd-creds encrypt --name=keystore-secret - /etc/aineca/credentials/ocsp.cred
   sudo systemctl enable --now aineca-signer@ocsp
   sudo systemctl restart aineca-web aineca-signer@issuing
   ```

Within ten minutes, the page of each CA in service shows the OCSP key. Only the
certificates issued from then on mention OCSP; the others keep the CRL.

The OCSP signer signs the answers in advance, each valid for one day, and renews
them twice a day. A revocation is signed within seconds. To replace an OCSP key,
generate another one whose label comes later in alphabetical order, such as
`ocsp-p384-2027`, then restart `aineca-signer@ocsp`. Keep the former one for a day.

The signers of the CAs read the public part of the OCSP keys directly in their
store, so they must run on the same machine as the OCSP signer.

To check a certificate as a program would:

```sh
openssl ocsp -issuer issuing-p384.pem -cert www.pem -CAfile root-p384.pem \
  -url http://pki.example.org/pki/ocsp
```

`WARNING: no nonce in response` is expected: the answers are signed in advance.

## Demo mode

With `demo_mode = true`, every page shows a red banner, and a software store
can be created without a passphrase (`init-store <name> --no-passphrase`).
Its keys are then stored in clear. Never use demo mode in production.
