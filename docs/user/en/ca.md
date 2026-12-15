# Certification authority

CA administrators manage the certification authorities themselves.

AINECA runs two hierarchies side by side: a classical one (elliptic curve
P-384) that every client accepts today, and a post-quantum one (ML-DSA-87).
A CA never certifies a key of the other hierarchy.

AINECA only accepts strong keys for its CAs: elliptic curve P-384 or larger,
RSA 3072 bits or larger, or ML-DSA (post-quantum).

Planned features:

- managing CAs from this page; until then, the key ceremonies below run on
  the command line;
- certificate profiles: templates, a form editor with validation, and versions;
- key ceremonies with key custodians.

## Key stores

Private keys live in key stores, which only the signer service opens. The web
pages never see a key. Each store is declared in `/etc/aineca/aineca.toml`:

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

On an offline root machine, use a configuration file that only declares the
root key stores. With no database there, give `--audit-log FILE` before the
command, for example
`aineca-signer --audit-log /var/lib/aineca-signer/key-events.jsonl init-store root-p384`.
Each step is then added to that chained file, which you import into the
audit log afterwards.

1. Create the store and the key, on the offline root machine (with
   `--audit-log`, left out here):

   ```sh
   aineca-signer init-store root-p384
   aineca-signer generate-key root-p384 root-p384-2026 ec-p384
   aineca-signer create-root root-p384 root-p384-2026 \
     --subject "CN=Example Root P-384,O=Example,C=FR" --years 25 --out root-p384.pem
   ```

2. Create the subordinate CA's key and request on the online signer:

   ```sh
   aineca-signer generate-key issuing issuing-p384 ec-p384
   aineca-signer create-request issuing issuing-p384 \
     --subject "CN=Example Issuing CA P-384,O=Example,C=FR" --out issuing-p384.csr
   ```

   Write down the printed `request sha256`.

3. Carry the request to the root machine and sign it there. Give the
   fingerprint you wrote down: if the request was swapped on the way, the
   signature is refused.

   ```sh
   aineca-signer sign-subordinate root-p384 root-p384-2026 \
     --issuer root-p384.pem --request issuing-p384.csr \
     --request-sha256 <fingerprint> --years 10 --out issuing-p384.pem
   ```

Back online, import the root machine's key event log from
[Import a key event log](/admin/audit/import).

Repeat the ceremony with `ml-dsa-87` keys, in their own root store, for the
post-quantum hierarchy. `aineca-signer list-keys <store>` lists a store's keys.
`aineca-signer destroy-key <store> <key> --reason "…"` destroys a key for good,
after you type its identifier. Keys cannot be exported.

### Help and completion

`aineca-signer --help` lists the commands, and each command has a `--help`
with its options and real examples, such as `aineca-signer sign-subordinate
--help`. The help follows the locale: French with `LANG=fr_FR.UTF-8` or
`LANGUAGE=fr`, English otherwise.

In bash and zsh, Tab completes the commands, options, algorithms and file
names, and also the names of the key stores and of their keys when you are
root: from an ordinary account, even with `sudo`, these names are not
offered. Key names are read
without the passphrase or PIN: the labels of a software store's key files, and
the public key objects of a token.

## Demo mode

With `demo_mode = true`, every page shows a red banner, and a software store
can be created without a passphrase (`init-store <name> --no-passphrase`).
Its keys are then stored in clear. Never use demo mode in production.
