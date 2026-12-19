# Public portal

The portal is the entry point for people who need a certificate. To request
one, you need an account with the subscriber role. If the portal offers
**Create an account**, use it; otherwise ask your organisation's registration
authority for an invitation link. Then follow [Your account](account).

## Making a request

A certificate certifies a key that you make on your own machine. AINECA never
sees the key: you only send it a *certificate request* (PKCS#10, also called
CSR).

With OpenSSL, for a web server named `www.example.org`:

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout www.key -out www.csr \
  -subj "/CN=www.example.org" -addext "subjectAltName=DNS:www.example.org"
```

`www.key` is your private key: keep it on the machine, readable by the service
only. `www.csr` is the request.

## Requesting a certificate

1. Open [My certificates](/my/), then **Request a certificate**.
2. Choose what the certificate is for. The page shows what the profile accepts:
   key types, subject fields, names and domains.
3. Choose the `www.csr` file, or paste its contents.
4. Add alternative names if some are missing from the request, and choose the
   validity.
5. **File the request**. If something does not fit the profile, the page says
   what, and nothing is filed. The same request sent twice while the first
   waits, as by a double click, is filed once.

Only the key, the subject and the alternative names are taken from the request.
The profile decides everything else, such as what the certificate may be used
for.

If the page of your request warns about **Lookalike letters**, a name holds letters that
look like others, often after a copy and paste: a Cyrillic "а" instead of a Latin "a",
for instance. If you did not mean it, withdraw the request, type the name again and
make a new one.

## Following a request

A registration officer approves or rejects the request. Its page shows its
state, and the reason if it is rejected. You can withdraw it until its
certificate is signed, even once it is approved.

Once the certificate is issued, download it:

- **the certificate and its chain (PEM)**: what most web servers want;
- the certificate alone, in PEM or DER.

The root is not in the chain: the machines that trust it must already have it.

## Messages on a request

While a request is open (waiting, approved, or refused by the signer), you and
the registration authority can write to each other at the bottom of its page:
a question about a name, a missing detail. Plain text only, at most 2000
characters, no attachment; never write a private key or a password there.
Officers and administrators read it.

When an officer answers, AINECA tells you by e-mail if your address is
confirmed. The e-mail holds a link to the request and never the message: sign
in to read it. You can write 20 messages on a request, and 50 a day.

Once the request is issued, rejected or withdrawn, its messages can still be
read, and are deleted 30 days later.

## Trusting the certificates

[Authorities](/authorities/) draws the certification trees: each root, and the
CAs it certified. Anyone can open it, without an account, and download from it:

| File | What it is for |
| --- | --- |
| Certificate of a **root** | Making a machine or a browser trust everything issued under it |
| Certificate of an **intermediate** CA | Completing a server that does not send it |
| **Chain** | The CA and all those above it, root included, in one file |

Choose PEM for most Linux and web server software, DER for Windows, Java and
appliances that ask for it. A chain in DER is a PKCS#7 file (`.p7b`).

Before you trust a root, check that its SHA-256 fingerprint is the one your
organisation gave you by another means. Remove the colons and use lower case to
compare:

```sh
openssl x509 -in root.pem -noout -fingerprint -sha256
```

On Debian, to trust a root on the whole machine:

```sh
sudo cp root.pem /usr/local/share/ca-certificates/root.crt
sudo update-ca-certificates
```

Many programs do not support post-quantum (ML-DSA) roots yet.

## If your key leaks

Stop using the certificate at once. On its page, under **Ask for a revocation**,
choose *The key leaked, or may have leaked*: a registration officer then revokes
the certificate. Make a new key for the next one: AINECA refuses the old one.

You can also ask for a revocation when you no longer use a certificate. If the
officer refuses, the page says why. A revocation is for good. If no officer can
decide at the moment, the page says so, and the CA administrators are shown your
request. If the certificate expires before a decision, a request for another
reason ends with it; for a leaked key, an officer still has to report the key,
so that no certificate is signed for it again.

## Checking a certificate

Each certificate says where to find the revocation list (CRL) of the CA that issued
it, and where to ask about it alone (OCSP), if it is set up. Most programs do so
themselves. The CRLs are also on the [Authorities](/authorities/) page. To check a
certificate by hand:

```sh
curl -O http://pki.example.org/pki/crl/<CA name>.crl
openssl verify -crl_check -CAfile root.pem -untrusted issuing.pem \
  -CRLfile <CA name>.crl www.pem
```

## Planned

- a home page written by your organisation;
- seeing, exporting and correcting the personal data AINECA holds about you.
