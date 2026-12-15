# Public portal

The portal is the entry point for people who need a certificate. To request
one, you need an account with the subscriber role: ask your organisation's
registration authority for an invitation link, then follow
[Your account](account).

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
   what, and nothing is filed.

Only the key, the subject and the alternative names are taken from the request.
The profile decides everything else, such as what the certificate may be used
for.

## Following a request

A registration officer approves or rejects the request. Its page shows its
state, and the reason if it is rejected. You can withdraw it until it is
approved.

Once the certificate is issued, download it:

- **the certificate and its chain (PEM)**: what most web servers want;
- the certificate alone, in PEM or DER.

The root is not in the chain: the machines that trust it must already have it.

## If your key leaks

Stop using the certificate and tell the registration authority at once. It
revokes the certificate. Then make a new key: AINECA refuses the old one.

## Planned

- a home page written by your organisation;
- creating your own account;
- asking for a revocation from your page;
- seeing, exporting and correcting the personal data AINECA holds about you.
