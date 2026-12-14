# Security policy

AINECA is security software: a flaw in it can compromise every certificate an
organisation relies on. We take reports seriously and handle them privately.

## Reporting a vulnerability

Email **security@aineca.org**. Please do not open a public issue, pull request
or discussion for a suspected vulnerability.

Include, as far as you can:

- the affected version or commit;
- the component (web tier, signer, VA, packaging, a protocol endpoint…);
- steps to reproduce, or a proof of concept;
- the impact you expect (for example key disclosure, unauthorised issuance,
  bypass of the cryptographic floor, audit log tampering);
- whether the issue is already public or known to others.

Reports in English or French are welcome.

## What happens next

| Step | Target |
| --- | --- |
| Acknowledgement of your report | 3 working days |
| First assessment and severity (CVSS v4) | 10 working days |
| Fix or mitigation for critical and high issues | 30 days |
| Coordinated public disclosure | 90 days after the report at the latest, earlier once a fix is released |

We keep you informed at each step, agree the disclosure date with you, and credit
you in the advisory unless you prefer to stay anonymous. If a deadline cannot be
met, we tell you why and propose a new date.

Advisories are published in the repository's security advisories and in the
release notes, with a CVE identifier where one applies. This process is the
coordinated vulnerability disclosure policy that the EU Cyber Resilience Act
expects of a manufacturer.

## Supported versions

AINECA has not had a release yet. Until version 1.0, only the latest release and
the `main` branch receive security fixes.

## Scope

In scope: the code in this repository, the Debian package it builds, and the
sample deployment configurations in `deploy/`.

Out of scope: vulnerabilities in third-party dependencies that are not
exploitable through AINECA (please report those upstream; we track them through
`pip-audit` and the SBOM published with each build), and issues that need a
compromised host or administrator account to begin with.

## Safe harbour

We will not pursue legal action against anyone who reports a vulnerability in
good faith under this policy, avoids privacy violations and service disruption,
and gives us reasonable time to fix the issue before disclosing it.
