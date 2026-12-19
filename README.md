# AINECA

*Ancre Is Not EjbCA* — a web PKI written in Python and Flask, licensed under the GPLv3.

[Lire en français](README.fr.md)

AINECA aims to run an organisation's certificate authorities: a CA with a
registration authority (RA), a validation authority (VA: CRL and OCSP) and a REST
API first, then enrolment protocols (ACME, EST, SCEP) and eIDAS certificate
profiles. It is built to help operators meet eIDAS, GDPR, NIS2 and CRA
obligations; it does not claim any certification itself.

## Status

**End of phase 1 (minimum viable product), under review.** AINECA runs root and
subordinate CAs whose keys stay in a separate signer, in software key stores or
PKCS#11 tokens; it issues end-entity certificates from versioned profiles after
one or more officers approve each request, and publishes revocations as CRLs and
OCSP answers, with a chained audit log. It is not yet ready for production:
enrolment protocols (ACME, EST, SCEP) and eIDAS profiles come in later phases.

## Design in brief

- Private keys never live in web workers. A dedicated signer process per key store
  does all private-key work; the web tier only queues jobs.
- Hard cryptographic floor for keys AINECA holds: EC P-384 or larger, RSA 3072 or
  larger, ML-DSA.
- Flask, flask-smorest, SQLAlchemy 2, Alembic, PostgreSQL, RQ on Valkey, Jinja and
  htmx, Flask-Babel. No npm build chain and no single-page app.
- English and French user interface, WCAG 2.2 AA accessibility.

The decisions and their reasons are in [docs/adr/](docs/adr/), and the threat model
in [docs/threat-model.md](docs/threat-model.md).

## Development

Requirements: Python 3.13, PostgreSQL 17 and Valkey (or Redis).

```sh
python3.13 -m venv .venv
. .venv/bin/activate
pip install --require-hashes -r requirements/dev.txt
pip install --no-deps --no-build-isolation -e .
pybabel compile -d src/aineca/translations
pre-commit install

export AINECA_SECRET_KEY=dev-only-not-secret-at-least-32-bytes
export AINECA_DATABASE_URL=postgresql+psycopg://aineca@localhost/aineca
# Valkey with a password: aineca-worker refuses one that lets anyone in
export AINECA_REDIS_URL=redis://:dev-only-password@localhost:6379/0
flask --app aineca db upgrade
flask --app aineca run --debug     # web
aineca-worker                       # job worker, in another shell
```

Checks, as CI runs them:

```sh
ruff check . && ruff format --check .
mypy
pytest                              # unit tests
bandit -c pyproject.toml -r src migrations scripts
pip-audit --disable-pip --require-hashes --strict -r requirements/dev.txt
semgrep scan --error --metrics=off --config p/python --config p/flask \
  --config p/owasp-top-ten .          # own environment: requirements/semgrep.txt
gitleaks git -c .gitleaks.toml .    # https://github.com/gitleaks/gitleaks
python scripts/i18n_check.py
pytest tests/e2e tests/a11y         # Playwright: python -m playwright install chromium
```

Tests that need PostgreSQL and Valkey read `TEST_DATABASE_URL` and
`TEST_REDIS_URL`, and are skipped without them. That Valkey needs a password,
as in CI. The certificate lint tests run the
[zlint](https://github.com/zmap/zlint) program named by `TEST_ZLINT`. The
chain tests run `openssl` (3.5 or later for ML-DSA) and, for the browser,
`certutil` from Debian's `libnss3-tools`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and conventions.

## Installing on Debian 13

CI builds `aineca_<version>_amd64.deb`. It installs the application into its own
virtual environment under `/opt/aineca` from pinned, hash-checked wheels, because
Debian 13's `python3-cryptography` is too old for ML-DSA. PostgreSQL, Valkey and
the web server come from Debian. Sample reverse-proxy configurations for Apache,
Nginx and HAProxy are in [deploy/](deploy/).

```sh
# PostgreSQL first: the package creates the owner's and the signer's roles
apt install postgresql valkey-server nginx
sudo -u postgres createuser aineca
sudo -u postgres createuser aineca-owner
sudo -u postgres createdb -O aineca-owner aineca
apt install ./aineca_<version>_amd64.deb
aineca-manage db upgrade
systemctl enable --now aineca-web aineca-worker
```

Settings are in `/etc/aineca/aineca.toml`. Then put the sample Nginx
configuration from `/usr/share/doc/aineca/examples/deploy/nginx/` in front, with
your TLS certificate. AINECA is not finished: do not expose it beyond a test
network.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

Copyright © 2026 AINECA contributors. AINECA is free software: you can
redistribute it and/or modify it under the terms of the GNU General Public
License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version. See [LICENSE](LICENSE).
