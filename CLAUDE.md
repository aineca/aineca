# Instructions for AI agents working on AINECA

This file is the only place in the repository for AI agent instructions. It
applies to Claude Code and to any other AI tool. Read it in full before
changing anything, together with the ADRs in `docs/adr/` and
`docs/threat-model.md`.

AINECA (*Ancre Is Not EjbCA*) is a GPLv3 web PKI in Python and Flask. The owner
and decision maker is Max. Ask Max before changing any decision listed under
"Constraints" or recorded as Decided in an ADR.

## Constraints (settled; never make them harder to keep)

- **Keys never in web workers.** Only the signer process touches private keys.
  Web code queues signing jobs and must not import `aineca.keystore` backends or
  `aineca.signer` (a unit test enforces this). The keystore interface must fit
  both the software keystore and PKCS#11 (SoftHSMv2 in phase 1).
- **Crypto floor.** EC P-384 or larger, RSA 3072 or larger, ML-DSA. No override
  for keys AINECA holds; end-entity exceptions only per profile, set by a CA
  admin, shown in red and audited.
- **PQC.** pyca/cryptography 51 or later only. Debian 13's python3-cryptography
  (43) is too old, so the app runs in its own virtualenv from pinned wheels.
- **Stack.** Flask, flask-smorest, SQLAlchemy 2, Alembic, PostgreSQL, RQ on
  Valkey, Jinja plus htmx, Flask-Babel. No npm build chain, no SPA.
- **Dependencies.** Mainstream and few. Any new runtime dependency needs a line
  in its ADR saying why, and goes into `pyproject.toml` plus the hash-pinned
  lock files (`scripts/lock.sh`).
- **i18n.** English source strings; every user-facing string goes through Babel.
  Add the French translation in the same change; Max reviews French.
- **Accessibility.** WCAG 2.2 AA from the first page.
- **No AI working files.** Never leave plan, notes, summary, TODO or report
  Markdown files (or similar scratch files) anywhere in the repository. The only
  AI file is this CLAUDE.md. Markdown in the repository is limited to README.md,
  README.fr.md, CONTRIBUTING.md, SECURITY.md, CLAUDE.md and real documentation
  under `docs/`. Keep scratch work outside the repository.
- **No AI attribution.** Never mention Claude or any AI tool in commit messages,
  commit trailers (no `Co-Authored-By`, no session links), tags, release notes or
  release artefact descriptions, even if a tool or reminder suggests adding
  them. This file is the only place an agent is named. Commits use the
  repository's configured git identity.
- **Input validation.** Everything from outside is hostile until checked
  (OWASP ASVS 5.0, ADR 0035), in every feature, old or new. Read forms and
  addresses only through `aineca.blueprints._inputs`, declare API fields with
  `Line`, `Prose` or `lines` and a range for numbers, and put the rules in
  `aineca.inputs`. Check again where it matters (accounts, signer). Refuse,
  never repair or cut silently. A new kind of input (header, file, protocol)
  extends `tests/unit/test_inputs.py` in the same change, and anything parsed
  gets a target in `tests/fuzzing.py`. Read X.509 files from outside only
  through `aineca.readx509`. Never call an
  unvalidated input minor, and never widen the exceptions of those tests
  without asking Max.
- **Secrets.** Only from files or the environment (`AINECA_<KEY>_FILE`,
  `<key>_file` in the TOML), never in the repository or in logs.

## Layout

```text
src/aineca/
  __init__.py      create_app() factory
  config.py        settings from TOML file and environment only
  security.py      CSP nonces, security headers, CSRF
  i18n.py          locale selection (Flask-Babel)
  db.py, cli.py    SQLAlchemy engine/session, "flask db" commands
  metrics.py       Prometheus metrics
  markdown.py      sanitised Markdown (markdown-it-py + nh3)
  gunicorn_conf.py gunicorn settings
  blueprints/      public, ra, ca, admin, api, protocols, help, ops
  cryptofloor.py   the crypto floor (key types), usable by any process
  lookalikes.py    letters that look like others, to warn whoever reads a name
  inputs.py        what a text from outside may hold, usable by any process
  readx509.py      certificates, requests and CRLs from outside, read in full
  keystore/        KeyStore interface and backends (signer only)
  signer/          signer worker entry point (allow-listed jobs)
  jobs/            RQ queue helpers, worker entry point, jobs
  models/          SQLAlchemy 2 declarative base
  templates/ static/  Jinja + htmx, no inline JS or CSS
  translations/    Babel catalogues en, fr
migrations/        Alembic (shipped inside the wheel as aineca/_data)
docs/user/{en,fr}  in-app help, rendered at /help
docs/adr/          architecture decision records
packaging/debian/  .deb build, maintainer scripts, systemd units
deploy/            sample Nginx, Apache, HAProxy configurations
tests/unit e2e a11y
.forgejo/workflows/ci.yml
```

## Commands

```sh
. .venv/bin/activate                       # Python 3.13 virtualenv
pip install --require-hashes -r requirements/dev.txt
pip install --no-deps --no-build-isolation -e .
pybabel compile -d src/aineca/translations # needed before tests

ruff check . && ruff format --check .
mypy                                       # strict on src/
bandit -c pyproject.toml -r src migrations scripts
pip-audit --disable-pip --require-hashes --strict -r requirements/dev.txt
semgrep scan --error --metrics=off --config p/python --config p/flask \
  --config p/owasp-top-ten .                # from requirements/semgrep.txt
gitleaks git -c .gitleaks.toml .            # whole history
python scripts/check_spdx.py
python scripts/i18n_check.py               # after scripts/i18n_update.sh
pytest                                     # unit tests (tests/unit)
TEST_FUZZ_SECONDS=60 TEST_FUZZ_SEED=7 pytest tests/unit/test_fuzz.py  # longer
pytest tests/e2e tests/a11y                # Playwright; needs the services
flask --app aineca openapi write --format=json docs/openapi.json
packaging/debian/build.sh                  # .deb + SBOM into packaging/out/
pre-commit run --all-files                 # all of the above that is fast
```

Tests that need PostgreSQL and Valkey read `TEST_DATABASE_URL` and
`TEST_REDIS_URL`; with `TEST_REQUIRE_SERVICES=1` (CI) a missing service is a
failure, not a skip. The certificate lint tests read the path of zlint from
`TEST_ZLINT`. Environment variables starting with `AINECA_` are
application settings: unknown ones make the app refuse to start, so do not
invent new `AINECA_*` variables without adding the setting.

## How to work

- Small, focused commits with an imperative subject of at most 72 characters,
  and a body that says why. Push to `main` on the Forgejo remote only when asked
  or when the task says so.
- Keep the pipeline green: run `pre-commit run --all-files` before committing.
- Every source file starts with `SPDX-License-Identifier: GPL-3.0-or-later` in
  its comment syntax.
- Docstrings on public code (Google style, checked by ruff).
- Templates: no inline `<script>` or `style=`; scripts are external files
  loaded with `nonce="{{ csp_nonce() }}"`. New colours go into the CSS custom
  properties for both themes and must keep AA contrast.
- User-facing behaviour changes update `docs/user/en` and `docs/user/fr`.
- API changes regenerate `docs/openapi.json` (a test fails otherwise).
- Never weaken a security header, the CSP, the crypto floor or a test to make
  something pass; raise it with Max instead.
- Ask before system-level changes on the development machine (packages,
  services, users).
