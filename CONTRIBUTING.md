# Contributing to AINECA

Thank you for helping. AINECA is a PKI, so changes are held to a high bar for
security, accessibility and clarity. This guide explains how to work on it.

## Before you start

- Read the architecture decision records in [docs/adr/](docs/adr/) and the
  [threat model](docs/threat-model.md). A change that conflicts with an accepted
  decision needs a new ADR that supersedes it, discussed before the code.
- Report security issues privately, as described in [SECURITY.md](SECURITY.md).

## Setting up

Follow the *Development* section of the [README](README.md). Then run
`pre-commit install`: the hooks run the same checks as CI.

## Rules the code must follow

- **Keys never in web workers.** Only the signer process touches private keys.
  Web code queues signing jobs and never imports a keystore backend.
- **Cryptographic floor.** EC P-384 or larger, RSA 3072 or larger, ML-DSA. There
  is no override for keys AINECA holds.
- **Few dependencies.** A new runtime dependency needs a line in the relevant ADR
  saying why, and must be added to `pyproject.toml` and the hash-pinned lock files
  in `requirements/` (see below).
- **Secrets** come only from files or the environment. Never commit them and never
  log them.
- **Internationalisation.** Write user-facing strings in English and wrap them
  for Babel (`_()` in Python, `{{ _("…") }}` or `{% trans %}` in templates). Add the
  French translation to `src/aineca/translations/fr/LC_MESSAGES/messages.po`; CI
  fails when one is missing.
- **Accessibility.** Pages meet WCAG 2.2 AA. CI runs axe-core on them, but also
  check keyboard use and screen-reader labels yourself.
- **Frontend.** Server-rendered Jinja with htmx. No inline JavaScript or inline
  styles: the Content Security Policy forbids them.
- **Licence headers.** Every source file starts with an SPDX header:
  `SPDX-License-Identifier: GPL-3.0-or-later` in the file's comment syntax.
- **Documentation.** Public functions and classes have docstrings (ruff checks
  them). User-facing behaviour is documented in `docs/user/en` and `docs/user/fr`.
- **Markdown files** are limited to the README files, CONTRIBUTING.md, SECURITY.md,
  CLAUDE.md and real documentation under `docs/`. Do not commit notes, plans or
  reports.

## Dependencies and lock files

Direct dependencies are declared in `pyproject.toml`. The lock files in
`requirements/` pin every package with hashes and are generated with
[uv](https://docs.astral.sh/uv/):

```sh
scripts/lock.sh            # regenerate both lock files
scripts/lock.sh --upgrade  # also move to the newest allowed versions
```

Commit `pyproject.toml` and the lock files together.

## Translations

```sh
scripts/i18n_update.sh     # extract strings and update the catalogues
python scripts/i18n_check.py
```

French text is reviewed by a native speaker; machine translation is not accepted
as final.

## Commits and merge requests

- Keep commits small and focused, with an imperative subject line of at most 72
  characters (for example "Add health endpoint to the API") and a body explaining
  why when it is not obvious.
- Commit messages, trailers, tags and release notes do not credit AI tools.
- Describe the merge request with the sections of
  [docs/pull_request_template.md](docs/pull_request_template.md), which Forgejo
  fills in: what and why, Security (the checklist in CLAUDE.md, point by point),
  Deviations from the roadmap or the ADRs, and the independent review.
  Forgejo reads a single template: keep this one, and add none under
  `.forgejo/` or `.github/`.
- Give each merge request its own version with `python scripts/version.py bump`,
  so that apt sees it as an upgrade. CI fails when the version is not newer than
  `main`'s: if another request was merged first, merge `main` and bump again.
- Update `docs/openapi.json` when the API changes:
  `flask --app aineca openapi write --format=json docs/openapi.json`. CI fails if
  it is out of date.
- Every merge request must pass the full pipeline: lint, types, tests with
  coverage, bandit, semgrep, gitleaks, pip-audit, translations, accessibility,
  package build and the Debian install test.
- The security scanners block the merge. A finding that is not a flaw gets an
  exception on its own line, with the reason in a comment: `# nosec B…` for
  bandit, `# nosemgrep: rule` for semgrep, an exact pattern in `.gitleaks.toml`
  for gitleaks, `--ignore-vuln` in the CI file for pip-audit. Never turn a rule
  off for a whole file, folder or project.

## Licence

By contributing you agree that your contributions are licensed under the GNU
General Public License, version 3 or later.
