# ADR 0015: Internationalisation (AD-15)

- Status: Proposed (applied from phase 0, as the phase 0 brief requires)
- Date: 2026-12-13

## Decision

Flask-Babel with gettext catalogues; English source strings; French written by
a native speaker rather than machine translated; one date format for every
language; translation completeness checked in CI.

## Consequences

- Catalogues for `en` and `fr` live in `src/aineca/translations`; `.po` files
  are committed, `.mo` files are compiled at build time.
- `scripts/i18n_check.py` extracts the strings from the source and fails when
  one is missing from a catalogue or untranslated in French; it runs in CI and
  as a pre-commit hook.
- The language comes from `?lang=`, then a cookie, then `Accept-Language`.
- Dates and times are shown as `2026-12-17` and `2026-12-17 09:30:00 UTC`
  (RFC 3339 with a space, and the zone named), in English and in French alike
  (Max, 2026-12-17; confirmed after the end of phase 1 review, 2026-12-19).
  They are always in UTC, and read the same way in every language: no
  day-month order to guess. The audit chain keeps its own form,
  `2026-12-17T09:30:00.123456Z`, which is part of what its hashes cover. This
  replaces the roadmap's "locale-aware dates".
- User documentation is written in both languages under `docs/user/en` and
  `docs/user/fr`.
- Max reviews all French text.

## Runtime dependencies

- **Flask-Babel**: locale selection, gettext in Python and Jinja, locale
  formatting (brings Babel and pytz).
