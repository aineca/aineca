#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Extract translatable strings and merge them into the en and fr catalogues.
# Fill in the French msgstr entries afterwards, then run scripts/i18n_check.py.
set -eu
cd "$(dirname "$0")/.."
pot=$(mktemp --suffix=.pot)
trap 'rm -f "$pot"' EXIT
pybabel -q extract -F babel.cfg -k _l -k lazy_gettext --no-location --sort-output \
  --project=AINECA --copyright-holder="AINECA contributors" -o "$pot" src
for lang in en fr; do
  pybabel -q update --init-missing --no-fuzzy-matching --ignore-obsolete \
    --ignore-pot-creation-date -i "$pot" -d src/aineca/translations -l "$lang"
done
