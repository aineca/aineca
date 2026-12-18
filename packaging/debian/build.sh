#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build aineca_<version>_amd64.deb and its CycloneDX SBOM into packaging/out/.
#
# Run from a checkout with the development environment active (it needs
# Babel, hatchling and pip). Runtime wheels are downloaded for CPython 3.13
# on x86_64 and checked against the hashes in requirements/runtime.txt; the
# package builds its virtual environment from them at installation, offline.
set -eu
umask 022

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/packaging/debian"
OUT="$ROOT/packaging/out"
STAGE="$OUT/stage"

cd "$ROOT"
PY_VERSION=$(python -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])')
# PEP 440 pre-release markers sort before the release in Debian with "~".
DEB_VERSION=$(printf '%s' "$PY_VERSION" | sed -E 's/\.?(dev|a|b|rc)([0-9]+)/~\1\2/')

rm -rf "$OUT"
mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/share/aineca/wheels"

# 1. Compiled catalogues, then the AINECA wheel.
pybabel -q compile -d src/aineca/translations
python -m pip wheel --quiet --no-deps --no-build-isolation -w "$OUT/dist" .
WHEEL=$(find "$OUT/dist" -name 'aineca-*.whl')
cp "$WHEEL" "$STAGE/usr/share/aineca/wheels/"

# 2. Runtime dependencies as binary wheels, verified against the lock file.
python -m pip download --quiet --disable-pip-version-check --require-hashes \
    --only-binary=:all: --python-version 3.13 \
    --platform manylinux_2_28_x86_64 --platform manylinux_2_17_x86_64 \
    --platform manylinux2014_x86_64 \
    --implementation cp --abi cp313 --abi abi3 --abi none \
    -r requirements/runtime.txt -d "$STAGE/usr/share/aineca/wheels"

# 3. The install requirements: the lock file plus the AINECA wheel's hash.
{
    grep -v '^#' requirements/runtime.txt
    printf 'aineca==%s --hash=sha256:%s\n' "$PY_VERSION" \
        "$(sha256sum "$WHEEL" | cut -d' ' -f1)"
} > "$STAGE/usr/share/aineca/requirements.txt"

# 4. Configuration, systemd units, wrapper, documentation.
install -D -m 0640 "$HERE/aineca.toml" "$STAGE/etc/aineca/aineca.toml"
install -D -m 0644 "$HERE/default" "$STAGE/etc/default/aineca"
install -D -m 0755 "$HERE/aineca-manage" "$STAGE/usr/bin/aineca-manage"
install -D -m 0755 "$HERE/aineca-signer" "$STAGE/usr/bin/aineca-signer"
# Shell completion, generated from the commands' parsers.
python -m aineca.completion "$STAGE/usr/share" >/dev/null
for unit in "$HERE"/systemd/*.service "$HERE"/systemd/*.timer; do
    install -D -m 0644 "$unit" "$STAGE/usr/lib/systemd/system/$(basename "$unit")"
done
install -D -m 0644 "$HERE/copyright" "$STAGE/usr/share/doc/aineca/copyright"
install -D -m 0644 README.md "$STAGE/usr/share/doc/aineca/README.md"
install -D -m 0644 SECURITY.md "$STAGE/usr/share/doc/aineca/SECURITY.md"
for sample in deploy/*/*; do
    install -D -m 0644 "$sample" "$STAGE/usr/share/doc/aineca/examples/$sample"
done
install -D -m 0644 "$HERE/signer.toml" "$STAGE/usr/share/doc/aineca/examples/signer.toml"

# 5. Control files.
for script in postinst prerm postrm; do
    install -m 0755 "$HERE/$script" "$STAGE/DEBIAN/$script"
done
printf '/etc/aineca/aineca.toml\n/etc/default/aineca\n' > "$STAGE/DEBIAN/conffiles"
SIZE=$(du -sk --exclude=DEBIAN "$STAGE" | cut -f1)
sed -e "s/@VERSION@/$DEB_VERSION/" -e "s/@SIZE@/$SIZE/" "$HERE/control.in" \
    > "$STAGE/DEBIAN/control"
(cd "$STAGE" && find . -type f ! -path './DEBIAN/*' -printf '%P\0' \
    | sort -z | xargs -0 md5sum > DEBIAN/md5sums)

DEB="$OUT/aineca_${DEB_VERSION}_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$DEB" >/dev/null

# 6. SBOM of exactly what postinst installs: build the same environment.
python -m venv "$OUT/sbom-venv"
"$OUT/sbom-venv/bin/python" -m pip install --quiet --no-index --no-cache-dir \
    --disable-pip-version-check --find-links "$STAGE/usr/share/aineca/wheels" \
    --only-binary=:all: --require-hashes -r "$STAGE/usr/share/aineca/requirements.txt"
python scripts/sbom.py "$OUT/sbom-venv/bin/python" \
    "$OUT/aineca_${DEB_VERSION}_amd64.cdx.json" >/dev/null

rm -rf "$STAGE" "$OUT/sbom-venv"
echo "$DEB"
