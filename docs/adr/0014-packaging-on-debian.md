# ADR 0014: Packaging on Debian (AD-14)

- Status: Proposed (applied from phase 0, as the phase 0 brief requires)
- Date: 2026-12-13

## Context

Debian 13 ships python3-cryptography 43.0.0, which has no ML-DSA (ADR 0001).

## Decision

AINECA installs into its own virtual environment from pinned, hash-checked
wheels, shipped as a .deb with systemd units. Debian's own packages are used
for PostgreSQL, Valkey or Redis, SoftHSM and the web server.

## Consequences

- `packaging/debian/build.sh` builds `aineca_<version>_amd64.deb` containing
  the AINECA wheel and every runtime dependency as a wheel. `postinst` builds
  `/opt/aineca/venv` from them offline with `pip --require-hashes`, using
  Debian's `python3.13`.
- The package depends only on `adduser`, `python3.13` and `python3.13-venv`, and
  recommends PostgreSQL, Valkey and a web server.
- `postinst` creates the `aineca` user, a separate `aineca-signer` user for the
  key stores (ADR 0006) and a random secret key readable by root and the
  `aineca` group only.
- Hardened systemd units: `aineca-web` (gunicorn), `aineca-worker` and the
  template `aineca-signer@<store>`. They are not enabled automatically, because
  the database must be configured first.
- Sample Apache, Nginx and HAProxy configurations ship under
  `/usr/share/doc/aineca/examples/`.
- Each build also produces a CycloneDX SBOM of exactly the environment that
  `postinst` creates (CRA).
- CI installs the package on a clean Debian 13 container and checks `/healthz`
  through the sample Nginx configuration.

## Runtime dependencies

- **gunicorn**: the WSGI server; worker processes plus the job queue are the
  concurrency model decided on 2026-12-13.
- **prometheus-client**: the `/metrics` endpoint, with multiprocess support
  for gunicorn workers.
