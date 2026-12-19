# ADR 0014: Packaging on Debian (AD-14)

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review)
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
- Each signer reads its own settings, `/etc/aineca-signer/<store>.toml`
  (decided on 2026-12-18): what it needs and the store's table, never
  `/etc/aineca/aineca.toml`, so it never reads the secret key or the mail
  password. `aineca-signer` is no longer in the `aineca` group; the package
  writes these files from `aineca.toml` on upgrade and says when a shared
  setting differs.
- Hardened systemd units: `aineca-web` (gunicorn), `aineca-mtls`,
  `aineca-worker`, the template `aineca-signer@<store>` and the
  `aineca-audit-checkpoint` timer and service. They are not enabled automatically, because
  the database must be configured first.
- Every unit leaves no core file, filters system calls (`@system-service`
  without `@privileged`) and refuses memory both writable and executable
  (2026-12-18). The signer services read the key stores without writing to
  them; each `aineca-signer@<store>` writes its state only in
  `/var/lib/aineca-signer-state/<store>`. The signers still
  share the `aineca-signer` account and PostgreSQL role: one account and one
  role per store is for phase 2 (decided on 2026-12-18).
- Upgrades (2026-12-18): `postinst` builds each version's environment beside
  the one in use, in `/opt/aineca/venv-<random>`, runs its own steps with it,
  and moves the link `/opt/aineca/venv` only before restarting the services; a
  build that fails leaves the one in use. Earlier environments go at the next
  upgrade, unless a process still runs from one. When `aineca-manage db
  status` says that migrations wait (3) or that the database comes from a
  later version (4), the services are stopped before the link moves rather
  than restarted, and the package prints what to run. It notes what it stopped
  in `/run/aineca-package` (root's alone, gone at a reboot), and starts them
  at its next configuration with the schema right, unless someone started some
  of them since. The web tier, the mTLS listener, the worker, the audit
  checkpoint and the signers also refuse to start on another schema, unless
  the database is out of reach (5 seconds); a signer checks before it opens
  its keys. For that the signer's role may read `alembic_version` (decided on
  2026-12-18), and nothing more.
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
