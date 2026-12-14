# ADR 0004: Database (AD-4)

- Status: Proposed (applied from phase 0, as the phase 0 brief requires)
- Date: 2026-12-13

## Context

AINECA stores certificates, requests, profiles and their versions, users and
the audit chain. It must run on Debian 13 and on a minimal offline root.

## Options

PostgreSQL; MariaDB; SQLite.

## Decision

PostgreSQL 17 (Debian 13) through SQLAlchemy 2 and Alembic migrations. SQLite
is allowed only for the offline root instance, where volume is tiny and fewer
services is safer.

## Consequences

- Schema changes go through Alembic migrations; phase 0 ships an empty first
  revision. Migrations are shipped inside the wheel and run with
  `flask --app aineca db upgrade` (`aineca-manage db upgrade` on Debian).
- Models stay portable enough for SQLite on the offline root: no
  PostgreSQL-only types without a fallback.
- The Debian package connects over the local socket with peer authentication,
  so no database password is needed on an all-in-one host.

## Runtime dependencies

- **SQLAlchemy 2**: the mainstream Python ORM and SQL toolkit, with typed models.
- **Alembic**: SQLAlchemy's migration tool (brings Mako for its templates).
- **psycopg 3 (binary)**: the maintained PostgreSQL driver; the binary wheel
  bundles libpq so the virtual environment does not depend on the host's
  build tools.
