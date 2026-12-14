# ADR 0008: Frontend approach (AD-8)

- Status: Accepted (decided by Max on 2026-12-13)
- Date: 2026-12-13

## Context

AINECA's user interface must be accessible (WCAG 2.2 AA), translated, work
under a strict Content Security Policy, and keep the dependency tree small
enough to audit (CRA).

## Options

1. Server-rendered Jinja with htmx.
2. A single-page application (Vue or React) over the API.

## Decision

Jinja plus htmx, with a strict CSP using nonces and no inline scripts. The
profile editor's live preview (phase 2) uses htmx partials rendered by the
server.

## Consequences

- No JavaScript build chain: htmx is one vendored file, checked against the
  npm registry's integrity hash and listed in the SBOM.
- No inline scripts or styles anywhere; every script tag carries the request's
  nonce (`'strict-dynamic'`), tested in the unit tests. htmx is configured
  without eval, script tags or injected styles.
- The theme is sober and institutional: light and dark themes from CSS custom
  properties, following the system setting with a manual toggle, system font
  stack, a logo slot reading a configurable file.
- Security headers (CSP, HSTS, framing, referrer and permissions policies) are
  written in `aineca/security.py` (about 60 lines) rather than through a
  separate extension, so they are easy to audit and to test.
- An SPA would bring an npm tree of hundreds of packages, against the CRA and
  minimal-dependency goals.

## Runtime dependencies

- **Flask**: the web framework (with Werkzeug, Jinja2, MarkupSafe,
  itsdangerous, click, blinker).
- **Flask-WTF**: CSRF protection on every form now, and form validation from
  phase 1 (brings WTForms).
- **markdown-it-py**: CommonMark rendering of the user help and, from phase 1,
  the portal home page, with raw HTML disabled.
- **nh3**: allow-list HTML sanitiser (Rust ammonia) applied after rendering, as
  a second layer.
- **htmx 2.0.11** (vendored file, 0BSD): partial updates and polling.
