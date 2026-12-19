# ADR 0011: API framework (AD-11)

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review); amended:
  AINECA's own API reference page instead of Swagger UI
- Date: 2026-12-13

## Decision

flask-smorest with marshmallow schemas: it generates the OpenAPI spec from the
code, and the spec is exported and diffed in CI.

## Consequences

- Phase 0 has one endpoint, `GET /api/v1/health`, reporting the database and
  queue state (503 when either is down). `/healthz` stays a dependency-free
  liveness probe.
- The OpenAPI 3.1 spec is served at `/api/openapi.json`, exported with
  `flask --app aineca openapi write --format=json docs/openapi.json`, committed,
  checked by a unit test and by CI, and published as a build artefact.
- Swagger UI is not served yet: its usual CDN assets would break the CSP. It
  will be added from vendored files when the API grows.

## Amendment (2026-12-19)

Swagger UI is not added. The API reference is AINECA's own page, `/api/`,
rendered by the server from the same OpenAPI spec: it needs no JavaScript
library, keeps the strict CSP and meets WCAG 2.2 AA like the other pages. Its
own text is translated; the descriptions taken from the spec stay in English,
marked as such. Most calls can be tried from it with a small script of
AINECA's own; calls that upload a file cannot.

## Runtime dependencies

- **flask-smorest**: request and response schemas, OpenAPI generation (brings
  marshmallow, webargs and apispec).
