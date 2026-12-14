# ADR 0011: API framework (AD-11)

- Status: Proposed (applied from phase 0, as the phase 0 brief requires)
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

## Runtime dependencies

- **flask-smorest**: request and response schemas, OpenAPI generation (brings
  marshmallow, webargs and apispec).
