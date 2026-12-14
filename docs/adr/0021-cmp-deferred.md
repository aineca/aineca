# ADR 0021: CMP deferred

- Status: Accepted (decided by Max on 2026-12-13)
- Date: 2026-12-13

## Context

Full CMP (RFC 4210 and its update RFC 9480) is very large; most devices use
the Lightweight CMP Profile (RFC 9483). CMP is used mainly in telecom, rail and
industrial OT rather than IT.

## Decision

CMP is deferred until a user asks for it. If it comes back, the Lightweight CMP
Profile is the starting point.

## Consequences

- The protocols in scope are ACME and EST (phase 3) and SCEP behind a feature
  flag (phase 4).
