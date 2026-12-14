# ADR 0020: Profile editor scope in phase 1

- Status: Accepted (agreed by Max on 2026-12-13)
- Date: 2026-12-13

## Context

A full EJBCA-style profile editor is too big for phase 1.

## Decision

Phase 1 ships templates, a form editor with validation and versioning. The
advanced mode with live preview and the diff between versions come in
phase 2.

## Consequences

- Profile versions are stored from phase 1, so the phase 2 diff has history to
  compare.
