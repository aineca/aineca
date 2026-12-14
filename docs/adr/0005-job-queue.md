# ADR 0005: Job queue (AD-5)

- Status: Accepted (decided by Max on 2026-12-13)
- Date: 2026-12-13

## Context

Signing, CRL generation, notifications and retention purges must not block web
workers, and slow HSMs (a few signatures per second) must queue work and show
progress rather than time out.

## Options

1. RQ on Redis or Valkey.
2. Celery.
3. A PostgreSQL-backed queue.

## Decision

RQ on Valkey or Redis, with job state mirrored to PostgreSQL so progress and
audit survive a queue restart.

## Consequences

- RQ is small, packaged in Debian and makes progress reporting easy
  (`job.meta`). Phase 0 ships a demo job that publishes its progress, polled by
  an htmx page.
- Celery was rejected as powerful but heavy and hard to audit; a PostgreSQL
  queue would remove a service but is less common and loads the database.
- Queues use RQ's JSON serializer, never pickle: unpickling job data would let
  anyone who can write to Valkey run code in a worker. Valkey must still be
  protected (local only, or ACL and TLS) as it controls what workers run.
- The mirror of job state in PostgreSQL arrives with the first real jobs in
  phase 1.

## Runtime dependencies

- **rq**: the job queue and worker.
- **redis**: the client RQ uses; it speaks the same protocol to Valkey.
