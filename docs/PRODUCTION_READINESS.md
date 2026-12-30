# Production Readiness Status

## Current release status

**Development foundation only. Not production-ready and not approved for bank,
financial institution, or customer-data deployment.**

This is a status checklist, not a claim of regulatory compliance. All production
gates below require implementation and evidence before a production release.

## Present safeguards

- Development accounts and synthetic seed records are created only when
  `ENVIRONMENT=development`.
- Non-development configurations require a JWT secret of at least 32 characters.
- `ENVIRONMENT=production` is explicitly rejected at configuration time until
  the production release gates below are complete.
- API records are organization-scoped; event deduplication includes the
  organization boundary.
- Event timestamps must be timezone-aware and event payloads are size-limited.
- Ingestion records severity, correlation ID, and synchronous processing state;
  login and event request limits are bounded but process-local.
- Ollama analysis is available only with an explicitly configured, verified
  local model and validates structured output/evidence references.
- Incident records support tenant-scoped updates, notes, timeline entries,
  linked alert/evidence validation, and transparent ordinal risk scores.
- Approval state changes use conditional database updates to prevent replayed
  or concurrent simulated execution.
- Response actions remain allowlisted and simulation-only.
- External AI fallback is disabled.

## Release blockers

- Replace SQLite development storage with managed PostgreSQL, versioned schema
  migrations, backup/restore drills, and tested disaster recovery.
- Implement enterprise identity integration, MFA, session revocation, account
  lifecycle, fine-grained policy-based authorization, and security review.
- Provision secrets using an approved secret manager; rotate signing keys and
  define token revocation and key rollover procedures.
- Implement durable event delivery, queue retry/dead-letter behavior, ingestion
  rate controls, retention, encryption, and workload monitoring.
- Complete local model selection/inference, structured output validation,
  adversarial prompt handling, evaluation, model provenance, and failure tests.
- Replace static agent role listings with permission-bound, durable, auditable
  orchestration.
- Implement policy-backed dual/four-eyes approvals and tamper-evident audit
  retention.
- Validate the full frontend/API authorization model and all tenant boundaries
  with systematic tests.
- Add production deployment hardening, observability, alerting, vulnerability
  management, incident runbooks, and independent security testing.
- Obtain deployment authorization and applicable legal/regulatory review.

No live banking integration, transaction data, or real-world defensive action
is supported by this development build.
