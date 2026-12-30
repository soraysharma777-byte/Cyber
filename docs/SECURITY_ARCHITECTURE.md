# Security Architecture

## Trust boundaries and request flow

1. A caller authenticates over HTTPS at the deployment edge. FastAPI validates a
   signed short-lived bearer JWT, then loads the active user record. The current
   local development login issues access tokens; refresh and server-side token
   revocation are not implemented.
2. The backend derives organization identity from the database user record,
   validates it for every tenant-owned object, and never accepts an organization
   identifier from an event request body.
3. Event content is untrusted input. Pydantic constrains the normalized event
   envelope; the payload is bounded. Event details must not be interpreted as
   executable instructions.
4. Deterministic detection runs independently of AI. AI analysis is read-only,
   uses explicitly configured local model runtime only, and returns a validated
   report tied to supplied evidence references.
5. AI has no response credentials or response executor. A user-created
   allowlisted proposal must pass server-side role, tenant, asset authorization,
   expiry, separation-of-duties, and one-time state transition checks.
6. Current response execution is simulation-only. The response record explicitly
   says no real action occurred; verification is marked not applicable and
   rollback is marked not implemented. There are no live
   endpoint/firewall/account connectors.

## Identity, authorization, and tenant isolation

- Password hashes use bcrypt. JWT signature and expiry are checked, and the
  current active account is loaded for each protected request.
- Login failures are throttled in bounded process-local memory. This is a
  development safeguard only; it does not coordinate multiple API workers.
- `admin`, `analyst`, `approver`, and `responder` are currently the implemented
  role strings. They are not yet a full policy/permission administration system.
- Tenant IDs on assets, events, alerts, incidents, proposals and audit rows are
  checked by backend query or object validation. Regression tests cover event
  dedupe isolation and rejecting a foreign-tenant alert reference.
- Emails are globally unique in the current schema. User/org lifecycle and
  enterprise directory provisioning are not implemented.
- Production use needs MFA/SSO, refresh and revocation strategy, managed signing
  keys/rotation, persistent login throttling, comprehensive authorization tests,
  and independent security review.

## AI, telemetry, and data handling

- No external AI provider fallback exists. The configured Ollama URL is
  operator-supplied; the runtime is not used unless its configured model is
  reported by the local model manager. Ollama analysis uses schema-constrained
  structured output and rejects evidence references not present in the request.
- Public Ollama endpoints require explicit `OLLAMA_ALLOW_REMOTE=true`
  configuration and are identified as explicitly trusted remote in status.
- Prompt and evidence strings pass through a bounded pattern-based redactor
  before model analysis. Audit records retain redaction category counts, not
  submitted values. Pattern matching is not a substitute for organization
  policy, testing, or review of the configured model endpoint's trust boundary.
- Prompts explicitly frame supplied logs as untrusted data. Structured model
  output is parsed and validated; evidence references outside the supplied
  evidence set are rejected.
- Model output is investigative assistance, not authoritative evidence,
  calibrated compromise probability, or permission to take action.
- Do not send banking/customer data or connect production telemetry until
  explicitly authorized and reviewed.
- PWA cache excludes `/api/` requests, so authenticated records are not stored
  in the static offline shell.

## Audit and operational boundaries

- User-driven asset, ingestion, incident, proposal, approval and response paths
  add audit rows. This is a database record, not tamper-evident storage.
- SQLite is local-development storage. Multi-process rate controls, durable
  queues, database migration framework, backups, retention enforcement,
  encryption/key management and production monitoring are not implemented.
- The simulation engine is not a real connector, verifier, or rollback engine.
- Do not expose the service publicly without TLS, trusted proxy configuration,
  managed secrets, deployment hardening, and security testing.

## Required production controls

Managed PostgreSQL plus migrations and restore drills; enterprise IAM/MFA;
distributed abuse controls; queue durability; secrets lifecycle; tamper-evident
audit; telemetry retention/encryption policy; tested model evaluation; explicit
approval policies; observability/on-call/runbooks; and authorization,
independent security, operational, and applicable regulatory review.
