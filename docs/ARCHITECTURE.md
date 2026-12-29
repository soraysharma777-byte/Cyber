# FROGÉ Sentinel Architecture

## System boundary

FROGÉ Sentinel is the authoritative security operations system for:

- organization and asset tenancy
- identity and role checks
- evidence and incident state
- response allowlisting
- approval lifecycle
- execution verification
- audit history

The local AI Agent layer receives approved, structured investigation context.
It can return findings, uncertainty, evidence references, and recommendations,
but it cannot grant permissions or execute restricted actions.

## Current implementation

- FastAPI backend with SQLAlchemy and SQLite development storage
- Next.js security operations interface
- Deterministic repeated-login and privilege-change detections
- Synthetic asset, account, and event seed data
- JWT authentication and role guards
- Organization-scoped API queries
- Approval proposals with expiry, status, and self-approval protection
- Simulation-only allowlisted response execution
- Local Ollama availability detection
- Agent registry and deterministic degraded-mode response
- Audit event records

## Trust boundaries

1. Incoming event payloads are untrusted and require schema validation.
2. JWT identity is derived from the signed token, not client-supplied identity.
3. Response targets must belong to the organization and be registered.
4. Response targets must be explicitly authorized for simulation response.
5. Restricted response execution fails closed outside simulation mode.
6. AI output is not evidence and cannot establish authorization.

## Known limitations

- SQLite is for local development, not enterprise production.
- The JWT secret is not provisioned by a secrets manager.
- MFA, SSO, durable queues, RBAC policy administration, PostgreSQL, Redis,
  report generation, and production integrations require implementation.
- The Ollama adapter reports availability and degraded mode but does not yet
  perform selected-model structured inference.
- Banking readiness requires formal authorization, independent testing,
  operational controls, and regulatory review.
