# FROGÉ Cyber Implementation Roadmap

This roadmap tracks the repository's actual state. Work is phased; a phase is
not complete merely because a UI element or type exists.

## Phase 1 — Foundation (partial)

- [x] Repository and stack audit.
- [x] FastAPI, SQLAlchemy models, SQLite local default, JWT bearer authentication.
- [x] Basic role checks and organization-scoped API queries.
- [x] Additive versioned migration for security-event envelope fields.
- [ ] General schema migration framework and production database operations.
- [x] Additive migration for rule tenant, alert workflow fields, and enterprise records; general Alembic/PostgreSQL migration operations remain incomplete.
- [ ] Enterprise identity, MFA, refresh/revocation, and durable rate limiting.
- [ ] Complete permission matrix and endpoint coverage tests.

## Phase 2 — Security monitoring (partial)

- [x] Authenticated normalized JSON event ingestion, bounded input and aware timestamp validation.
- [x] Organization-scoped duplicate prevention.
- [x] Deterministic repeated-failure and privilege-change detections.
- [x] Event severity, correlation ID, processing status, and bounded synchronous request limits.
- [ ] Configurable rule management, durable queue/retry, alert deduplication, and distributed rate controls.
- [ ] Additional authentication, endpoint, application, network, configuration, and correlation rules.
- [ ] Statistical baseline/anomaly detection with documented evaluation.

## Phase 3 — Local AI (in progress)

- [x] Ollama runtime/model presence check and local schema-constrained inference.
- [x] Local Ollama structured analysis request/response validation (when configured), explicit fallback, analyst UI action, and provenance.
- [ ] Model selection/evaluation, resource metrics, prompt-injection evaluation, and broader adapter test matrix.
- [ ] llama.cpp, vLLM, Transformers and custom-local adapters.
- [ ] Durable, access-controlled model provenance.
- [x] Pattern-based backend redaction of common credentials and identifiers before model analysis, with audited category counts.
- [ ] Organization-configurable redaction policies, policy evaluation, and external-provider data-egress controls.

## Phase 4 — Multi-agent system (not implemented)

- [ ] Replace static role catalog with persisted agents, permission scopes, tasks and execution history.
- [ ] Implement bounded specialist tasks, evidence inputs, structured results, timeouts, and aggregation.
- [ ] Display accurate registered/available/running/completed/failed/disabled states.

## Phase 5 — Incidents and approval (partial)

- [x] Incident create/list/detail/update, owner assignment, status changes, timeline notes, tenant-validated evidence/alert links, and ordinal risk assessment.
- [ ] Reopen history/policy transitions, rich evidence records, and broader workflow policies.
- [x] Evidence-linked response proposals, expiry, requester/approver/executor separation, and conditional transitions.
- [ ] Dual/four-eyes policy and durable approval/response records with concurrency tests.
- [ ] Explicit verification-required and rollback authorization lifecycle.

## Phase 6 — Safe response (simulation-only)

- [x] Allowlisted simulated actions, authorized registered target, approval gate, and one-time simulated execution record.
- [ ] Implement verified action outcome abstraction and separately approved, isolated test connectors.
- [ ] Implement tested rollback actions; current `rollback_supported` marker is not a rollback implementation.

## Phase 7 — Enterprise modules (not implemented)

- [ ] Asset ownership/authorization lifecycle and metadata.
- [x] Asset inventory remains available with tenant scope and response authorization metadata.
- [ ] Verified telemetry integration adapters and secret handling.
- [ ] Vulnerability findings/import/remediation.
- [ ] Evidence and report generation, pagination, export, and audit controls.
- [ ] User/role management and compliance evidence mapping.
- [ ] Integration/agent adapters, privacy policy management, notifications, and reporting modules.

## Phase 8 — Quality and release (partial)

- [x] Local Docker image build, local tests, PWA and synthetic development setup.
- [ ] CI, complete API/UI tests, static analysis, migration/restore testing, load testing, and independent security assessment.
- [ ] Production observability, retention, backup/recovery, operations runbooks, and authorization/regulatory review.

Production and financial-institution deployment remain blocked until release
gates are implemented and independently evidenced.
