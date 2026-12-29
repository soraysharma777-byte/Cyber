# Testing

Run backend API tests:

```bash
PYTHONPATH=backend pytest -q backend/tests
```

Build the frontend:

```bash
cd frontend && npm ci && npm run build
```

Current backend and AI tests cover health, local login/asset access, login and
event throttling, pending approval blocking, approval/execution replay blocking,
organization-scoped event deduplication, malformed/oversized/unknown event
fields, threshold-based detection and evidence, existing SQLite schema
migration, cross-organization incident evidence rejection, local model prompt
framing, schema output validation, evidence reference validation, and explicit
no-model fallback.

Not yet covered: invalid/expired JWT variants, rate limiting, broad role matrix,
event rule thresholds/false positives, model transport and malformed structured
responses, prompt injection, concurrency on a production database, incident
lifecycle, frontend interaction/accessibility, and rollback. Add those before
production consideration. Tests use synthetic records and must remain isolated.
