# Known Limitations

- Not production-ready, not certified, and not authorized for banking/customer
  data or production infrastructure.
- `ENVIRONMENT=production` is intentionally rejected at startup until release
  gates are implemented and independently reviewed.
- SQLite development default; only a small additive event-envelope migration is
  included. No general migration framework or validated backup restore.
- Authentication lacks MFA, SSO, refresh, token revocation, and durable
  distributed login throttling. Login rate limiting is process-local.
- Authorization roles are basic and not a complete permission administration
  system; endpoint coverage requires further review.
- Only failed-login and privilege-change detection rules are implemented.
- Ingestion is synchronous, authenticated JSON only; it persists envelope
  processing status but has no durable queue, source connectors, or distributed
  rate limiting.
- Ollama structured analysis runs only when a configured model is available.
  Its output still requires analyst review and is not a calibrated risk
  probability. No llama.cpp, vLLM, Transformers, or custom adapter implementation
  is currently available.
- AI prompt/evidence text is passed through pattern-based redaction for common
  credentials, emails, phone numbers, and long digit identifiers. This is not a
  configurable DLP policy and can miss or over-redact data; no external AI
  provider is implemented.
- Login and event rate limits are process-local only; multi-worker deployments
  require shared rate limiting.
- Agent catalog entries are descriptions, not task-executing specialist agents.
- Incident lifecycle, case timeline, asset lifecycle, vulnerabilities,
  integration management, reports, and compliance evidence are incomplete.
- Response execution is a simulation only. It does not verify a real external
  action. The simulation result now reports verification as not applicable and
  rollback as not implemented.
- Audit rows are mutable database records, not tamper-evident evidence.
- PWA offline page is a shell, not offline SOC functionality. API data is not
  cached. Codespaces forwarding must remain available for backend access.
- Independent security review, operational readiness, authorization, and
  applicable regulatory review are required before deployment.
