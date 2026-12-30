# API Reference

All API routes use the `/api/v1` prefix. Protected endpoints require
`Authorization: Bearer <access_token>`. Request and response schemas are
published through FastAPI OpenAPI at `/docs` in local development.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Database/API health and current mode. |
| POST | `/auth/login` | Verify local account and issue access JWT. |
| GET | `/auth/me` | Return current authenticated user. |
| GET/POST | `/assets` | List tenant assets / admin-register an asset. |
| POST/GET | `/events` | Ingest a normalized event / list tenant events. Event payload maximum: 64 KiB. Timestamp must include timezone. Event fields include severity, correlation ID, and processing status. Ingestion throttling is 120 requests/minute per user per process. |
| GET | `/alerts` | List tenant alerts. |
| POST | `/alerts/{id}/resolve` | Update alert status. |
| GET/POST | `/incidents` | List / create incidents; linked alert IDs must be tenant-owned. |
| GET/PATCH | `/incidents/{id}` | Read / update a tenant-owned incident and validate linked alerts/evidence/owner. |
| POST | `/incidents/{id}/notes` | Add an analyst note to the incident timeline. |
| GET | `/incidents/{id}/timeline` | Read tenant-scoped incident history. |
| GET | `/incidents/{id}/risk` | Compute transparent ordinal triage score; not a probability. |
| GET/POST | `/approvals` | List proposals / create an allowlisted response proposal that references one or more tenant-owned event IDs. |
| POST | `/approvals/{id}/approve` | Approve a pending proposal as a distinct approver. |
| POST | `/approvals/{id}/reject` | Reject a pending proposal as an approver. |
| POST | `/approvals/{id}/execute` | Execute approved proposals in simulation mode only; execution actor must differ from approver. |
| GET | `/ai/status` | Check configured local model runtime/model status. Requires `OLLAMA_MODEL` and a matching installed runtime model. |
| GET | `/ai/agents` | List registered agent role definitions; not evidence they are operational. |
| POST | `/ai/analyse` | Redact common credentials and identifiers in prompts/evidence before configured local Ollama structured analysis; original evidence is not modified in storage. |
| POST | `/privacy/redact` | Preview masking of common credential, email, phone, and financial-identifier patterns. Requires authentication; audit stores category counts only, not submitted text. |
| GET | `/audit` | List tenant audit records. |
| GET/POST/PATCH | `/detections` | List tenant detection rules / create or update rules. |
| PATCH | `/alerts/{id}` | Update alert workflow status, analyst assignment, or resolution notes. |
| GET/POST | `/integrations` | List or configure integration records; provider credentials remain backend-referenced and live connectivity is not assumed. |
| POST | `/integrations/{id}/test` | Report truthful configuration status; no fabricated provider connection is accepted. |
| GET/POST/PATCH | `/policies` | List, create, and version policy records. |
| GET/POST | `/vulnerabilities` | Import/list authorized or synthetic vulnerability findings. |
| GET | `/team` | List organization members and roles. |
| GET | `/notifications` | List the current user's notifications. |
| POST | `/notifications/{id}/read` | Mark a tenant-owned notification read. |
| GET | `/reports/summary` | Generate an aggregate summary from stored records. |
| GET | `/reports/assets.csv` | Download the tenant asset inventory as CSV. |
| GET | `/system/status` | Report database, integration, queue, worker, AI and response-mode status. |

## Event example

```json
{
  "source": "synthetic-idp",
  "event_type": "authentication.failed",
  "timestamp": "2026-12-29T07:00:00Z",
  "severity": "medium",
  "correlation_id": "synthetic-correlation-01",
  "asset_id": null,
  "user_identity": "synthetic-user",
  "payload": {"result": "failure"}
}
```

## AI analysis example

```json
{
  "prompt": "Assess this alert using only supplied evidence.",
  "evidence": [
    {"id": "event-123", "type": "authentication.failed", "details": {"count": 5}}
  ]
}
```

Responses are limited to evidence IDs supplied in the request. The local model
must be explicitly configured; unavailable/malformed model results are reported
as errors, not mislabeled as successful inference. If no model is configured or
the configured model is unavailable, the report is explicitly marked
`deterministic_fallback` and states that no AI analysis was performed. The
deterministic fallback only lists supplied evidence IDs/types and does not
generate a hypothesis or response recommendation.

The AI-analysis request path masks common credential-like strings, email
addresses, phone numbers, and long financial-identifier digit sequences before
passing text to the configured model adapter. Redaction is pattern-based and
may miss or over-redact content; validate policies against authorized data
before use. There is no external AI provider adapter or configurable redaction
policy in this implementation.

The event-ingestion envelope also accepts `severity` (`low`, `medium`, `high`,
or `critical`) and an optional `correlation_id` (generated when omitted). The
stored event includes `processing_status`; currently synchronous processing
records `processed` only after detection and persistence succeed.

Failed login and event ingestion requests are throttled in bounded process-local
memory. Limits do not coordinate multiple workers and are not an enterprise
abuse-prevention control.
