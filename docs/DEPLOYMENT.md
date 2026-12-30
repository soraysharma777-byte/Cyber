# Deployment

## Status

The provided Docker setup is for isolated local development only. It uses
synthetic demo accounts/data and SQLite. It is not a supported production,
banking, or regulated deployment configuration.
Setting `ENVIRONMENT=production` currently causes the backend to fail startup
intentionally; this is a safety gate, not evidence that the release blockers
have been resolved.

## Local container behavior

`docker compose up --build` starts the API and web frontend. The SQLite file is
stored under the named `sentinel-data` volume. Compose is not a production
orchestration/security boundary.

## Production gates (not supplied)

- Build a separate hardened deployment configuration with non-root users,
  immutable image digests, TLS, ingress policy, trusted proxy settings, and
  network segmentation.
- Use managed PostgreSQL and versioned migrations; prove backup restoration and
  disaster recovery.
- Provision and rotate JWT keys via an approved secrets manager. Never use
  Compose development secrets in a deployed environment.
- Configure enterprise identity/MFA, distributed rate limits, queue durability,
  observability, retention, incident response and on-call processes.
- Disable development seeds and simulation-only assumptions. Do not enable real
  response connectors without separate authorization, design review, and
  action-specific safety tests.
- Complete independent application/security assessment and legal/regulatory
  review for the target deployment.

Do not deploy with banking/customer data or production assets until every gate
is met and documented.
