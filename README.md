# FROGÉ Sentinel

FROGÉ Sentinel is a defensive, local-first cybersecurity operations platform for
authorized monitoring, investigation, incident management, approval, and
simulation-only response.

This repository is an implementation workspace, not a claim of banking
readiness or regulatory certification. Deployments require authorization,
independent security testing, operational controls, and regulatory review.

## Start locally

```bash
docker compose up --build
```

The development stack includes:

- Next.js security operations UI
- FastAPI API
- SQLite for isolated local development
- Redis and worker placeholders for durable processing
- Local-only AI adapter interfaces

All data created by seed scripts is synthetic demonstration data.