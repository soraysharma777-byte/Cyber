# FROGÉ Cyber

FROGÉ Cyber is a defensive, local-first cybersecurity operations platform for
authorized monitoring, investigation, incident management, approval, and
simulation-only response.

This repository is an implementation workspace, not a claim of banking
readiness or regulatory certification. Deployments require authorization,
independent security testing, operational controls, and regulatory review.

## Start locally

```bash
docker compose up --build
```

## Install on Android, Windows, or Linux from Codespaces

The frontend is an installable Progressive Web App (PWA). In Codespaces, start
the stack with `docker compose up --build`, then open the **port 3000** forwarded
HTTPS URL. Keep port 8000 forwarded and reachable by the browser for API access.

- **Android:** open the forwarded URL in Chrome, then choose **Install app** or
  **Add to Home screen**.
- **Windows:** open the URL in Edge or Chrome and choose **Install FROGÉ
  Cyber** from the browser address bar or menu.
- **Linux:** open the URL in Chromium or Chrome and choose **Install app** from
  the browser menu.

When supported, the page also displays an **Install app** button. The PWA caches
static shell assets only; authenticated API data and actions are never cached for
offline use. Codespaces URLs must remain available for the installed app to
connect to its backend. This creates a browser-installed app, not a signed APK,
MSI, or DEB package.

The development stack includes:

- Next.js security operations UI
- FastAPI API
- SQLite for isolated local development
- Redis and durable workers are not yet implemented
- Optional local Ollama structured analysis (no external AI fallback)

All data created by seed scripts is synthetic demonstration data.

Repository audit, phased implementation status, security boundaries, API
reference, and known release blockers are documented under `docs/`.