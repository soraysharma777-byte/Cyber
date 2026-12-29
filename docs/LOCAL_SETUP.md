# Local Setup

## Requirements

- Python 3.11 or later
- Node.js 22 or later
- Docker Engine and Docker Compose plugin for container startup

## Container setup

```bash
docker compose up --build
```

Open `http://localhost:3000`. The backend is served on port 8000. In the
development environment only, the API seeds synthetic users, assets, and rules:

- `admin@froge.local` / `demo-admin`
- `analyst@froge.local` / `demo-analyst`
- `approver@froge.local` / `demo-approver`

These are public development-only credentials. Never enable seed behavior or
reuse these passwords outside an isolated local development environment.

## Without containers

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e '.[test]'
PYTHONPATH=backend uvicorn app.main:app --app-dir backend --reload --port 8000
```

In another terminal:

```bash
cd frontend
npm ci
npm run dev
```

The frontend uses `NEXT_PUBLIC_API_URL` when configured. In Codespaces it derives
port 8000 from the forwarded frontend host; local usage defaults to port 8000.

## Optional local Ollama

Set `OLLAMA_URL` and `OLLAMA_MODEL` for the backend process (or add them to
`.env`), start the local Ollama service, and pull the model explicitly. For
example, locally run `ollama pull llama3.2` and configure `OLLAMA_MODEL=llama3.2`.
The API checks both runtime connectivity and the exact model name. No cloud
provider fallback is configured. Do not expose Ollama to untrusted networks.
By default, the configured endpoint must be localhost or a private/local host.
Public endpoints are rejected unless `OLLAMA_ALLOW_REMOTE=true` is deliberately
set; only use a remote endpoint after separately authorizing and reviewing its
data handling.

## Test

```bash
PYTHONPATH=backend pytest -q backend/tests
cd frontend && npm run build
```

SQLite is the default development database. Startup creates missing tables and
applies a small versioned event-envelope migration; this is not a general schema
migration framework.
