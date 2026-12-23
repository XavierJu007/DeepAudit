# ShadowLens Sidecar Engine Stub (Protocol v1)

This directory contains a minimal, 100% public, standalone FastAPI reference server implementing **ShadowLens Engine Protocol v1** (`docs/architecture/extension-protocol.md`).

It has **zero imports or dependencies on ShadowLens/DeepAudit code** and exists to:

1. Demonstrate the arm's-length HTTP + SSE wire contract (`/v1/health`, `/v1/audits`, `/v1/audits/{run_id}/events`, `/v1/audits/{run_id}/cancel`, `/v1/audits/{run_id}/result`).
2. Serve as a real ASGI test server for `backend/tests/test_remote_engine_provider.py`.
3. Provide a clean template (`Dockerfile` + `docker-compose.sidecar.example.yml`) for running any external Protocol v1 audit engine alongside ShadowLens.

## Run Locally

```bash
cd examples/sidecar-engine-stub
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
SIDECAR_AUTH_TOKEN="dev-sidecar-token" .venv/bin/uvicorn app:app --host 127.0.0.1 --port 9000
```

Verify health with Bearer authentication:

```bash
curl -H "Authorization: Bearer dev-sidecar-token" http://127.0.0.1:9000/v1/health
```

## Run with ShadowLens via Docker Compose Override

```bash
export SHADOWLENS_REMOTE_ENGINE_TOKEN="$(openssl rand -hex 32)"
docker compose \
  -f docker-compose.yml \
  -f examples/sidecar-engine-stub/docker-compose.sidecar.example.yml \
  up -d --build
```

For real private deployments, copy the override pattern into an untracked `docker-compose.private.yml` (ignored by `.gitignore`) and point `sidecar-engine` to your independently built image.
