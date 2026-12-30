# AQIL Sentinel — Phase 1 / v0.1.0

**Development only.** Phase 0 approved by the product owner on 2026-12-30. Phase 1 awaits acceptance; Phase 2 and all subsequent phases remain locked. Approved baseline: Master Design v2.5 and prototype v2.5.

## Quick start (Docker Compose)
1. Install Docker Engine/Desktop with Compose v2.
2. Copy `.env.example` to `.env`. Generate a random hex password with `python -c "import secrets; print(secrets.token_hex(32))"` and put it after `POSTGRES_PASSWORD=`. Do not commit `.env`.
3. Run `docker compose up --build`. The app initializes its foundation schema and starts the API. PostgreSQL data persists in a named volume.
4. Open http://localhost:8000. API readiness is shown separately from API health. The API contract is at http://localhost:8000/openapi.json.
5. Stop with `docker compose down` (preserves data). Do not use `-v` unless deliberately deleting development data.

## Run without Docker
From this directory with Python 3.12 or compatible: `python -m venv .venv`, activate it (`source .venv/bin/activate` on Linux/macOS or `.venv\Scripts\activate` on Windows), `python -m pip install -r requirements.txt`, then `python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000`. Without a database the API is online but readiness correctly reports not configured. For an existing development PostgreSQL server set DATABASE_URL to `postgresql+psycopg://USER:PASSWORD@HOST:PORT/DB`, run `alembic upgrade head`, and restart the service. Use URL-encoded credentials if needed.

## Tests
Install `requirements-test.txt`; run `python -m pytest -q`, `node --check frontend/app.js` (optional Node installation), and `python -m playwright install chromium` then `python tests/browser_smoke.py`. Alternatively set CHROMIUM_PATH to a local Chromium executable. See docs/test-results.txt for observed results. Chromium navigation was blocked by the authoring environment; browser acceptance remains pending. Database migration smoke test uses SQLite only as a test substitute; production storage target remains PostgreSQL.

## Architecture and scope
Browser frontend -> same-origin FastAPI API -> SQLAlchemy/Alembic -> PostgreSQL. The foundation schema contains only app_metadata and Alembic version tracking. Local user data, image inventory schema, MCP, scanners and all cloud operations are deliberately absent until their approved phases. FastAPI exposes health, readiness, version, status and OpenAPI JSON. Request IDs and structured key/value request logs are implemented; protected persistent audit trail is later work. The service is unauthenticated and must remain loopback-only in development. No real data or secrets should be entered.

The frontend is dependency-free HTML/CSS/JS for this testable foundation, a provisional deviation from the proposed React/Next.js stack. React migration or approval to retain this stack is required before expanding UI implementation. Docker build and real PostgreSQL connection were not tested in the authoring environment; no Docker executable or PostgreSQL driver was available. Compose and migration scripts are provided, not claimed validated against PostgreSQL. Full physical data model is deferred to Phase 3 per the revised roadmap.

## Rollback
Stop the app, retain the database volume, and return to the approved v2.5 design/demo baseline. For a disposable development database only, `alembic downgrade base` removes the foundation table. Back up before any destructive rollback. No production release exists yet.
