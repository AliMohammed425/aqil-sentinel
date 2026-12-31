# AQIL Sentinel · Offline lifecycle exercises

Local development only. Phases 0–9 are approved with [live public cloud validation deferred](docs/phase-6.md). [Phase 7](docs/phase-7.md) adds six offline private infrastructure checks to **Infrastructure Integrations**. The [adapter framework](docs/phase-5.md) uses synthetic data in the dashboard. [Phase 8](docs/phase-8.md) adds read-only image inventory. [Phase 9](docs/phase-9.md) introduces synthetic scanner trials in Scan Center. [Phases 10–25](docs/lifecycle.md) are in continuous development. Start an exercise or [review local XCCDF reports](docs/phase-10.md) in CIS Assessments. The [MCP gateway](docs/phase-4.md) permits scoped reads and diagnostics. No scans, builds, releases, deployments or inventory changes.

See the [AI Skills Library](docs/skills-library.md) for versioned methodology, scoped evidence review and the isolated MCP lab findings.

For local advisory lookup, model policy and read-only MCP analysis, see the [Phases 10–13 setup guide](docs/batch-10-13.md).
See the [Phases 14–19 rehearsal guide](docs/batch-14-19.md) for offline candidate preparation, independent reviews and simulated rollback.
See the [Phases 20–25 guide](docs/batch-20-25.md) for control coverage, signed evidence, monitoring, risk review and pilot planning.

## Start in WSL 2

Read the [Phase 3 storage and rollback guide](docs/phase-3.md) before any upgrade. Use a new volume for local review. The migration service owns the schema and the app uses a separate restricted login. SQLite supports identity fixtures only and reports not ready.

1. Use a fresh project name (for example, export `COMPOSE_PROJECT_NAME=aqil-integration-local` in each shell). Check port 8000 is free before startup. Never reuse a later-phase database. Use Python 3.12 and Docker Compose v2. Run `python -m venv .venv`, `source .venv/bin/activate`, then `python -m pip install -r requirements-test.txt`.
2. For a new installation copy .env.example to .env and run `chmod 600 .env`. Generate separate values for POSTGRES_PASSWORD, APP_DB_PASSWORD and IDENTITY_KEY by running `python -c "import secrets; print(secrets.token_hex(32))"` three times in a private terminal. Keep AUTH_MODE=local. Preserve existing keys and back them up separately. Key loss prevents MFA decryption and audit verification.
3. Run `docker compose config --quiet` and `docker compose up -d --build`. Check http://localhost:8000/api/v1/ready and `docker compose exec -T app alembic current`. Expected revision is 0011_skill_reviews. Leave MCP_TARGETS unset for local review. Host-side worker tests require Linux with libseccomp2.
4. Follow [enrollment, API usage, federation configuration and validation](docs/phase-2.md). No default password. Open http://localhost:8000 and choose **Activate a new account** for first use. After activation, wait for a fresh MFA code before signing in.
5. Use `docker compose down` to stop and retain data. Never share .env, the enrollment file or database dumps.

[Approval register](docs/approval.md) · [Validation results](docs/test-results.txt) · [API schema](docs/openapi.json)

## Local frontend development and tests

Compose builds the frontend with Node 24 and serves only frontend/out. For host-side development and tests use Node 24 or compatible and run `cd frontend && npm ci && npm run build && cd ..` before starting FastAPI or running pytest. Rebuild after changing frontend sources. The generated export is ignored by Git. Use the same localhost origin throughout sign-in. No Next.js runtime or cross-origin API proxy is required.
