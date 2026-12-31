# Phase 5 · Provider adapter framework

The owner authorized Phase 5 development and accepted Phase 4 on 2026-12-31. Master Design v2.5 sections 17, 23 and 25 specify capability, credential, discovery and job interfaces. The exit test is a passing mock adapter contract suite. Phase 5 acceptance is pending. Phases 6–25 remain locked.

## Release notes · 0.5.0-dev

The framework registers a single in-process synthetic provider. It has no cloud SDK, external endpoint, real credential or access to inventory. Admins can run a local check and inspect their 20 most recent results. The history is stored separately from actual artifacts, assessments and provider connections. There is no background scheduler or live synchronization.

## Setup and usage

Follow the [README](../README.md). Before upgrading, preserve the three existing secret values and use the [Phase 3 backup procedure](phase-3.md). Run `docker compose config --quiet` and `docker compose up -d --build`. Confirm `docker compose exec -T app alembic current` shows 0006_adapter_checks. No new dependencies or credentials are required.

Sign in at http://localhost:8000 as a regular Admin. Select **Infrastructure Integrations**, choose a scenario, and select **Run mock check**. No real data is needed.

| Scenario | Result | Synthetic items |
|---|---|---|
| Two pages | Succeeded | 2, one VM and one OCI fixture |
| Empty discovery | Succeeded | 0 |
| Interrupted after page one | Failed | No count. The partial page is discarded. |

Every outcome has synthetic=true and inventory_refreshed=false. A failed provider attempt must never be reported as an empty, successful inventory refresh.

## Interface and security review

- [Contract definitions](../backend/adapters/contracts.py) declare supported operations and artifact kinds. The registry rejects duplicate and unknown adapters. The dispatcher requires an enabled connection, matching tenant, provider, account, region and environment, explicit connection permission and a matching capability. The independent Phase 5 check denies non-synthetic adapters and all operations other than discovery before acquiring credentials.
- The connection holds endpoint and service identity references and an optional schedule interval. No external route accepts administrator-supplied URLs, secrets, roles, adapter code or schedules. A context-managed credential broker issues an opaque operation-specific handle. The mock lease lasts 30 seconds, is bound to the exact connection and is checked before and after every page. Handles are excluded from serialized results. No real vault access occurs.
- A page carries at most 100 typed records and an optional cursor. The 32-page ceiling and limits are local development defaults. Duplicate native IDs, repeated cursors, invalid pages, scope changes, expired leases, changing capabilities and simulated timeouts discard all partial results. Future real adapters need independently approved transport limits, broker implementations and isolated workers.
- [API](openapi.json) access requires an active non-emergency Admin session. GET /api/v1/adapters returns the synthetic capabilities and caller history. POST /api/v1/adapters/checks accepts only a UUID job_id and scenario (complete, empty or interrupted). Use the regular same-origin X-AQIL header on writes. GET /api/v1/adapters/checks/{job_id} is scoped by the authenticated tenant and actor.
- Jobs finish synchronously. Retrying the same UUID and scenario returns the saved result. A conflicting scenario returns HTTP 409. PostgreSQL serializes repeated requests for a job and enforces a tenant, actor and job key. The check is limited to 30 new requests per actor per minute. The result and signed identity audit event commit in one transaction. The web role has SELECT and INSERT on adapter_checks. PostgreSQL guards against history modification. No inventory permission was added.

## Rollback

Stop writes and preserve the current database, volume and keys. Revert using the accepted Phase 4 code and a matching pre-upgrade archive restored into a separate development database. Verify the previous revision 0005_gateway and readiness before switching. The downgrade refuses to discard populated check history. Keep original data and backups until the owner approves retention actions.

## Acceptance checks

From an activated virtual environment, build the frontend as described in the README. Use only disposable PostgreSQL instances for the integration scripts.

This branch adapts the implementation from f605400 to the accepted Phase 4 baseline at c655fe1. It excludes the other checkout's approval records. Readiness checks that the app can read and insert checks with row security active and cannot update, delete or truncate them. New installations use a separate owner-only enrollment file at `~/.aqil-phase5-enrollment.txt`.

Run `python -m pytest -q tests/test_adapters.py`, `python -m pytest -q`, `python tests/postgres_identity.py`, `PYTHONPATH=. python tests/postgres_inventory.py`, `PYTHONPATH=. python tests/browser_identity.py` and `python tests/browser_smoke.py`. See [recorded results](test-results.txt).

- [x] Verify capability and scope rejection, short-lived credential binding, typed discovery and partial failure handling.
- [x] Verify job idempotency, authorization, audit events and separation from inventory.
- [x] Verify migration and restore using synthetic data.
- [ ] Phase 5 owner acceptance. Live providers and later phases remain locked.
