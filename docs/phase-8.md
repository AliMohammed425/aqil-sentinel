# Phase 8 · Image inventory · v0.8.0-dev

Design v2.5 requires immutable artifact identity, family versions, dates and lineage, with restart persistence and scope isolation. This release reads Phase 3 history tables. It adds no ingestion, provider access, scans or inventory mutations.

## Local review

Follow the README for a fresh WSL Compose project. Verify readiness at 0007_inventory_reads. Sign in and open **Image Inventory**. A new project has no assigned images. For a populated demonstration, run npm ci and npm run build in frontend, install Playwright Chromium and run the following from the repository root in the test environment with Docker available.

    AQIL_TEST_INVENTORY_BROWSER=1 PYTHONPATH=. python tests/postgres_inventory.py

The test starts disposable PostgreSQL, restarts it with a temporary volume, verifies history and opens a related image in Chromium.

## API and security review

GET /api/v1/inventory lists up to 50 assigned artifacts. GET /api/v1/inventory/{artifact_id} returns metadata and a history page. Use next_offset as offset until null. The section parameter defaults to versions. See [OpenAPI](openapi.json) for all sections. Completed scans can contain findings. Missing history carries no assurance.

The API checks sessions and audits reads and scope denials. PostgreSQL checks session, account, local tenant, role and assigned IDs. Admin, Analyst and Auditor all require assignment. Emergency access is excluded. Hidden and absent IDs return the same 404. Related artifacts must independently match scope. The web login has function execution without direct inventory table access. The function uses fixed queries and a fixed search path. Raw findings, credential references and evidence storage paths are excluded. Displayed source and account metadata may be sensitive. Use synthetic data only. Large inventories and live infrastructure remain unverified.

## Rollback

Stop the review project without removing volumes. Preserve the database and keys. Use the accepted Phase 7 checkout with its own prior database. To rehearse rollback on an isolated backup copy with the migration owner, run alembic downgrade 0006_adapter_checks. This drops the read function and retains history. Verify Phase 7 readiness before use.
