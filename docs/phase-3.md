# Phase 3 · Backend database

Design v2.5 sections 17, 24 and 25. Owner approved Phase 2 and authorized Phase 3 development on 2026-12-31. The product owner accepted Phase 3 on 2026-12-31. The Phase 2 live federation test remains outstanding.

## Release notes · 0.3.0-dev

Alembic 0004_inventory adds a tenant registry and 19 PostgreSQL tables. The existing local account directory references the local tenant. The web process now connects with a dedicated login. Compose runs migration separately. Phase 3 adds storage only. No discovery, scanner, approval, release, deployment or MCP routes are enabled.

| Area | Record relationships |
|---|---|
| Provider identity | Provider plus account identifies an account. Connection records hold credential references only. Account, location and native ID identify one artifact within a tenant. |
| History | Families own logical versions. Each version can have several VM or OCI artifacts. Observation records preserve later timestamps. Parent and child references preserve lineage. |
| Evidence | Evidence stores object references, SHA-256, capture time and provenance. SBOMs identify generator and format. Components belong to an SBOM. Original files remain outside PostgreSQL. |
| Assessments | Each attempt has a distinct job with tenant-scoped idempotency. One terminal result per job. Completed results require evidence. Failed attempts persist. New scans append jobs and findings. |
| Decisions | Plans bind evidence and parameter hashes to an artifact. Approval, build, release and deployment references require the exact artifact, purpose and decision. Audit events are append-only. |

PostgreSQL uses UUID keys and time-zone-aware timestamps. The trigger rejects update, delete and truncate on the 19 history tables. Cycle checks serialize lineage inserts per tenant under the default READ COMMITTED isolation level. Use acquisition timestamps separately from database receipt times. The schema records decisions but cannot authorize work or determine whether a grant was later revoked. Enforcement belongs to later approved phases.

## Security and operational boundaries

- The PostgreSQL owner runs only in the database and one-shot migration services. The app uses aqil_web_local, with identity permissions, read access to schema version and foundation metadata, and no inventory access. The local identity policy limits local_accounts to the local tenant. Identity sessions, throttles and Phase 2 audit records remain single-installation services.
- Inventory row policies match the database role aqil_inventory_ followed by the tenant identifier. No inventory role is provisioned by Compose. Any future service requires separate least-privilege grants. Never assign owner, BYPASSRLS or cross-tenant memberships. Administrators can bypass policies and modify triggers. Database protections are not an independent immutable archive.
- This implementation stores metadata alone. It does not provision external storage, retrieve evidence, verify remote bytes or set retention periods. Protect evidence objects and back up their original bytes separately before ingesting any non-synthetic material. No external transfer authorized.
- SQLite is for the identity fixture only. Its Alembic revision advances without creating PostgreSQL inventory objects. Never use it to validate inventory readiness or isolation.

## Setup, backup and rollback

Follow the [README](../README.md). For existing Phase 2 installations keep POSTGRES_PASSWORD and IDENTITY_KEY unchanged. Add a distinct random 64-character lowercase hex APP_DB_PASSWORD in the private .env file. This is a database login secret, separate from enrollment. Provisioning verifies a pre-existing login and does not reset it.

Before migration, pause writes and create a private archive from WSL outside the checkout. Keep credentials and the identity encryption key in separate protected storage. Archive files are not encrypted by pg_dump.

```bash
set -e
umask 077
mkdir -p "$HOME/.aqil-backups"
archive=$(mktemp "$HOME/.aqil-backups/sentinel-XXXXXXXX.dump")
docker compose exec -T db pg_dump -U sentinel -d sentinel -Fc > "$archive"
docker compose exec -T db pg_restore --list < "$archive" >/dev/null
docker compose config --quiet
docker compose up -d --build
docker compose exec -T app alembic current
curl -fsS http://localhost:8000/api/v1/ready
```

Rollback requires retaining the current volume and key, stopping writes, and restoring the matching pre-upgrade archive into a separate empty development database with the accepted Phase 2 code. Use pg_restore --exit-on-error and verify revision, account counts and readiness before switching. Recreate required roles and grants separately for a new cluster. Never overwrite the original database during a restore test. Downgrade is guarded against existing inventory data or additional tenants. A migration rollback does not remove cluster roles or rotate credentials.

## Acceptance checklist and observed results

Run from the repository root with the project virtual environment active and the frontend built. The PostgreSQL scripts launch disposable loopback containers using synthetic fixtures. The restore test uses a second database in the same temporary cluster. It does not restore customer data or test cross-cluster credential recovery.

This branch adapts ece30a8 onto the QR-enabled Phase 2 commit 0d41eef. It excludes the other checkout’s acceptance record and Phase 4 authorization.

Readiness requires PostgreSQL, the expected revision, all 20 tenant and history tables with row security enabled, no indicated inventory table grants for the app, and active row security on local_accounts. A readiness failure is a signal to stop and review configuration. It does not revoke grants or block requests. Database privileges and policies enforce access. Use a dedicated cluster and review existing grants before reusing any web login.

See the [validation record](test-results.txt) for observed results. Run `python -m pytest -q`, `python tests/postgres_identity.py`, `PYTHONPATH=. python tests/postgres_inventory.py`, `python tests/browser_smoke.py`, and the [browser enrollment test](phase-2.md#mfa-qr-verification).

- [x] Upgrade an identity fixture and preserve its existing account.
- [x] Confirm reconnect persistence, append-only history and tenant isolation.
- [x] Restore synthetic history in a second database and check lineage and audit records.
- [x] Verify restricted login access and rejection of unexpected grants or disabled row security.
- [x] Owner accepted Phase 3 at `31044b0`. See the [register](approval.md) for later decisions.
