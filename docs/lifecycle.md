# Phases 10–25 · Offline lifecycle exercises

This v0.10.0-dev integration increment connects local evidence review, a proposed plan, an independent decision and signed reporting. All exercise data is synthetic. Phase 10 is the first active package. No phase after 9 is accepted.

See [Phases 10–13](batch-10-13.md) for the additional authenticated review APIs. The exercise workflow below remains synthetic.
For new exercises follow the [Phases 14–19 rehearsal guide](batch-14-19.md) after the rebuild decision. Earlier plans remain readable.

## Local review

Follow the [README](../README.md) in a fresh WSL Compose project. Use synthetic accounts. Check revision 0011_skill_reviews. Keep MCP targets unset.

1. Sign in as an Analyst. Under **CIS Assessments** select a product, fixture engine, target and reference scenario. Create an exercise. No scanner, builder, model or cloud service runs.
2. Create another exercise with missing evidence, a version mismatch or conflicting advisories. Inspect **CVE Intelligence** and **AI Analyst**. The recommendation references the exact evidence digest. Gaps block affirmative decisions.
3. Sign in separately as an Admin. Review the source, parameters and digest under **Approvals**. Approving the reference case displays a simulated manifest. Self-approval is denied. A rejection is final. Changes require a new exercise.
4. Inspect **Validation**. Baseline evidence cannot fill candidate or runtime checkpoints. Deployment remains disabled. Check demo controls and advisory correlation under Governance.
5. Sign in as an Auditor and download the JSON in **Evidence Library**. It contains the request snapshot, optional review, current projections and timestamps. Protect exports because they include operator names.

## Scope against Master Design v2.5

| Phase | Implemented locally | Outstanding |
|---|---|---|
| 10 | Version, profile and manual evidence checks plus [local XCCDF comparison and checklist coverage](phase-10.md) | Licensed mapping, native CIS-CAT and OpenSCAP reports and CAT exports |
| 11 | Local snapshot, exact package matching, CVSS, KEV, EPSS, backport and mitigation review | Live feed provenance and vendor backport validation |
| 12 | Operator profiles, local socket, evaluation checks and cloud denial | Real inference, vault integration and independent evaluation |
| 13 | [Versioned Skills Library](skills-library.md), assigned MCP evidence and constrained recommendations | Independent review of pending methods and model evaluation |
| 14 | Independent Admin decision, recipe binding, expiry, revocation and replay protection | Production grant store, revocation and operational authorities |
| 15 | Deterministic data-only OCI archive and parent digest | BuildKit isolation, SBOMs, Distroless compatibility and signed artifacts |
| 16 | Downloadable VM plans for AWS, Azure, GCP and OCI | Provider-native builds and validation |
| 17 | Synthetic hardening and version checks for MySQL, Oracle, SQL Server, PostgreSQL and an application | Licensed baselines and vendor patch tests |
| 18 | Signed candidate comparison and quarantine on failed checks | Functional, secrets, CIS and vulnerability rescans |
| 19 | Separate release and deployment reviews, runtime drift and simulated rollback | Production signing, publishing, rollout and live runtime validation |
| 20 | Two fixture frameworks with scoped common controls and evidence coverage | Framework edition, rights and applicability review. No certification claim |
| 21 | Signed section digests, recomputed coverage and auditor access | Native formats, immutable object storage and production key custody |
| 22 | Runtime advisory correlation, review deadlines and on-screen drift alerts | Continuous feeds, scheduler and alert delivery |
| 23 | Simulated expiry, stable risk IDs, role routing and citation checks | Durable risk owners, model evaluations and framework mapping |
| 24 | Exercise checkpoint view, API, permissions, browser and recovery tests | Independent security testing and owner risk acceptance |
| 25 | Role-specific pilot checklist and [runbook](batch-20-25.md) | Approved estate, staffed support, rehearsal and production acceptance |

## Security and API

The exercise API accepts enumerated choices. No URLs, commands, files, provider secrets or operational actions are exposed. Analysts see their own exercises. Admins and Auditors see local tenant exercises. Auditors cannot submit or decide. Emergency sessions are excluded. This shared review scope is limited to synthetic data. Real asset reviews would require explicit asset scoping.

GET /api/v1/exercises lists ten records per page. POST creates a request. POST /api/v1/exercises/{id}/decision requires the exact binding and a different Admin within one hour, a development default. PostgreSQL enforces one decision per request, local tenant row security and append-only records. Each record has an integrity MAC. A changed policy snapshot supersedes the exercise. GET /api/v1/exercises/{id}/export audits the export. See [OpenAPI](openapi.json).

The Ed25519 exercise key is derived from the development identity secret under a separate label. Obtain the public key independently on the trusted host with matching Compose settings. Substitute the downloaded filename and pinned public key.

    docker compose exec -T app python -m backend.verify_exercise public-key
    python -m backend.verify_exercise verify exercise-example.json --trusted-key PUBLIC_KEY_HEX

Never establish trust from the key in the download. The verifier checks signature, plan and evidence reference. Identity key compromise would compromise local signatures. Do not use this signing key for releases.

## Recovery and pilot runbook

The operator owns backup and restoration. A separate reviewer checks the results. The sponsor must accept production risk. Keep secrets and backups outside the repository.

1. Confirm the isolated project name, migration, commit and volume. Stop application writes. With the database running, use a private shell, noclobber, umask 077 and a new backup path on encrypted storage. Run `docker compose exec -T db pg_dump -U sentinel -Fc sentinel > "$BACKUP_FILE"`. Check exit status and inspect the archive catalogue with pg_restore --list. Preserve the original volume and back up secrets separately.
2. Restore only into a new empty rehearsal database with matching roles using pg_restore --exit-on-error. Retain the identity key for verification. Check schema, permissions, audit integrity, record counts and exercise JSON against originals. Verify the signed export with the pinned key.
3. For an automated synthetic rehearsal after frontend build and Chromium setup run `AQIL_TEST_INVENTORY_BROWSER=1 PYTHONPATH=. python tests/postgres_inventory.py`. This uses disposable PostgreSQL, restart, dump and separate restore. Site recovery objectives remain unverified.
4. On integrity failure stop the rehearsal, isolate the failed copy and escalate to the assigned operator and security reviewer. Preserve sanitized logs, revision, request IDs, timestamps and recovery results.
5. For rollback stop the integration project and retain the volume. Use Phase 9 commit 8f08ef5 with its own previous database. On an empty rehearsal copy only, the migration owner can run alembic downgrade 0008_scanner_trials. The downgrade refuses to discard exercise history.

Before a pilot assign support owners, agree recovery targets and rollback criteria, verify licensed controls and live integrations, review access and key custody and obtain independent security and risk review. Require separate exact-artifact release and deployment authorization. Validate runtime evidence and drift before operational acceptance.
