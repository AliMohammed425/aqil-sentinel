# Phases 14–19 · Offline factory rehearsal

## Development release notes

Version 0.10.0-dev adds signed events to existing exercises. Old plans remain readable. Start a fresh exercise to bind the recipe and scenario to a new approval. No service changes a guest, runs a scanner, publishes an image or deploys a workload.

| Phase | Local requirement and check | Outstanding work |
| --- | --- | --- |
| 14 | Bind source, recipe, evidence and scenario to the rebuild decision. Reject replay, self-approval and expired requests. | Operational grants and external signing custody |
| 15 | Download a deterministic [OCI layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md) with a data-only layer. Verify archive and manifest digests. | Isolated builds, actual inventory and Distroless compatibility |
| 16 | Inspect parent identity and target in AWS, Azure, GCP and Oracle Cloud VM plans. | Provider builds and boot tests |
| 17 | Exercise version and hardening failures for database and application fixtures. | Licensed baselines and vendor-specific patch validation |
| 18 | Quarantine failures in integrity, comparison, CIS, CVE, SBOM, secrets or functional checks. Only file integrity uses actual candidate bytes. | Independent candidate scans and workload tests |
| 19 | Require distinct reviewers, record simulated drift and identify the original parent for rollback. | Release signing, publishing, rollout, runtime assessment and recovery validation |

## Local walkthrough

1. Follow the [WSL setup](../README.md) in an isolated Compose project. Confirm migration 0011_skill_reviews. Use synthetic data only.
2. For the full exercise use an Analyst and three separate enrolled Admin accounts. Before startup set AQIL_EXERCISE_RELEASE and AQIL_EXERCISE_DEPLOYMENT in the private environment to the respective reviewer usernames. The defaults leave both actions unavailable. These settings grant no account or production privileges. If independently provisioned reviewers are unavailable, stop at validation and use the automated tests for the remaining transitions.
3. In CIS Assessments submit a reference exercise. A separate Admin reviews the digest under Approvals, prepares the candidate in the relevant factory and runs candidate checks under Validation. The archive contains exercise metadata only. VM downloads contain JSON plans. Neither should be executed.
4. Have the two assigned reviewers consider release and deployment in order. Record the runtime result as the deployment reviewer. Repeat with hardening failure to see quarantine or runtime drift to record simulated rollback. Use separate exercises for changes. The rebuild reviewer may revoke before deployment. The one-hour limit starts at submission. Recording rollback after detected drift remains possible after expiry.
5. Download the signed evidence after preparation and the corresponding candidate. Obtain the trusted key separately from the operator environment. Replace filenames and key below.

       docker compose exec -T app python -m backend.verify_exercise public-key
       python -m backend.verify_exercise verify exercise.json --trusted-key PUBLIC_KEY_HEX --candidate candidate.oci.tar

## API and security review

Use the existing authenticated exercise scope and CSRF controls. GET /api/v1/exercises/{id}/candidate returns the private download. POST /api/v1/exercises/{id}/factory accepts stage, decision and the current factory.binding. Use record for preparation, validation, runtime, rollback or revocation and approve or reject for reviews. Refresh after each transition. See [OpenAPI](openapi.json) for exact values.

Server checks restrict actions by state and identity. PostgreSQL limits the web role to reading and appending local events. Each signed event binds the preceding digest. Keep exports private because they identify reviewers. Local identity secret compromise can undermine both signature chains. A retained export and independently pinned key are needed for comparison after restoration. A valid signature gives no assurance about production compliance or the latest state of a database.

## Verification and rollback

See [observed tests](test-results.txt) and the [recovery runbook](lifecycle.md#recovery-and-pilot-runbook). Stop the isolated project and retain the volume, backup and identity secret. For application rollback use revision 1d776e7 with its own pre-upgrade database. Only on an empty rehearsal copy may the migration owner run alembic downgrade 0009_exercises. Populated history blocks downgrade. Never remove history to bypass that check.
