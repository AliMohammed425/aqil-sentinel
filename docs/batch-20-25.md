# Phases 20–25 · Governance and pilot preparation

## Release notes and setup

The 0.10.0-dev integration branch adds six read-only Governance views and a runtime advisory scenario. No new dependencies, background workers, privileges or migrations are required. Use the [WSL setup](../README.md) with migration 0011_skill_reviews and synthetic accounts. Follow the [factory walkthrough](batch-14-19.md) to exercise runtime checks. Keep operational access disabled.

The existing exercise list and signed export include report.assurance. Its as_of value is a Unix timestamp in seconds. Refresh to recompute the view. Retain signed downloads for historical comparison. The list remains scoped to the current reviewer and paginated.

## Acceptance walkthrough

| Phase and view | Exercise and expected result | Remaining validation |
| --- | --- | --- |
| 20 · Compliance Frameworks | Compare VM and container exercises. Each excludes the other platform's control. Missing observations count against coverage. The baseline is shared across both fixture frameworks. | Verify external editions, rights, control mappings and applicability with GRC. No certification claim. |
| 21 · Evidence Library | Download signed JSON. Follow the [verification steps](batch-14-19.md#local-walkthrough). The verifier recomputes the digest index and scores for new reports. | Native scanner files, independent signing custody and immutable storage. |
| 22 · Monitoring | Choose runtime advisory at submission. Complete independent reviews and record runtime. DEMO-RUNTIME links the synthetic package to the candidate and demo-runtime instance. A failed CVE check requires simulated rollback. Review becomes due 24 hours after observation. | Live correlation, continuous scheduling and alert delivery. |
| 23 · AI Governance | Check citation status, role and risk reason. The sample exception expires at the one-hour request boundary. It never grants a waiver. Evaluation stays pending. | Durable assignments, actual model evaluation, exception authorization and ISO 42001 mapping. |
| 24 · Integration Review | Compare a clean reference run with failed validation, missing runtime and runtime drift. Review [test results](test-results.txt) separately. | Independent security testing and risk owner sign-off. |
| 25 · Pilot Readiness | Verify production stays blocked after all local checkpoints pass. Review required actions by role. | Approved estate, staffed support, site recovery and independent sponsor acceptance. |

## Security and evidence review

Each digest covers canonical JSON. Benchmark, manual, advisory and inventory sections come from report.evidence. The decision comes from exercise.review. History, candidate inventory, rescan and runtime come from factory events and projections. Lineage pairs the source digest with the prepared candidate or null. Missing runtime data yields unknown drift. A rollback record preserves the failed observation until new evidence is collected in another exercise.

Analysts see their own exercises. Local Auditors have read and export access only. Admins retain the existing review boundaries. Treat exported names and exercise IDs as private. Pin the key independently. The signature authenticates the exported snapshot within the development trust boundary. It cannot prove freshness, external evidence quality or independent production approval. Use the verifier from the matching release for archived reports.

## Pilot and recovery runbook

1. Before scheduling a pilot, the sponsor must identify the approved estate, accountable leads, support contacts, change window and stop criteria. Record scope and authorization privately. Keep the pilot blocked while any prerequisite is open.
2. Operations must document recovery objectives, capture an encrypted backup and rehearse restoration into a separate environment using the [recovery runbook](lifecycle.md#recovery-and-pilot-runbook). Verify access, history and signatures before recording recovery time and data loss.
3. Security and GRC must review provider coverage, scanner evidence, framework use, tenant isolation and unresolved risks. Escalate missing evidence or failed controls to the named owner. Preserve original records and suspend the exercise on integrity failure.
4. Require separate release, deployment and production authorizations. Define a limited first cohort and observation window before any future rollout. Stop expansion on drift, missing telemetry or failed checks. Escalate to operations and security for an independently authorized rollback and renewed validation.
5. For local code rollback stop the project and preserve the volume, keys and signed exports. Use commit 3ddb786 with its own pre-batch database copy. No schema downgrade is needed. Retain this verifier for the new reports and runtime advisory scenario.
