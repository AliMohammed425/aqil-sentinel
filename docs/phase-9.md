# Phase 9 · Offline scanner trials · v0.9.0-dev

The first increment of the multi-scanner engine exercises selection, history and retry behavior on a fixed synthetic image. Real adapter execution and validation with native scanner reports remain outstanding. Live operations stay disabled.

## Local review

Use the README setup with a fresh Compose project. The expected migration is 0008_scanner_trials. Sign in as an Admin or Analyst and open **Scan Center**.

1. Select a checkpoint and one or more profiles. Trivy and Grype simulate package matching, OSV-Scanner simulates dependency coverage and Syft represents inventory. Clair always reports unavailable.
2. Choose **stale** with Trivy and Syft. Run an offline trial. Trivy shows a feed gap while the inventory fixture can complete. Expand a result to inspect the raw synthetic JSON and digest.
3. Repeat the trial. Check that the ID changes, the parent points to the original and both records remain available. A repeat uses the original selection and scenario. A different selection creates a separate trial.
4. Verify **interrupted**, **partial** and **missing-manifest** with OSV-Scanner. No missing result counts as a successful assessment. A completed fixture has no compliance meaning.

## Contract and security review

GET /api/v1/scanner-trials returns the signed-in operator's history in pages of 20 with offset and more. POST to the same path records a trial. POST /api/v1/scanner-trials/{trial}/repeat creates a child. See [schema](openapi.json). Each POST creates a distinct attempt. Refresh history after an uncertain response before retrying.

The API checks the current session and role. Emergency accounts are excluded. Auditors cannot create or repeat trials. History and parent lookup are scoped by tenant and operator in application queries. PostgreSQL policies restrict the web role to the local tenant. No arbitrary targets, paths, command arguments, uploads or secrets are accepted. No scanner binaries run. The image digest identifies a fixture string. Tool and feed versions are synthetic.

The PostgreSQL table is separate from image inventory, scan results and evidence. A trigger blocks updates, deletes and truncation. Each insert and audit event share a transaction. SHA-256 detects accidental report changes and is not a digital signature. SQLite is for tests only. No production storage limits or retention policy have been validated.

## Rollback

Stop the Phase 9 project and preserve its volume, keys and backup. Run the accepted Phase 8 branch against its previous database. On an empty test copy only, the migration owner can run alembic downgrade 0007_inventory_reads. The downgrade refuses to discard stored trials. Never clear history to bypass this guard.
