# AI Skills Library · Design extension v2.6

## Scope and release notes

This increment implements [draft design PR #4](https://github.com/AliMohammed425/aqil-sentinel/pull/4) at aad838e on the v0.10.0-dev code line. The [26-phase register](approval.md) remains authoritative. The signed comparison workflow adds an append-only table in migration 0011_skill_reviews. Approval decisions, application dependencies, cloud adapters and production settings remain unchanged.

Phase 13 packages 16 subject methods and the existing assigned-evidence review. The catalog separates container and VM methodology. Each record has an owner role, version, risk, evidence list, methodology, tool references, schemas, test cases, review state and SHA-256 digest. The 16 new entries have no tool grants and await method-specific testing and approval. The only usable workflow is the previously available read-only assigned-evidence review. Its schema describes the analysis inputs and recommendation within the evidence response. The UI renders plain text and preserves the current theme.

## Local setup and verification

1. Follow the [README](../README.md) in an isolated Compose project. Use a fresh volume, private keys, a free loopback port and synthetic accounts. Leave external tools and models unset. The app requires PostgreSQL at revision 0011_skill_reviews for assigned analysis.
2. Sign in as a non-emergency Admin or Analyst. Open **AI Analyst → AI Skills Library**. Expand a method to see the required evidence, review status, schemas and digest. Without assigned assets the library remains visible and no review can be submitted.
3. For a repeatable assigned-asset exercise use a built frontend, Chromium and the [PostgreSQL integration test](../tests/postgres_inventory.py). From WSL run `AQIL_TEST_INVENTORY_BROWSER=1 PYTHONPATH=. python tests/postgres_inventory.py`. This creates disposable synthetic data and exercises the existing approval, validation and recovery paths.
4. For the API, GET /api/v1/review/skills uses ai.analyze permission. POST /api/v1/review/analysis accepts artifact UUID, model and an optional skill object with exactly id, version and sha256. Send the tuple returned by the catalog. Omitting it preserves the original workflow. No client may supply tools, instructions, a destination or an approval. See [OpenAPI](openapi.json).
5. Inspect the returned skill, tool_versions, source_digests, evidence, facts and proposal. A source digest binds each result including null for missing records. Proposal citations refer to canonical aggregate facts. Per-step citations bind the named projection. Missing inputs are review gaps. No recommendation establishes a passed control.

## Security and change control

The checked-in digest binds the generated catalog and tool response schemas. A mismatch blocks catalog use, including legacy calls. Changes to schema generation may also change the digest. Review the exact differences, bump changed method or contract versions, rerun validation and obtain owner approval before changing a pin or enabling a pending workflow. The pin assumes a trusted application build. It cannot defend against replacement of both code and digest. This increment has no external skill loader, command interpreter, signed distribution or self-service approval mechanism.

Phase 4 retains its existing gateway. The four internal version 1 contracts are inventory.get, cat.list, cve.list and evidence.list. The suffix @1 identifies the application projection schema, distinct from the MCP transport protocol. Every grant is session-, artifact- and tool-scoped. The application validates result shape, field types, size, duplicate keys and artifact identity. The gateway supplies artifact scoping for list projections. Unexpected responses abort analysis. Model routing remains local with no cloud fallback. Only aggregate counts and flags cross the optional model boundary. The server checks the exact expected action and fact citation. Scope is checked again before returning. The existing audit trail records grant and read events, skill digest, selection denials after scope resolution and completion fingerprints. Earlier authentication or input failures do not generate a skill-specific record.

Phase 14 accepts no skill-generated authority. No recommendation is promoted automatically to a rebuild request. Keep the original image and require baseline CIS-CAT/CVE and inventory, explicit bound rebuild authorization, independent candidate assessment and functional checks, separate release and deployment decisions, then post-deployment CIS-CAT/CVE and drift checks. The current lifecycle remains a rehearsal. Production validation and independent acceptance remain outstanding.

## Standalone MCP lab review

The separate operator-provided package stays outside the repository. No lab code, token, snapshot, dependency or client registration is used by the product.

- All 23 SHA-256 entries matched the 24-file archive. The included manifest establishes consistency only. A limited private-key and common credential pattern check found no matches. A full secret scan remains open.
- The lock has 26 direct pins without hashes. A pins-only offline install failed because the PyJWT crypto extra required cryptography. The isolated resolver needed cryptography 51.0.1, cffi 2.1.1 and pycparser 3.12 in addition. The first virtual environment attempt also exposed a temporary filesystem execution restriction. The successful test used a disposable executable tmpfs for the virtual environment and python -m pip. No host installation of the lab SDK was required.
- A local CycloneDX-format inventory covers 29 downloaded wheels. All 29 SHA-256 values matched non-yanked PyPI release files. Public release metadata flagged advisory records for [mcp 1.29.0](https://pypi.org/pypi/mcp/1.29.0/json) and [PyJWT 2.13.0](https://pypi.org/pypi/PyJWT/2.13.0/json). Counts may include aliases. Applicability and remediation are unresolved. Require a reviewed complete hash lock, base digest, dependency retest, image scan and full SBOM before considering future use.
- The lab Compose mapping conflicts with product port 8000. The server also restricts Host to localhost or 127.0.0.1 on 8000. No lab port was published. Its HTTP server and SDK client communicated over container loopback only. STDIO relies on the process boundary. HTTP uses one bearer secret, rejects bad authentication and unapproved host or origin, and lacks per-user roles. No production identity integration was tested.
- Only health_check, list_assets, list_cve_findings, list_cat_reports and list_evidence were reported. The snapshot is shared within the lab scope. Negative checks include unknown tools, invalid pagination and outside-scope assets. Audit records contained event, outcome, tool and time. Missing actor attribution, external retention and tamper protection prevent reliance on these logs as product audit evidence.

### Reproduction boundary

Inspect the supplied archive privately before extraction. Verify SHA256SUMS and the synthetic fixture. In a separate staging area download only reviewed binary wheels for Python 3.12. Use an immutable local Python 3.12-slim image ID and a disposable container with network none, no ports, user 10001, read-only root and input mounts, all capabilities dropped, no new privileges, 96 PID limit and 512 MiB memory. Mount only the lab at /lab and wheels at /wheels. Provide a 256 MiB writable temporary filesystem at /tmp for the virtual environment, with nosuid and nodev. Do not mount the Docker socket or product checkout. Set HOME=/tmp and PYTHONDONTWRITEBYTECODE=1. Run inside the container from /lab after dependency review.

    python -m venv /tmp/v
    . /tmp/v/bin/activate
    python -m pip install --no-index --find-links=/wheels -r requirements.lock
    python -m pip check
    python -m unittest discover -s tests -v
    python scripts/test_local_http.py

The supplied Compose configuration was parsed only. No published-port Compose lab, live editor integration or real infrastructure was exercised. Do not enable this lab as a product adapter.

## Rollback and acceptance

For rollback follow the signed comparison procedure below. Retain the reviewed source revision for historical digest checks.

- [x] Check catalog integrity, role restrictions, altered selections, invalid results and unsupported citations.
- [x] Verify synthetic tool permissions, scope revocation, grant cleanup and browser presentation.
- [ ] Obtain independent review and test evidence for each additional method before activation.
- [ ] Resolve lab dependency and identity findings before any further integration decision.
- [ ] Keep production authorization and independent operational validation separate.

See [observed results](test-results.txt).

## Reviewing synthetic examples

Phase 13 adds three examples for each pending method. Open **AI Analyst → AI Skills Library**, expand a pending entry, and switch between missing, conflicting and matching evidence. The comparison shows one illustrative observation per evidence requirement. Missing and conflicting examples vary the last observation while keeping the others constant. No assigned inventory or model profile is needed.

GET /api/v1/review/skills returns the existing catalog plus an examples object keyed by method ID and scenario. The example download contains the skill reference, a synthetic marker, scenario, comparisons and SHA-256. To verify consistency, remove the top-level sha256 and apply backend.assessment.fingerprint to the remaining JSON. Anyone can recompute this checksum. It provides no signer identity, approval or assurance of compliance.

The comparison uses exact canonical JSON equality against fixed synthetic values. This detects missing observations, type differences and deviations within the illustrated cases. It does not assess real vendor applicability, validate a signature, measure network behavior or interpret a licensed benchmark. Ordered lists are compared in order. The examples are separate from the signed exercise history and cannot be submitted to the approval workflow. Pending methods retain empty tool permissions. No example accepts input, issues an MCP grant, calls a model or changes inventory.

Run python -m pytest -q tests/test_review.py for the comparison tests. Repeat the PostgreSQL browser walkthrough above to check scenario changes and download. The original example viewer is stateless. The signed comparison workflow below stores separate records.

## Signed comparisons and independent review

Phase 13 now supports selecting a separate synthetic condition for each evidence requirement across all 16 pending methods. An independent Admin can check a saved result. The comparison service performs exact fixture comparisons and produces deterministic evidence collection or discrepancy review suggestions. It has no model, MCP, infrastructure or authorization calls. Reproduction records agreement with a synthetic comparison, including any missing evidence or conflicts. It grants no operational permission and changes no skill status.

### Walkthrough

1. Back up the database and preserve the identity key separately. Use the README setup in a fresh project with two distinct synthetic user identities. The migration service applies 0011_skill_reviews and provisions SELECT and INSERT for the local app role. Verify readiness before use.
2. As an Analyst or Admin, open **AI Analyst → Synthetic skill reviews**. Select a method, then choose Matching, Missing or Conflicting independently for every requirement. Select **Save synthetic comparison**. The server reconstructs observations from the pinned catalog and fixture values. No free-form fields or caller-supplied evidence are accepted.
3. Inspect **Signed history**. Each follow-up cites the canonical SHA-256 of the corresponding check. Analysts can see only their own comparisons. Admins and Auditors can read local tenant history. Auditors cannot submit or check results. Emergency sessions are excluded.
4. A different Admin can record reproduction or request revision once. Reproduction requires the same signed record, current method digest and independently recomputed comparison. A revision requires a fresh submission. Previous observations and reviewer decisions remain intact.
5. Download the signed comparison. Protect downloads as they include operator names. Obtain the public key from the trusted instance separately. Use the matching software revision with the project virtual environment active.

       docker compose exec -T app python -m backend.verify_skill_review public-key
       python -m backend.verify_skill_review verify comparison.json --trusted-key PUBLIC_KEY_HEX

The verifier checks the export signature, signed trial, optional second signature, distinct reviewer, digest binding and reconstructed checks and citations. A signed pending export may predate a later check. Consult the current database for the latest decision. All signatures use a separate key label derived from the development identity secret. They attest to server records, not personal possession of a signing key. Compromise of the identity secret compromises these signatures. Production signing custody and independent operational testing are outstanding.

### API and recovery

GET /api/v1/review/trials returns ten records per page with an offset parameter. POST to the same path takes the exact skill reference and a conditions array in required_evidence order. POST /api/v1/review/trials/{id}/check takes the trial binding and a verdict of reproduced or needs_revision. GET /api/v1/review/trials/{id}/export returns a private JSON attachment. See [OpenAPI](openapi.json) for request bodies.

On verification failure preserve the original records and keys and stop the rehearsal. Follow the [recovery procedure](lifecycle.md#recovery-and-pilot-runbook). To roll back the feature, stop the isolated stack and use commit 3e2568a with its own pre-migration database copy. Only on an empty rehearsal copy may the migration owner run alembic downgrade 0010_factory. Nonempty review history blocks downgrade. Retain this revision for verifying existing exports.

### Acceptance checklist

- [x] Exercise all method references and check evidence-record citations.
- [x] Reject unrecognized conditions, injected fields, self-review, wrong decisions, stale bindings and repeat decisions.
- [x] Check read-only Auditor and scoped Analyst access, offline signature verification and tamper rejection.
- [x] Verify separate browser identities, mutation protection and restored signatures on disposable PostgreSQL.
- [ ] Independent acceptance of the methods and any operational use remain separate decisions.
