# Phases 10–13 · Assessment and evidence review

This development increment extends v0.10.0-dev. All operational gates remain closed. New REST paths are under /api/v1/review and use the existing authenticated session, role checks, audit log and request protections. The [OpenAPI schema](openapi.json) describes request bodies. The [phase register](approval.md) tracks acceptance separately.

## Run the synthetic example

Follow the [README](../README.md) to prepare a new local Compose project, private environment file and WSL test environment. Use a fresh database and a free loopback port. The base project needs no advisory files or model service. To try the optional snapshot, activate the virtual environment and run from the project root.

    export AQIL_REVIEW_DIR="$(mktemp -d)/inputs"
    PYTHONPATH=. python tests/review_examples.py "$AQIL_REVIEW_DIR"
    chmod 755 "$AQIL_REVIEW_DIR"
    chmod 644 "$AQIL_REVIEW_DIR/advisories.json" "$AQIL_REVIEW_DIR/models.json"
    docker compose -f compose.yaml -f compose.review.yaml config --quiet
    docker compose -f compose.yaml -f compose.review.yaml up -d --build

These permissions are for generated public test data inside a private temporary parent only. For sensitive local inputs grant only the container identity read access. The override mounts the entire directory read-only. Keep only the two intended files there. Do not commit inputs. The generator requires a new directory. Its synthetic advisory expires after one day. Regenerate in a new location and recreate the app to change the mounted directory.

Sign in and choose **CVE Intelligence**. Enter CVE-0000-0000 and demo@1, then select public exposure. These are invented identifiers. The expected synthetic output is immediate review with a vendor fix of demo@2. Try another package to see unknown applicability. Under **AI Model Setup** both example profiles are blocked. AI Analyst needs a PostgreSQL inventory artifact assigned to the signed-in account. The example does not create inventory, accounts or permissions.

## Phase 10 · Local assessment reports

See [the viewer guide](phase-10.md). The viewer accepts one XCCDF result in an ARF 1.1 report and exports a local unsigned text summary alongside JSON. The summary includes the original input hash, recorded outcomes, target metadata and any expected checks requiring review. Neither export can trigger workflow actions. No native scanner ran and no licensed benchmark text ships here.

## Phase 11 · Advisory intelligence

POST /advisories accepts cve, package, exposure and criticality. Use an exact component identifier including version, distribution or build where needed for backports. The application does no version-range inference. A different identifier returns unknown. This is lookup against an operator-supplied snapshot, independent of the synthetic exercise history below the lookup form.

For host-side development set AQIL_ADVISORIES to an absolute path. The file must contain UTF-8 JSON up to 8 MiB with timezone-aware generated and expires times and up to 20,000 unique CVE entries. Inspect the generated example for the exact format. Each entry includes id, source, description and vendors. The optional CVSS score and vector must be supplied as a pair. The optional EPSS probability and epss_at date must also be paired. KEV is an optional Boolean. Unavailable metrics stay unknown. Scores and vector strings are supplied by the operator. The application does not recompute scores or verify the publisher.

Supply authoritative vendor records only. Each includes source, package and status. Optional fields are fix, backport, mitigation and no_fix. A confirmed backport requires patched or verified not affected. An absent fix is unknown unless the vendor explicitly declares no_fix. Conflicting statuses, disagreeing fixes or contradictory availability suppress the recommended fix. A stale or future snapshot never confirms a fix or a resolved state. Historical metadata and the original records remain visible for investigation.

Severity follows the project score bands. Review priority separately considers applicability, public exposure, KEV and business criticality. EPSS is shown with its timestamp. The local file hash identifies the data used, without establishing source authenticity. No live feed refresh or remediation occurs. All signed-in non-emergency roles can read this tenant-wide snapshot. Keep asset-specific evidence and credentials out of it.

## Phase 12 · Model profiles and evaluation

GET /models returns policy metadata. Admins see installed profiles and can run POST /models/{name}/evaluate. Analysts see only eligible local profiles. Auditors cannot invoke these APIs. An operator installs an absolute AQIL_MODELS file with a profiles list of at most 16 entries and 64 KiB total. Model names are unique. Each record has name, version, kind (local or cloud), purpose (evidence-review), enabled, timeout_s, max_tokens, evaluation and risk_review. References for evaluation and risk review are operator attestations. Cloud entries require a vault reference in secret_ref. Its value is never returned. This release does not resolve vault secrets or invoke cloud models.

The optional local adapter requires an approved private Unix socket. The example Compose file keeps it disabled. In a separately approved local environment, the service operator supplies AQIL_MODEL_SOCKET as an absolute .sock path and sets AQIL_LOCAL_MODEL to enabled. Restrict the socket directory to the approved service and the app. Use a local adapter isolated from network egress. There is no hostname, URL, prompt, token or command field in the browser. Removing the local switch or disabling a profile and restarting the app disables routing. Client requests cannot override the switch.

The socket contract is one newline-delimited JSON message per connection. The request contains model, version, max_tokens, task and input. Input contains facts and a citation over canonical JSON. Only aggregate flags and counts are sent. The local adapter must enforce the token budget and return exactly action and citations. The single citation must echo the supplied digest. Responses are bounded to 8 KiB with a 1–10 second configured timeout per exchange. Three synthetic checks cover manual evidence, vendor guidance and missing coverage. Each model-backed analysis also checks those cases before submitting the aggregate facts. Any unrecognized action, extra field, citation mismatch or transport failure stops the request without fallback. These are contract checks, not model quality certification.

## Phase 13 · AI Analyst

POST /analysis takes an assigned artifact UUID and an optional model name. Default rules mode is deterministic. Admin and Analyst accounts may request analysis. The server chooses inventory.get, cat.list, cve.list and evidence.list. Each read uses the existing MCP dispatcher and PostgreSQL authorization function. Temporary session-bound grants are removed in the transaction. The current account and asset scope are checked again before returning a response. The client cannot choose tools, parameters, grant tokens or operational calls.

The result contains redacted tool projections, SHA-256 references, a policy-constrained review suggestion and coverage gaps. Each list is limited to the latest 25 records. Historical CVE entries may repeat and do not prove current exposure. No records never establishes a clean assessment. A model can confirm only the permitted recommendation for the supplied facts. The response is advisory and requires human review. The JSON download is unsigned and may contain sensitive inventory identifiers. Store it privately.

## Review, tests and rollback

Use python -m pytest -q, python tests/postgres_identity.py, PYTHONPATH=. AQIL_TEST_INVENTORY_BROWSER=1 python tests/postgres_inventory.py and the browser checks in [test results](test-results.txt). The adapters use synthetic data during testing. The socket test uses an in-process test responder. No production inference provider was contacted.

For rollback stop the isolated project using the same Compose files and preserve the database and keys. Remove the optional override from the next startup and rebuild the application from d5d30f4 in a separate checkout. No new schema revision or data deletion is needed. Native licensed reports, authoritative feed provenance, actual model evaluation, deployment isolation and independent operational review remain outstanding.
