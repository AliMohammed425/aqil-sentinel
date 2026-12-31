# AQIL Sentinel v2.6 — Skills and MCP architecture
Design extension, 2026-12-31. Preserve approved v2.5 baseline, existing phase register and separate operational authorization. No new production integration is asserted.

## Separation of responsibilities
Versioned skills define methodology and evidence requirements; the model gateway and orchestrator generate structured recommendations; MCP or native adapters provide scoped tools; deterministic policy and human approval authorize actions; isolated runners execute approved plans; independent validation and immutable evidence establish results.

## Skill catalog (Phase 13)
Container/VM image hardening, CVE assessment, CVE remediation, CIS hardening, network security, IPsec validation, dependency security, database hardening, Kubernetes security, PAM security, multi-cloud security, image rebuilding, functional validation, compliance assessment, audit reporting.
Each skill must declare ID/version, owner, required evidence, input/output schema, permitted tool references, risk, test cases and review state. No arbitrary commands. Unknown, altered or unapproved skills fail closed. Skills cannot modify authorization.

## MCP modules
Container, scanner, CVE, network, database, Kubernetes, cloud, compliance, inventory, approval and audit. Logical modules may share a service initially; isolate according to risk. Native APIs and CLI adapters remain valid. Phase 4 read-only boundary remains in effect; Phase 14 and later gates must be validated before privileged calls. No credentials to the model. Enforce identity/scope, allowlists, schema validation, egress and audit independently.

## Reference package review
The separately supplied MCP lab ZIP contains a snapshot-based STDIO/HTTP server, not the live product gateway. Static review: 24 archive entries, 23 manifest SHA-256 checks matched; Python compilation passed. Five read-only tools: health_check, list_assets, list_cve_findings, list_cat_reports, list_evidence. Supplied tests are historical, not newly executed. SDK and Docker not available in review environment. Fresh dependency installation, vulnerability/secret scans, SBOM, Docker isolation, live Codex/VS Code tests remain outstanding. Lock lacks hashes and base is tag-pinned only. Single-token HTTP auth is not enterprise RBAC. Port 8000 conflicts with product if both bind it; use isolated STDIO or review alternate port and matching allowlists. Synthetic data only. Do not replace product MCP implementation with lab package or upload internal docs/credentials.

## Acceptance
Phase 13: test skill schema/version integrity, malicious content isolation, evidence traceability and unauthorized calls denied. Phase 14: test rejected/expired/modified approvals and identity scope. Phases 15–19: immutable candidate, three CIS/CVE checkpoints, separate release/deployment gates, functional validation. Phases 20–25: provenance, monitoring and independent readiness. No live operations or deployment authorized by this document.
