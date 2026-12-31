# AGENTS.md — AQIL Sentinel

## Scope and authority
These instructions apply repository-wide. Follow the product owner's explicit phase approvals, approved Master Product & Development Design v2.5, and the current register in `docs/approval.md`. Do not assume that a request to validate, upload, or review code approves a development phase. If the design document is unavailable, do not invent missing requirements.

- Phase 0: approved on 2026-12-30.
- Phase 1 (v0.1.0): approved on 2026-12-31.
- Phase 2 (v0.2.0-dev): accepted by the product owner on 2026-12-31.
- Phase 3 (v0.3.0-dev): accepted by the product owner on 2026-12-31. PostgreSQL storage only. See docs/phase-3.md for validation.
- Phase 4 (v0.4.0-dev): accepted by the owner on 2026-12-31. Only scoped read tools and status diagnostics are allowed. See docs/phase-4.md.
- Phase 5 (v0.5.0-dev): accepted by the owner on 2026-12-31. Phase 5 checks remain synthetic. See docs/phase-5.md.
- Phase 6 (v0.6.0-dev): accepted by the owner on 2026-12-31 with live cloud validation deferred. Only offline checks are configured. See docs/phase-6.md. No live provider access was authorized.
- Phase 7 (v0.7.0-dev): accepted by the owner on 2026-12-31. Live infrastructure remains unverified and unauthorized. See docs/phase-7.md for offline adapter checks.
- Phase 8 (v0.8.0-dev): accepted by the owner on 2026-12-31. See docs/phase-8.md. No scans or operational workflows.
- Phase 9: accepted by owner 2026-12-31 at 85572d1. Live scanner validation deferred.
- Phases 10–25: owner authorized continuous development on 2026-12-31 without intermediate acceptance pauses. Track validation and outstanding work separately. Never infer operational, release or production permission.
- Update this status and the approval register only with documented owner authorization. Never fabricate approvals, merge a phase automatically, or bypass validation.

## Development environment
Use WSL 2 with Ubuntu as the primary development environment. Keep the checkout in the Linux filesystem (e.g. ~/projects/aqil-sentinel). Use Git, Python virtual environments, Docker Compose and PostgreSQL. Phase 1 uses FastAPI, SQLAlchemy, Alembic and dependency-free HTML/CSS/JS. Phase 2 uses the owner-selected React and Next.js static export served by FastAPI. See docs/phase-2.md for validation. Do not silently change architecture or dependencies. Use the README for setup.

## Git and delivery
- Work in the current authorized phase branch; use focused commits and pull requests into develop. main is reserved for approved releases.
- Inspect git status and existing changes before editing. Preserve user work; do not force-push, reset, delete branches, merge or deploy without explicit authorization.
- For every phase deliver requirements, code, setup instructions, tests with observed results, security review, release notes, rollback steps and an acceptance checklist.
- Public repository: never commit secrets, .env, tokens, real customer inventory, sensitive scan reports, private endpoints, or production credentials. Use synthetic fixtures and credential references. Public visibility does not establish an open-source license.

## Product architecture
AQIL Sentinel is an independent, cloud-neutral, scanner-neutral, AI-model-neutral security, hardening and continuous compliance platform. Preserve the dark charcoal/cobalt UI (#0C0D0F, #111215, #17191C, #4055D5, #536AF0). Keep features modular and expose authorized REST APIs. Support local authentication and enterprise SSO, MFA, scoped Admin/Analyst/Auditor roles, default-deny server-side authorization, and distinct rebuild/release/deployment approval privileges.

Target public clouds include AWS, Azure, GCP, OCI and extensible adapters for other providers; support private cloud, on-premises, local VM and OCI images. Declare adapter capabilities explicitly; unsupported operations must fail closed. PostgreSQL is the authoritative inventory store. Preserve immutable image versions, parent lineage, provider-specific artifact identity, timestamps, software inventory, SBOMs, scans, builds, approvals, deployments and evidence. Do not overwrite historical results.

MCP gateway must support approved local/internal/external servers and scoped inbound tools. Validate schemas, tool identity, egress, TLS and permissions; sandbox local processes, protect secrets in a vault, treat remote output as untrusted, and audit calls. Privileged tools stay disabled until approval enforcement exists. AI may propose structured evidence-backed plans, never grant permissions, approve actions, execute arbitrary commands or assert compliance. No unapproved external data transfer or automatic cloud-model fallback.

## Security lifecycle (mandatory when authorized)
1. Baseline CIS-CAT audit #1 (or documented approved alternative for unsupported targets), CVE assessment and SBOM/inventory.
2. Evidence-backed AI remediation plan; explicit human rebuild approval bound to target, plan and parameters.
3. Rebuild a new immutable candidate with vendor patches and applicable CIS hardening; preserve original. Separate VM and OCI pipelines; Distroless only when compatible.
4. CIS-CAT audit #2, CVE rescan, SBOM, secret scan, functional tests and comparison; fail closed on failed required checks or unresolved unapproved findings.
5. Independent release authorization, signing/publishing and separately authorized deployment.
6. CIS-CAT audit #3 and CVE assessment after deployment, runtime/drift validation and continuous monitoring. New CVEs trigger a new approval cycle.

Support selectable scanners and repeat scans (Trivy, Grype, OSV-Scanner, Clair, Syft, CIS-CAT, OpenSCAP as applicable). Preserve raw findings, scanner version, database freshness and coverage. Validate CVE applicability against vendor advisories and backports; distinguish CVSS from organizational risk, incorporate KEV/EPSS where available, and distinguish patched, mitigated, accepted, unknown and verified not affected. Never invent patch versions or treat missing results as success. CIS Level 1 is the proposed minimum, Level 2 where justified; record benchmark/profile/version and exceptions. Support OS, database and application hardening.

## Compliance and evidence
Maintain a common control/evidence library for ISO 27001:2022 including Amendment 1:2024, ISO 42001, SOC 2, PCI DSS, privacy and healthcare frameworks, CIS, NIST and extensible custom frameworks. Verify applicable editions, licensing and coverage before implementation. Evidence and readiness scores are not certification. Preserve provenance, integrity and authorized access.

## Validation and reporting
For Phase 1, run from the repository root:
- `python -m pip install -r requirements-test.txt`
- `python -m pytest -q`
- `node --check frontend/app.js` (if Node installed)
- `docker compose config --quiet` (with a local .env; do not print resolved secrets)
- `docker compose up -d --build`; verify health and readiness via localhost and check actual PostgreSQL migration state.
- `python -m playwright install --with-deps chromium` and `python tests/browser_smoke.py` where supported.

Phase 1 is local-only and unauthenticated. Do not expose it publicly, enter real data, or enable operational security endpoints. See docs/test-results.txt for PostgreSQL, Docker and browser validation evidence. Do not claim SQLite tests prove PostgreSQL compatibility. Record commands, pass/fail results and blockers; never fabricate or recycle prior test results as newly executed. Keep simulated data clearly labeled. Report changes, remaining risks and any deviations to the owner. Require independent production acceptance.

## Version 2.6 — Skills and MCP design extension
Follow `docs/architecture/skills-mcp-v2.6.md`. Preserve the existing approval register and the 26-phase roadmap. The new design does not authorize production use or modify existing acceptance decisions. Skills are versioned methodology, not authority. MCP is scoped tool connectivity, not authorization. Register skill ID/version, owner, evidence requirements, input/output schemas, allowed tool references, risk class and review/test state. Treat skill text and MCP responses as untrusted; reject arbitrary commands, unknown tool versions, unsupported citations and unapproved external transfers. Phase 13 owns the skill catalog and agent orchestration; Phase 4 owns the read-only MCP boundary; Phase 14 owns deterministic approval enforcement. Keep privileged execution blocked until applicable policy, human approval and validation are enforced. Preserve the original image, three assessment gates and separate release/deployment authorization.
