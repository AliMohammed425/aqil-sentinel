# Approval register and acceptance checklist

| Phase | Version | Decision |
|---|---|---|
| 0 | Design v2.5 | Approved by user 2026-12-30 |
| 1 | v0.1.0 | Approved by product owner 2026-12-31 (reviewed commit `d761103`) |
| 2 | v0.2.0-dev | Accepted by product owner 2026-12-31 (reviewed commit `379e797`) |
| 3 | v0.3.0-dev | Accepted by product owner 2026-12-31 (reviewed commit `31044b0`) |
| 4 | v0.4.0-dev | Accepted by product owner 2026-12-31 (reviewed commit `0136cbb`) |
| 5 | v0.5.0-dev | Accepted by product owner 2026-12-31 (reviewed commit `85ef45b`) |
| 6 | v0.6.0-dev | Accepted by product owner 2026-12-31 with live cloud validation deferred (reviewed commit `a817d15`) |
| 7 | v0.7.0-dev | Accepted by product owner 2026-12-31 (reviewed commit `e26ceb4`) |
| 8 | v0.8.0-dev | Accepted by product owner 2026-12-31 (reviewed commit `2439d8a`) |
| 9 | v0.9.0-dev | Accepted 2026-12-31 at `85572d1`. Live validation deferred |
| 10–25 | v0.10.0-dev integration | Continuous development authorized 2026-12-31 without intermediate acceptance pauses |

## Phase 7 acceptance

The [private infrastructure adapters](phase-7.md) use synthetic pages in the web application. See [validation evidence](test-results.txt). Live infrastructure discovery remains unverified. The Phase 6 deferral applies to public cloud validation only.

## Phase 6 acceptance

The [public cloud bindings](phase-6.md) provide local contract checks for AWS, Azure, GCP and Oracle Cloud. See [test results](test-results.txt). No live provider has been accepted. Live validation remains deferred for all four providers.

## Phase 5 acceptance

See [contract scope, security review and rollback](phase-5.md) and [test results](test-results.txt). No live providers are connected.

## Sequential roadmap

The owner requested Phases 5 through 25 on 2026-12-31. The review criteria below summarize Master Design v2.5 section 17. Validation remains required for each package. The request does not approve releases, cloud access or deployment.

| Phase | Review criterion |
|---|---|
| 5 · Provider framework | Mock adapter contract tests pass |
| 6 · Public cloud adapters | Verify read-only inventory for each provider |
| 7 · Private and on-premises adapters | Verify discovery for each supported adapter |
| 8 · Image inventory | Verify durable history and scope isolation |
| 9 · Multi-scanner engine | Retain raw reports and show coverage errors |
| 10 · CIS assessments | Verify version-specific checks and manual evidence |
| 11 · CVE intelligence | Distinguish known, unknown and conflicting findings |
| 12 · AI model gateway | Test model evaluation and prevent cloud fallback in local-only mode |
| 13 · AI security agent | Reject unsupported citations and arbitrary actions |
| 14 · Human approvals | Block rejected, expired and modified plans |
| 15 · Container images | Preserve originals and sign candidate provenance |
| 16 · VM images | Verify candidate builds per supported provider |
| 17 · Database and software hardening | Verify vendor patches and version-specific tests |
| 18 · Rescanning | Show failed checks block release |
| 19 · Release and deployment | Verify artifact-specific approvals, runtime audit and rollback |
| 20 · Compliance | Review applicability and evidence requirements |
| 21 · Evidence and reporting | Trace original evidence and enforce read-only Auditor access |
| 22 · Monitoring | Link new CVEs to affected images and instances |
| 23 · AI governance | Test exception expiry and model oversight |
| 24 · Integration and security | Verify mandatory tests and obtain owner risk decisions |
| 25 · Pilot and production | Obtain independent production acceptance |

## Phase 4 acceptance

The [MCP gateway](phase-4.md) offers a disabled-by-default registry, diagnostic discovery and four scoped read tools. Privileged calls remain blocked. See [validation evidence](test-results.txt) for the tested protocol subset. No external server, credential transfer or production rollout is authorized.

## Phase 3 acceptance

The owner authorized reuse of the Phase 3 database implementation. See the [storage requirements, review, rollback and checklist](phase-3.md) and [validation evidence](test-results.txt). Operational features remain disabled.

## Phase 2 acceptance

The owner selected reuse of the React and Next.js implementation with local user creation. See [requirements, security review, checklist and rollback](phase-2.md) and [validation evidence](test-results.txt). Live gateway testing remains open. No release or deployment authorized.

## Phase 1 history

| Acceptance item | Result |
|---|---|
| Runnable API and health/version/status endpoints | Passed |
| Dark navigation and module placeholders | Passed in Chromium, including locked Scan Center |
| Refresh and invalid service responses | Passed in Chromium on 2026-12-31 |
| Phase gating and no privileged endpoints | Passed |
| Initial migration and rollback | PostgreSQL upgrade passed. SQLite upgrade and rollback passed. PostgreSQL rollback untested |
| PostgreSQL actual connection and Compose startup | Passed on isolated PostgreSQL 17.12 at 0001_foundation |
| React/Next.js stack | Static HTML in Phase 1. React and Next.js selected for Phase 2 |
| Persistent audit logging, authentication, full inventory | Deferred per roadmap |

See [validation evidence](test-results.txt).

### Phase 1 release notes

The 2026-12-31 update prevents stale dashboard refreshes and misleading success indicators on invalid responses. Chromium assertions preserve the content security policy. Docker builds now allow only required source and configuration files.
Readiness now rejects unexpected migration revisions. Static serving and frontend image contents are limited to the three dashboard files. Browser screenshots are opt-in.

Initial runnable application, responsive charcoal/cobalt navigation, live health/status, 26-phase register, initial migration, local deployment configuration, API contract and tests. No real scanners, integrations or image operations. No production deployment authorized.

### Phase 1 security review
Local-only unauthenticated service; no operational endpoints or real security data. Basic security response headers and request correlation. No credential defaults. No production TLS, identity, durable audit trail, tenant isolation, or dependency vulnerability certification yet. Do not expose to a network. Dependency pins are not a full transitive lock or security review. Docker base and database images are not digest-pinned for this development build.

## Phase 8 acceptance

- [x] Verify local and GitHub phase branches through Phase 7 before development.
- [x] Verify history after restart and restore, scoped versions, hidden links and revocation.
- [x] Exercise Chromium navigation and local Compose readiness.
- [x] Owner accepted [image inventory](phase-8.md) on 2026-12-31. See [results](test-results.txt).

## Phase 9 offline trial review

- [x] Verify selected fixture profiles and linked repeats in [Scan Center](phase-9.md).
- [x] Display stale, missing, partial, interrupted and unsupported coverage.
- [x] Check operator isolation, append-only storage and exact fixture recovery.
- [ ] Validate real adapter behavior and native report retention. Live execution is disabled.
- [x] Owner accepted Phase 9 with live validation outstanding.

## Continuous development review

The owner removed intermediate development pauses on 2026-12-31. Phases 10–25 remain unaccepted. See [validation matrix](lifecycle.md) and [local results](test-results.txt).

- [x] Keep live actions disabled and exercise local assessment, independent review and signed export.
- [x] Verify rollout remains blocked on incomplete evidence.
- [x] Preserve synthetic review history across PostgreSQL backup and restore.
- [ ] Resolve outstanding items per phase in the matrix.
- [ ] Complete independent security, risk and production review before any rollout.

### Phase 10 local review progress

- [x] Compare compatible synthetic XCCDF results and block mismatched metadata in Chromium.
- [x] Detect expected rules absent from both reports and match local evidence digests while preserving manual review.
- [ ] Validate authorized native samples and manual evidence against applicable licensed profiles. See [viewer scope](phase-10.md).

## Phases 10–13 · Local batch validation

[Setup, requirements, security review and rollback](batch-10-13.md) · [Observed results](test-results.txt)

- [x] Phase 10 · Read one synthetic ARF result, reject ambiguity and verify whole-file digest in text export.
- [x] Phase 11 · Distinguish stale, unknown, conflicting, explicitly unfixed and vendor-backed records. Keep severity separate from priority.
- [x] Phase 12 · Enforce local-only routing, model eligibility, evaluation, response validation and denial without fallback.
- [x] Phase 13 · Verify scoped MCP projections, temporary grant removal, evidence citations and revocation during local analysis.
- [ ] Validate licensed native scanner samples, authorized advisory data and operator-approved model service. Complete independent review before operational use.

Development approval remains continuous. These results record local validation only.

## Phases 14–19 · Local validation checklist

- [x] Phase 14 · Verify bound decisions, expiry, revocation and replay denial.
- [x] Phase 15 · Check deterministic OCI fixture and candidate tamper rejection.
- [x] Phase 16 · Exercise all four provider plan formats.
- [x] Phase 17 · Check simulated hardening and version mismatch handling.
- [x] Phase 18 · Validate quarantine and signed history recovery.
- [x] Phase 19 · Test reviewer separation, clean runtime and rollback after drift.
- [ ] Complete the live checks and security review for operational use listed in the [batch guide](batch-14-19.md).
- [ ] Record owner acceptance separately. Continuous development authorization remains in effect.

## Phases 20–25 · Development review

- [x] Phase 20 · Verify platform exclusions and missing-evidence handling in synthetic coverage.
- [x] Phase 21 · Verify signed report digests and reject an inconsistent score even with a valid test signature.
- [x] Phase 22 · Link a synthetic advisory to the runtime instance, require rollback and check review deadlines.
- [x] Phase 23 · Check simulated exception expiry, citation status and open risk reporting.
- [x] Phase 24 · Exercise role restrictions, invalid inputs, signature failures and checkpoint outcomes.
- [x] Phase 25 · Document pilot responsibilities and verify that a successful local rehearsal leaves production blocked.
- [ ] Verify framework rights and applicability, native evidence, ongoing monitoring and model oversight.
- [ ] Complete independent security review, residual risk acceptance, site recovery and staffed pilot validation.
- [ ] Record product owner and separate production decisions. No operational approval is implied.

See the [batch guide](batch-20-25.md) for test scenarios and remaining work.
