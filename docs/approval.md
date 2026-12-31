# Approval register and acceptance checklist

| Phase | Version | Decision |
|---|---|---|
| 0 | Design v2.5 | Approved by user 2026-12-30 |
| 1 | v0.1.0 | Approved by product owner 2026-12-31 (reviewed commit `d761103`) |
| 2 | v0.2.0-dev | Accepted by product owner 2026-12-31 (reviewed commit `379e797`) |
| 3 | v0.3.0-dev | Accepted by product owner 2026-12-31 (reviewed commit `31044b0`) |
| 4 | v0.4.0-dev | Accepted by product owner 2026-12-31 (reviewed commit `0136cbb`) |
| 5 | v0.5.0-dev | Development authorized 2026-12-31. Acceptance pending |
| 6–25 | — | Requested in sequence on 2026-12-31. Each phase awaits acceptance of its predecessor |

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
