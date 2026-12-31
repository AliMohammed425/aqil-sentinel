# Approval register and acceptance checklist

| Phase | Version | Decision |
|---|---|---|
| 0 | Design v2.5 | Approved by user 2026-12-30 |
| 1 | v0.1.0 | Submitted for review; not approved |
| 2–25 | — | Locked |

| Acceptance item | Result |
|---|---|
| Runnable API and health/version/status endpoints | Passed |
| Dark navigation and module placeholders | Passed in Chromium, including locked Scan Center |
| Phase gating and no privileged endpoints | Passed |
| Initial migration and rollback | PostgreSQL upgrade passed. SQLite upgrade and rollback passed. PostgreSQL rollback untested |
| PostgreSQL actual connection and Compose startup | Passed on isolated PostgreSQL 17.12 at 0001_foundation |
| React/Next.js stack | Provisional deviation; review required |
| Persistent audit logging, authentication, full inventory | Deferred per roadmap |

See [validation evidence](test-results.txt). Owner acceptance and frontend stack decision remain pending.

## Release notes
Readiness now rejects unexpected migration revisions. Static serving and frontend image contents are limited to the three dashboard files. Browser screenshots are opt-in.

Initial runnable application, responsive charcoal/cobalt navigation, live health/status, 26-phase register, initial migration, local deployment configuration, API contract and tests. No real scanners, integrations or image operations. No production deployment authorized.

## Security review
Local-only unauthenticated service; no operational endpoints or real security data. Basic security response headers and request correlation. No credential defaults. No production TLS, identity, durable audit trail, tenant isolation, or dependency vulnerability certification yet. Do not expose to a network. Dependency pins are not a full transitive lock or security review. Docker base and database images are not digest-pinned for this development build.
