# Phase 2 · Identity and access

Development build 0.2.0-dev for local review. Master Design v2.5 sections 7, 17 and 21 govern this increment. No Phase 3 inventory or operational endpoints. The owner selected reuse of the existing React implementation. React 19 and Next.js 16 provide the dashboard, backed by the FastAPI identity API.

## Enrollment and recovery

Follow the [setup](../README.md). Only on a fresh, empty installation run `python -m backend.bootstrap_local` from the WSL project root. It creates a mode 0600 file before the database transaction. Check the command result. Existing files and accounts are never overwritten. Bootstrap refuses a nonempty account table. A failed command can leave an unusable enrollment file. Only distribute tokens after successful setup.

Use a private WSL terminal to read your own line in `~/.aqil-phase10-enrollment.txt` for a new integration project (the Phase 2 branch uses `~/.aqil-phase2-enrollment.txt`). Hand off each token separately and remove the file after enrollment. Bootstrap assigns aqil-admin to Admin, aqil-audit to Auditor and aqil-oper to Analyst. Use only synthetic credentials. Tokens expire after 24 hours.

For browser activation open http://localhost:8000 and choose **Activate a new account**. Enter the username and individual one-time password. Scan the QR code in your authenticator or expand the manual setup key. Both contain the same private MFA secret. Do not share or save a screenshot. Set a password. Enter the current code within ten minutes. Save the recovery token securely, confirm, then wait for the next authenticator code. Admins can open **Local Users** to create users, reset enrollment, edit scope, disable accounts or revoke sessions. **Audit log** lists verified identity events. The public **Service overview** exposes development health and the locked roadmap only.

For CLI activation run `docker compose run --rm --no-deps app python -m backend.enroll aqil-admin` with the intended username. Use the one-time password, choose a different password of 15–256 characters and enter the displayed setup key into an authenticator. Verify a six-digit code and store the returned recovery token privately. Wait for the next code before login. A recovery token substitutes for a code once with the password and revokes existing sessions. Ask another Admin for an enrollment reset to replace a lost factor. No unauthenticated recovery or SSO bypass. If every Admin loses access there is no automated unlock.

## API

Use localhost on port 8000. See [OpenAPI](openapi.json). Paths below are relative to /api/v1/identity. Browser writes require the same origin and X-AQIL header set to 1. Send JSON, never URL credentials. POST enroll/start validates the enrollment token and returns a setup key and encrypted challenge. POST enroll/finish consumes a valid challenge with a new password and current code. Both routes share a rate limit. POST login accepts username, password and code. Keep recovery and setup material private.

- GET me returns the current identity, scope, method and expiration. POST logout invalidates the server session.
- Admin GET users lists local tenant identities. POST users takes username, email, role, optional assets, Unix expiry and emergency flag. Save the returned enrollment token once. POST users/{name} takes action disable, revoke, reset or scope. Include assets for scope. Changes revoke sessions. Self-administration is denied. Disabled local accounts have no automated reactivation.
- Admin GET audit verifies and returns the most recent 100 signed events. Emergency accounts are local Admin identities limited to one hour with five-minute sessions, no assets, a warning log on login and restricted actions against non-Admins. No emergency login in SSO-only mode.
- Scans, AI, rebuilds and approvals are covered by policy tests only. Separate release and deployment grants remain unavailable. Empty asset scope grants nothing. No UI or API enables locked operations.

## Federation contract

Default local mode performs no provider calls. Use sso or hybrid only with an approved gateway. Configure GATEWAY_ISSUER (exact HTTPS issuer), GATEWAY_AUDIENCE (unique to this application), GATEWAY_PUBLIC_KEY (base64 of RSA public PEM), GATEWAY_GROUPS (JSON object mapping exact group strings to Admin, Analyst or Auditor), and a random SCIM_TOKEN of at least 32 characters. Use single quotes for JSON in .env. Recreate the app after changes. Protect gateway traffic with TLS outside local testing. No public listener is provided.

The approved gateway handles SAML, OIDC, LDAPS and provider-specific federation. POST exchange accepts an assertion field containing an RS256 JWT with iss, aud, sub, iat, exp, unique jti, amr containing mfa, and groups. Maximum lifetime is 300 seconds. Tenant is fixed to local. Single-use assertions create or update namespaced JIT identities. Conflicting or missing mapped roles deny access. No password is issued for SSO identities.

A dedicated Bearer service credential can only provision via the SCIM subset at scim/v2/Users. POST or PUT /{id} with the core User schema, userName, active, optional externalId matching sub, and groups containing value strings. DELETE /{id} disables the account. Use the returned id. This requires a gateway adapter for full replacements. No PATCH, discovery or provider redirect flow. Send deactivation events promptly. Otherwise access persists up to assertion expiration. Test with approved provider fixtures before enterprise acceptance.

## Review and validation

- Argon2id hashes, encrypted TOTP seeds, one-use recovery and code replay checks. Keep the development encryption key outside Git. Environment injection is local-only. No managed vault or key rotation.
- Random server sessions expire after 30 minutes or earlier account expiry. Secure, HttpOnly, SameSite Strict cookies. Login limit of six attempts per username and 50 per source per five minutes. Docker networking may group clients under one source.
- Per-record HMAC detects audit edits. Database administrators can still delete records. No immutable external audit archive. Preserve the key and database together during backup. Synthetic testing does not certify security.
- Build the static export per README. Run `python -m pytest -q`, `python tests/postgres_identity.py`, `python -m playwright install chromium` and `PYTHONPATH=. python tests/browser_identity.py`. The PostgreSQL test launches an isolated disposable container. The Chromium test uses temporary SQLite. Run `python tests/browser_smoke.py` for service health and phase gates.
- Acceptance checks include invalid password/MFA, replay, expiry, session revocation, disabled identities, mandatory SSO, group mapping, wrong issuer/audience/signature, SCIM deprovisioning, role and asset denial, emergency restrictions and audit tampering. Live gateway integration remains unverified.
- Rollback requires stopping the app, retaining the current data and key, and restoring a matching pre-upgrade backup with the prior code in isolation. Avoid downgrading populated databases. The migration refuses to restore plaintext MFA secrets. No production rollout or release is authorized.

## Review checklist

- [x] Local CLI enrollment, encrypted TOTP storage, API session lifecycle and recovery tested with synthetic accounts.
- [x] Negative permission and authentication tests passed. Synthetic signed gateway exchange and SCIM deactivation verified.
- [x] React and Next.js selected. Dashboard sign-in and user management implemented.
- [ ] Verify approved gateway configuration and actual provider lifecycle before enterprise use.
- [x] Owner accepted Phase 2 on 2026-12-31. See the [register](approval.md) for later decisions.

## Release notes · 2026-12-31

Adapted the local Phase 2 implementation at 0f9b622 to the approved Phase 1 branch at 18a1496. Its previous checkout's acceptance record does not apply. This build adds the identity schema, scoped role checks, local enrollment and administration, gateway exchange and React static dashboard. Bootstrap now checks for existing accounts inside its transaction and serializes PostgreSQL provisioning. The build context excludes local data. Dashboard refreshes discard superseded responses and reject misleading readiness errors.

See [observed test results](test-results.txt). Live gateway configuration and provider validation remain pending.

### MFA QR verification

The browser renders the QR locally with qrcode.react. The standard browser identity test checks visibility, manual entry and removal. For an end-to-end scan test install Pillow and zxing-cpp in a test environment and run `AQIL_TEST_QR=1 PYTHONPATH=. python tests/browser_identity.py`. This decodes the synthetic QR in memory and activates the account with its code.
