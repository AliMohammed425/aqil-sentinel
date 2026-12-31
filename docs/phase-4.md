# Phase 4 · MCP gateway · 0.4.0-dev

The owner approved Phase 3 and authorized Phase 4 development on 2026-12-31. Design v2.5 sections 17, 22 and 25 require a registry, approved transports, tool discovery, access controls and scoped reads. Phase 4 was accepted on 2026-12-31. See the [approval register](approval.md) for later phases.

## Release notes and local setup

Use the [README](../README.md) and the [database backup procedure](phase-3.md) before upgrading. Keep the existing database passwords and identity key. Run `docker compose config --quiet`, `docker compose up -d --build` and `docker compose exec -T app alembic current`. Expect 0005_gateway. The local worker requires Linux and libseccomp.so.2, provided by libseccomp2 in the image. Install updated test requirements for host testing. The transport uses h11 0.16.0 directly.

1. Open http://localhost:8000 and sign in with an enrolled Admin account. See [enrollment](phase-2.md) for first use.
2. Select **MCP Gateway**. The empty registry offers only the bundled local-status profile by default. Set a name, roles, timeout (1–15 seconds) and per-server rate (1–60 per minute). Register it disabled.
3. Review the target and enable it. **Discover tools** must return only status. **Check status** reports the diagnostic worker state. This does not assess the infrastructure or certify compliance.
4. Disable and remove a registration before replacing its policy. Review the identity audit log. No server is enabled by migration.

## Boundaries and transport contract

This implementation targets a deliberately narrow subset of the [MCP 2025-11-25 transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) and [tool protocol](https://modelcontextprotocol.io/specification/2025-11-25/server/tools). The revision and compatibility profile are engineering defaults for owner review. No third-party MCP SDK. No arbitrary executable, operator command arguments, generic HTTP proxy, AI model, scans or write tools.

- The local worker is packaged with the application. It starts in an isolated Python interpreter with an empty environment, CPU and address-space bounds, a wall-clock deadline, a syscall allowlist and no caller-supplied code. The filter loads before reading requests. Failure to load it prevents discovery. The registry pins the worker source. It does not accept third-party binaries.
- HTTPS supports stateless HTTP/1.1 JSON responses on port 443. Initialization, initialized notification, tools/list and optional tools/call run in order. Notifications require 202. No redirects, proxies, DNS lookup, SSE, session IDs, compression or pagination. The TLS hostname must verify with the system trust store. The connection uses the configured literal IPv4 address. Only private RFC1918 pins are accepted for internal targets. External profiles require a global unicast address and explicit external authorization.
- Platform operators must separately approve each target before configuring MCP_TARGETS as a JSON object keyed by profile name. Leave it unset for local use. Each value has scope (internal or external), host (DNS name), ip (literal pin), path (absolute path), server and version (exact expected identity). External destinations also require allow_external=true. Do not put endpoints or credentials in the repository. Recreate the app for policy changes. Profiles changed after registration are blocked until reviewed and re-registered.
- For an authenticated target, specify credential_ref, issuer and public_key (RSA public PEM). A separately provisioned vault agent must project the target-specific JWT read-only at /run/secrets/{credential_ref}. The gateway verifies RS256, issuer, exact HTTPS endpoint audience, issue time, subject and expiry. No vault agent or remote credentials ship with this development install. Application sessions and inbound bearer tokens are never forwarded.
- Discovery requires the expected server name and version, only the tools capability, and one status tool with an empty object input schema and additionalProperties=false. The client checks the definition before every call. No arbitrary arguments, raw remote text or endpoint-supplied instructions reach the UI. Only ready or unavailable in a single text block is accepted. Responses are bounded to 32 KiB. Policy errors, rate limits and failed requests never count as success.

## Inbound access

Use a non-emergency session and an artifact UUID explicitly assigned to the account in Local Users. On the gateway screen choose one artifact and one tool. A token expires at the earliest of five minutes, account expiry or session expiry. Logout and session revocation remove the grant. Treat the displayed bearer token as a secret. Do not put it in URLs, chat, logs or files in the repository. No grant is issued during setup.

Use POST /api/v1/mcp with application/json, the Bearer token and MCP-Protocol-Version 2025-11-25. Requests are limited to 16 KiB. Only the same origin is permitted when Origin is present. This is a stateless JSON-RPC profile for explicitly authorized clients, with no OAuth discovery or public endpoint. After initialization, tools/list returns only the bound tool. Call it with empty arguments. The server determines scope from the grant and current identity. An ordinary browser session alone cannot call the protocol endpoint.

| Tool | Permitted result |
|---|---|
| inventory.get | Artifact UUID, VM/OCI kind, logical version and discovery timestamp |
| cat.list | Up to 25 CIS-CAT assessment references, outcomes, times and evidence IDs |
| cve.list | Up to 25 CVE identifiers with result IDs and timestamps |
| evidence.list | Up to 25 evidence IDs, capture times and hashes |

Missing data returns a tool error. Raw findings, evidence contents, storage paths and credential references are omitted. A fixed PostgreSQL function rechecks session, expiry, tenant and artifact scope. Direct inventory table access remains denied to the web login. PostgreSQL is required for reads. The registry and grant lifecycle can be tested on SQLite. Readiness still requires PostgreSQL, both gateway tables and execution privileges for the read function.

## Security review and rollback

MCP activity uses the existing signed identity event stream. Session-bound grants are stored as token digests. Admin configuration requires the custom X-AQIL header and origin checks on writes. The HTTP request log covers rejected traffic. Restrict the service to localhost. Before approving a real integration, verify its revision, exact schema, destination, credential rotation and independent network egress controls. External interoperability and a live vault integration have not been tested. No external target is configured.

For rollback, stop calls, revoke sessions, disable and remove registered servers, and retain the volume and keys. Restore the matching Phase 3 backup into an isolated database with the approved Phase 3 code, then verify revision and readiness before switching. Downgrade refuses remaining registry entries or session grants. Returning to Phase 3 removes the MCP grant and registry tables and read function. Preserve the audit history. Do not delete the original volume.

## Validation and acceptance

Adapted the gateway changes from b7f4f23 onto the accepted Phase 3 baseline b92042e. The independent approval history of the source checkout does not apply. The browser retains Phase 2 QR enrollment. Phase 4 bootstrap uses a separate owner-only file at `~/.aqil-phase4-enrollment.txt`.

After building the frontend, run `python -m pytest -q`, `python tests/postgres_identity.py`, `PYTHONPATH=. python tests/postgres_inventory.py`, `PYTHONPATH=. python tests/browser_identity.py` and `python tests/browser_smoke.py`. Use the optional [QR scan check](phase-2.md#mfa-qr-verification) to verify enrollment. PostgreSQL tests use disposable local databases. See [validation results](test-results.txt).

- [x] Reject unapproved destinations, role violations, privileged tools, schema drift, argument changes, timeouts, unexpected output and invalid token audiences.
- [x] Check TLS certificate name and redirect rejection using loopback-only synthetic TLS.
- [x] Verify signed event records and asset-scoped reads without a direct web role inventory grant.
- [x] Owner accepted the restricted Phase 4 implementation at `0136cbb`.
