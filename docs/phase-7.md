# Phase 7 · Private and on-premises adapters · 0.7.0-dev

The owner accepted Phase 6 with live public cloud validation deferred and authorized Phase 7. Master Design v2.5 sections 17 and 23 call for provider-specific discovery checks. Phase 7 was accepted on 2026-12-31. Live platform discovery remains unverified.

## Release notes and usage

The [adapter implementation](../backend/adapters/private.py) normalizes preselected metadata pages from a trusted reader. Only the [offline reader](../backend/adapters/private_fixtures.py) is wired into the dashboard. It uses no cloud SDK, remote connection, filesystem inventory or local hypervisor. No new dependencies or migrations are required.

Follow the [README](../README.md) with a fresh Compose project. A new bootstrap writes `~/.aqil-phase7-enrollment.txt` and refuses to overwrite it. Sign in with an enrolled non-emergency Admin account. Open **Infrastructure Integrations** and select **Run private fixture checks**. Each row indicates whether one synthetic record produced its expected identity. Public cloud fixture checks remain separate.

## Supported metadata profiles

The table defines this branch's input profiles. A future authorized reader must map its platform version to these fields. Profile checks do not establish that a connected product returns this exact shape.

| Binding | Required metadata and checks |
|---|---|
| [VMware Content Library](https://developer.broadcom.com/xapis/vsphere-automation-api/latest/data-structures/Content%20Library%20ItemModel/) | Match library_id to the configured library, allow ovf or vm-template and retain the item UUID. |
| [OpenStack Glance](https://docs.openstack.org/api-ref/image/v2/index.html) | Require an active image owned by the assigned project and retain its UUID. |
| Proxmox VE | Require a QEMU template on the selected node. Use qemu/VMID within the cluster scope. Running guests and LXC are excluded. |
| [Nutanix VMM](https://developers.nutanix.com/api/v1/sdk/namespaces/main/vmm/versions/v4.3/languages/python/ntnx_vmm_py_client.models.vmm.v4.content.Image.html) | Require a disk image with an extId UUID. The trusted reader supplies its cluster scope. |
| [Hyper-V virtual disks](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-virtualharddisksettingdata) | Bind the host supplied by the reader to the scope and retain VirtualDiskId. Paths and disk contents are excluded. |
| [Local OCI registry](https://github.com/opencontainers/image-spec/blob/main/descriptor.md) | Require an assigned single-component repository, positive descriptor size, supported image manifest media type and SHA-256 digest. No tag resolution, multi-platform index traversal or blob retrieval. |

## Security review

The registry checks a discovery-only connection, matching job scope, credential lease and bounded pagination. Reader pages must match the approved endpoint reference and scope. Invalid rows, repeated IDs or cursors, timeout and scope changes fail the job without returning partial data. Only the normalized artifact identity, kind, scope and optional digest are returned to the calling worker. No authoritative inventory writes occur.

POST `/api/v1/adapters/private/checks` takes an empty JSON object with a same-origin session and X-AQIL header set to 1. Only regular Admins can call it. Each request audits six outcomes in the signed identity event stream. The limit is ten requests per actor per minute. The response contains synthetic status flags and check summaries only. Targets, metadata uploads, credentials and commands cannot be provided through this endpoint.

The reader remains a trust boundary. Before authorizing a live integration, verify a scoped service identity, endpoint and source provenance, transport policy, timeout and paging behavior, and actual product-version field mappings. No live broker or native transport is included. No live validation deferral has been recorded for Phase 7.

## Validation and rollback

After building the UI, run `python -m pytest -q tests/test_private.py`, `python -m pytest -q`, `python tests/postgres_identity.py`, `PYTHONPATH=. python tests/postgres_inventory.py`, `python tests/browser_smoke.py` and `PYTHONPATH=. python tests/browser_identity.py`. The [test record](test-results.txt) distinguishes fixture checks from live validation.

Stop the isolated project with its original Compose settings. Preserve all volumes, audit events and keys. Rebuild the accepted Phase 6 commit 64028bf in its own worktree and verify readiness at unchanged revision 0006_adapter_checks. No schema downgrade is needed.

- [x] Exercise all six supported metadata profiles offline.
- [x] Verify malformed records, privilege denial, partial failure handling, per-role restrictions and audit events.
- [ ] Verify live platform discovery for each authorized environment.
- [x] Owner accepted Phase 7 at `e26ceb4`.
