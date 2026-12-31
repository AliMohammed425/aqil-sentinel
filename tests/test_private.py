"""No credentials, remote endpoints or provider SDKs required."""

import socket
from unittest.mock import Mock
from uuid import uuid4

import pytest
from test_adapters import login
from test_identity import client

from backend.adapters import private_fixtures
from backend.adapters.contracts import Denied, DiscoveryFailed, Job, Operation
from backend.adapters.private import SERVICES, MetadataPage, discover
from backend.adapters.private_fixtures import SAMPLES, OfflineReader

pytest_plugins = ["test_identity"]
URL = "https://localhost/api/v1/adapters/private/checks"


def run(reader, operation=Operation.DISCOVER):
    return discover(
        Job(
            job_id=uuid4(), scope=reader.approved_connection.scope, operation=operation
        ),
        reader,
    )


def batch(reader, rows, **extra):
    conn = reader.approved_connection
    return MetadataPage(
        scope=conn.scope, endpoint_ref=conn.endpoint_ref, records=rows, **extra
    )


@pytest.mark.parametrize("service", SERVICES, ids=lambda spec: spec.provider)
def test_offline_read_and_no_secret_or_path_output(service, monkeypatch):
    monkeypatch.setattr(
        socket, "socket", lambda *a, **kw: pytest.fail("Unexpected network")
    )
    reader = OfflineReader(service.provider)
    row = SAMPLES[service.provider] | {
        "Path": "private-disk",
        "credentials": "private-token",
    }
    reader.read_page = Mock(return_value=batch(reader, (row,)))
    (item,) = run(reader)
    assert item.scope == reader.approved_connection.scope and item.kind == service.kind
    assert "private-" not in item.model_dump_json()
    assert bool(item.content_digest) == (service.kind == "oci")
    reader.read_page = Mock(return_value=batch(reader, ()))
    assert run(reader) == ()


@pytest.mark.parametrize(
    ("provider", "change"),
    [
        ("vmware", {"library_id": "other"}),
        ("vmware", {"type": "iso"}),
        ("openstack", {"status": "deleted"}),
        ("openstack", {"owner": "other"}),
        ("proxmox", {"template": 0}),
        ("proxmox", {"vmid": True}),
        ("proxmox", {"node": "other"}),
        ("nutanix", {"type": "ISO_IMAGE"}),
        ("nutanix", {"extId": "bad-id"}),
        ("hyperv", {"host": "other"}),
        ("hyperv", {"VirtualDiskId": "00000000-0000-0000-0000-000000000000"}),
        ("registry", {"digest": "latest"}),
        ("registry", {"repository": "other"}),
        ("registry", {"mediaType": "application/octet-stream"}),
        ("registry", {"size": False}),
    ],
)
def test_untrusted_record_rejected(provider, change):
    reader = OfflineReader(provider)
    reader.read_page = Mock(return_value=batch(reader, (SAMPLES[provider] | change,)))
    with pytest.raises((Denied, DiscoveryFailed)):
        run(reader)


@pytest.mark.parametrize(
    "operation", [Operation.SCAN, Operation.BUILD, Operation.RELEASE, Operation.DEPLOY]
)
def test_reject_privileged_before_acquire(operation):
    reader = OfflineReader("openstack")
    reader.acquire = Mock(side_effect=AssertionError("unexpected lease"))
    with pytest.raises(Denied):
        run(reader, operation)
    reader.acquire.assert_not_called()


@pytest.mark.parametrize(
    "fault",
    ["timeout", "scope", "endpoint", "duplicate", "loop", "oversized", "missing"],
)
def test_partial_failure_discards_all_results(fault):
    r = OfflineReader("vmware")
    item = SAMPLES["vmware"]
    first = batch(r, (item,), next_cursor="two")
    second = batch(r, ())
    if fault == "timeout":
        second = TimeoutError("confidential")
    if fault == "scope":
        second = second.model_copy(
            update={"scope": first.scope.model_copy(update={"tenant": "other"})}
        )
    if fault == "endpoint":
        second = second.model_copy(update={"endpoint_ref": "other"})
    if fault == "duplicate":
        second = batch(r, (item,))
    if fault == "loop":
        second = batch(r, (), next_cursor="two")
    if fault == "oversized":
        second = second.model_copy(update={"records": (item,) * 101})
    if fault == "missing":
        second = batch(r, ({},))
    r.read_page = Mock(side_effect=[first, second])
    with pytest.raises((Denied, DiscoveryFailed)) as exc:
        run(r)
    assert "confidential" not in str(exc.value)
    assert r.read_page.call_args.args[1] == "two"


def test_two_pages():
    r = OfflineReader("proxmox")
    row = SAMPLES["proxmox"]
    r.read_page = Mock(
        side_effect=[
            batch(r, (row,), next_cursor="more"),
            batch(r, (row | {"vmid": 102},)),
        ]
    )
    assert [i.native_id for i in run(r)] == ["qemu/101", "qemu/102"]


def test_private_checks_require_admin_and_audit_failures(db, monkeypatch):
    assert client().post(URL, json={}).status_code == 401
    for role in ("Auditor", "Analyst"):
        assert login(db, role.lower(), role).post(URL, json={}).status_code == 403
    admin = login(db, "private-admin", "Admin")
    for key in (
        "endpoint",
        "command",
        "path",
        "credentials",
        "provider",
        "live",
        "records",
    ):
        assert admin.post(URL, json={key: "invalid"}).status_code == 422
    result = admin.post(URL, json={}).json()
    assert (
        result["synthetic"]
        and not result["live_connections"]
        and not result["inventory_refreshed"]
    )
    assert len(result["services"]) == 6 and all(
        row["passed"] for row in result["services"]
    )

    def fail(service):
        if service.provider == "hyperv":
            raise DiscoveryFailed()
        return True

    monkeypatch.setattr(private_fixtures, "exercise", fail)
    rows = admin.post(URL, json={}).json()["services"]
    assert [row["provider"] for row in rows if not row["passed"]] == ["hyperv"]
    assert any(
        e["action"] == "adapter.fixture.failed" and e["target"] == "hyperv.vm"
        for e in admin.get("audit").json()
    )
    for _ in range(8):
        assert admin.post(URL, json={}).status_code == 200
    assert admin.post(URL, json={}).status_code == 429
