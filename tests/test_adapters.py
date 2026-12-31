import socket
from contextlib import contextmanager
from uuid import uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import text
from test_identity import account, client

from backend.adapters.contracts import (
    Artifact,
    Connection,
    Denied,
    DiscoveryFailed,
    Job,
    Operation,
    Page,
    Registry,
)
from backend.adapters.synthetic import CONNECTION, SPEC, FixtureBroker, MockAdapter

pytest_plugins = ["test_identity"]
BASE = "https://localhost/api/v1/adapters"


def job(operation=Operation.DISCOVER):
    return Job(job_id=uuid4(), scope=CONNECTION.scope, operation=operation)


def test_contract_offline(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("Unexpected network connection")

    monkeypatch.setattr(socket, "socket", unexpected)
    adapter = MockAdapter("complete")
    registry = Registry([adapter])
    assert registry.describe("synthetic") == SPEC
    items = registry.discover(job(), CONNECTION, FixtureBroker())
    assert [(a.kind, a.native_id) for a in items] == [
        ("vm", "synthetic-vm"),
        ("oci", "synthetic-oci"),
    ]
    assert (
        Registry([MockAdapter("empty")]).discover(job(), CONNECTION, FixtureBroker())
        == ()
    )
    with pytest.raises(DiscoveryFailed):
        Registry([MockAdapter("interrupted")]).discover(
            job(), CONNECTION, FixtureBroker()
        )
    with pytest.raises(ValueError):
        Registry([adapter, adapter])
    with pytest.raises(Denied):
        registry.describe("unknown")


@pytest.mark.parametrize(
    "operation", [Operation.SCAN, Operation.BUILD, Operation.RELEASE, Operation.DEPLOY]
)
def test_privileged_operations_never_acquire_credentials(operation):
    class UnexpectedBroker:
        def acquire(self, *args):
            pytest.fail("Credential acquisition must not occur")

    adapter = MockAdapter("complete")
    adapter.capabilities = SPEC.model_copy(update={"operations": frozenset(Operation)})
    connection = CONNECTION.model_copy(update={"allowed": frozenset(Operation)})
    with pytest.raises(Denied):
        Registry([adapter]).discover(job(operation), connection, UnexpectedBroker())


@pytest.mark.parametrize(
    "field", ["tenant", "provider", "account", "region", "environment"]
)
def test_scope_mismatch(field):
    scope = CONNECTION.scope.model_copy(update={field: "other"})
    with pytest.raises(Denied):
        Registry([MockAdapter("complete")]).discover(
            job().model_copy(update={"scope": scope}), CONNECTION, FixtureBroker()
        )


def test_capabilities_and_credentials():
    adapter = MockAdapter("complete")
    for changes in (
        {"enabled": False},
        {"allowed": frozenset()},
        {"identity_ref": "unapproved"},
    ):
        with pytest.raises(Denied):
            Registry([adapter]).discover(
                job(), CONNECTION.model_copy(update=changes), FixtureBroker()
            )
    for changes in ({"synthetic": False}, {"operations": frozenset()}):
        adapter.capabilities = SPEC.model_copy(update=changes)
        with pytest.raises(Denied):
            Registry([adapter]).discover(job(), CONNECTION, FixtureBroker())
    with pytest.raises(ValidationError):
        Connection.model_validate(
            CONNECTION.model_dump() | {"password": "not-accepted"}
        )
    with FixtureBroker().acquire(CONNECTION, Operation.DISCOVER) as lease:
        assert (
            "fixture-only" not in lease.model_dump_json()
            and "fixture-only" not in repr(lease)
        )


@pytest.mark.parametrize("change", [{"expires_at": 0}, {"operation": Operation.BUILD}])
def test_invalid_lease_is_released(change):
    closed = []

    class Broker:
        @contextmanager
        def acquire(self, connection, operation):
            with FixtureBroker().acquire(connection, operation) as lease:
                try:
                    yield lease.model_copy(update=change)
                finally:
                    closed.append(True)

    with pytest.raises(Denied):
        Registry([MockAdapter("complete")]).discover(job(), CONNECTION, Broker())
    assert closed == [True]


@pytest.mark.parametrize(
    "bad", ["loop", "duplicate", "bad_scope", "invalid", "too_many", "changed"]
)
def test_untrusted_pages_fail_closed(bad):
    class Broken(MockAdapter):
        count = 0

        def discover(self, job, lease, cursor):
            self.count += 1
            if bad == "invalid":
                return {"items": "not-an-array"}
            if bad == "changed":
                self.capabilities = SPEC.model_copy(update={"synthetic": False})
            if bad == "too_many":
                return Page(items=(), next_cursor=str(self.count))
            if bad == "loop":
                return Page(items=(), next_cursor="one")
            scope = (
                job.scope.model_copy(update={"account": "foreign"})
                if bad == "bad_scope"
                else job.scope
            )
            item = Artifact(scope=scope, kind="vm", native_id="demo")
            return Page(items=(item,), next_cursor="next" if cursor is None else None)

    with pytest.raises((Denied, DiscoveryFailed)):
        Registry([Broken("complete")]).discover(job(), CONNECTION, FixtureBroker())


def login(db, name, role):
    c = client()
    assert c.post("login", json=account(db, name, role)[0]).status_code == 200
    return c


def test_check_history_and_retries(db):
    admin = login(db, "operator-admin", "Admin")
    assert admin.get(BASE).json()["jobs"] == []
    for scenario, status, count in [
        ("complete", "succeeded", 2),
        ("empty", "succeeded", 0),
        ("interrupted", "failed", None),
    ]:
        request = {"job_id": str(uuid4()), "scenario": scenario}
        result = admin.post(BASE + "/checks", json=request)
        assert result.status_code == 200, result.text
        data = result.json()
        assert data["status"] == status and data["item_count"] == count
        assert data["synthetic"] and not data["inventory_refreshed"]
        assert admin.post(BASE + "/checks", json=request).json() == data
        assert admin.get(BASE + "/checks/" + request["job_id"]).json() == data
    assert (
        admin.post(
            BASE + "/checks", json=request | {"scenario": "complete"}
        ).status_code
        == 409
    )
    assert len(admin.get(BASE).json()["jobs"]) == 3
    assert (
        len(
            [
                row
                for row in admin.get("audit").json()
                if row["action"].startswith("adapter.synthetic.")
            ]
        )
        == 3
    )
    other = login(db, "another-admin", "Admin")
    assert other.get(BASE + "/checks/" + request["job_id"]).status_code == 404
    assert other.get(BASE).json()["jobs"] == []


def test_unsupported_input_and_roles(db):
    req = {"job_id": str(uuid4()), "scenario": "complete"}
    assert client().get(BASE).status_code == 401
    for name, role in [("reviewer", "Auditor"), ("analyst", "Analyst")]:
        c = login(db, name, role)
        assert c.get(BASE).status_code == 403
        assert c.post(BASE + "/checks", json=req).status_code == 403
    admin = login(db, "manager", "Admin")
    for key in (
        "endpoint",
        "token",
        "credential_ref",
        "tenant",
        "provider",
        "operation",
        "scenario",
    ):
        assert (
            admin.post(BASE + "/checks", json=req | {key: "unknown"}).status_code == 422
        )
    assert admin.get(BASE).json()["jobs"] == []
    with db.begin() as conn:
        conn.execute(
            text("UPDATE local_accounts SET kind='emergency' WHERE username='manager'")
        )
    assert admin.get(BASE).status_code == 403
