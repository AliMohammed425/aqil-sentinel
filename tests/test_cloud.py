"""Service bindings are tested with synthetic SDK responses and no network."""

import socket
from contextlib import contextmanager
from types import SimpleNamespace as NS
from unittest.mock import Mock
from uuid import uuid4

import pytest
from test_adapters import login
from test_identity import client

from backend.adapters import api
from backend.adapters.cloud import SERVICES, discover
from backend.adapters.cloud_fixtures import DIGEST, FixtureBroker, fixture
from backend.adapters.contracts import Denied, DiscoveryFailed, Job, Operation

pytest_plugins = ["test_identity"]
URL = "https://localhost/api/v1/adapters/cloud/checks"


def run(target, broker, operation=Operation.DISCOVER):
    job = Job(job_id=uuid4(), scope=target.connection.scope, operation=operation)
    return discover(job, target, broker, synthetic=True)


@pytest.mark.parametrize(
    "service", SERVICES, ids=lambda service: service.label + "-" + service.kind
)
def test_offline_bindings(service, monkeypatch):
    monkeypatch.setattr(
        socket, "socket", lambda *a, **kw: pytest.fail("unexpected network")
    )
    target = fixture(service.provider, service.kind)
    broker = FixtureBroker(target)
    (row,) = run(target, broker)
    assert row.kind == service.kind and row.scope == target.connection.scope
    assert row.content_digest == (DIGEST if service.kind == "oci" else None)
    assert "offline" not in row.model_dump_json()
    wrong = target.model_copy(
        update={
            "connection": target.connection.model_copy(
                update={"identity_ref": "different"}
            )
        }
    )
    broker.acquire = Mock(side_effect=AssertionError("unexpected lease"))
    with pytest.raises(Denied):
        run(wrong, broker)
    with pytest.raises(Denied):
        run(target, broker, Operation.BUILD)
    broker.acquire.assert_not_called()


def test_account_filter_pagination_and_partial_failure():
    target = fixture("aws", "vm")
    broker = FixtureBroker(target)
    account = target.connection.scope.account
    first = {
        "Images": [{"ImageId": "ami-12345678", "OwnerId": account}],
        "NextToken": "two",
    }
    second = {"Images": [{"ImageId": "ami-abcdef01", "OwnerId": account}]}
    read = broker.sdk.describe_images = Mock(side_effect=[first, second])
    assert len(run(target, broker)) == 2
    assert read.call_args_list[0].kwargs == {"Owners": [account], "MaxResults": 100}
    assert read.call_args_list[1].kwargs == {
        "Owners": [account],
        "MaxResults": 100,
        "NextToken": "two",
    }
    read.side_effect = [first, TimeoutError("private detail")]
    with pytest.raises(DiscoveryFailed) as err:
        run(target, broker)
    assert "private" not in str(err.value)
    read.side_effect = [first, first]
    with pytest.raises(DiscoveryFailed):
        run(target, broker)


@pytest.mark.parametrize("provider,kind", [(s.provider, s.kind) for s in SERVICES])
def test_untrusted_responses(provider, kind):
    t = fixture(provider, kind)
    b = FixtureBroker(t)
    if provider == "aws":
        if kind == "vm":
            b.sdk.describe_images = lambda **kw: {
                "Images": [{"OwnerId": "111111111111", "ImageId": "ami-abcd1234"}]
            }
        else:
            b.sdk.describe_images = lambda **kw: {
                "imageDetails": [
                    {
                        "registryId": t.connection.scope.account,
                        "repositoryName": "other",
                        "imageDigest": DIGEST,
                    }
                ]
            }
    elif provider == "azure":
        if kind == "vm":
            b.sdk.scope = b.sdk.scope.model_copy(update={"account": "other"})
        else:
            pager = b.sdk.list_manifest_properties("demo")
            pager.item.repository_name = "other"
            b.sdk.list_manifest_properties = lambda _: pager
    elif provider == "gcp":
        b.sdk.scope = b.sdk.scope.model_copy(update={"account": "other"})
    else:
        b.sdk.scope = b.sdk.scope.model_copy(
            update={"account": "ocid1.compartment.oc1..other"}
        )
    with pytest.raises(Denied):
        run(t, b)


def test_google_missing_data_and_opaque_cursor():
    t = fixture("gcp", "oci")
    b = FixtureBroker(t)
    response = b.sdk.list(parent="ignored")
    b.sdk.list = Mock(
        side_effect=[
            NS(execute=lambda: {"dockerImages": [], "nextPageToken": "more"}),
            response,
        ]
    )
    assert len(run(t, b)) == 1
    assert b.sdk.list.call_args.kwargs["pageToken"] == "more"
    b.sdk.list = Mock(return_value=NS(execute=dict))
    with pytest.raises(Denied):
        run(t, b)


def test_azure_pager_and_registry_digest():
    t = fixture("azure", "oci")
    b = FixtureBroker(t)

    class Pages:
        continuation_token = None

        def by_page(self):
            return self

        def __next__(self):
            previous = self.continuation_token
            self.continuation_token = None if previous else "page2"
            digest = DIGEST if previous else "sha256:" + "b" * 64
            return iter([NS(digest=digest, repository_name="demo")])

    b.sdk.list_manifest_properties = Mock(return_value=Pages())
    assert len(run(t, b)) == 2
    b.sdk.list_manifest_properties.assert_called_once_with("demo")


def test_oracle_platform_exclusion_and_paging():
    t = fixture("oci", "vm")
    b = FixtureBroker(t)
    response = b.sdk.list_images()
    b.sdk.list_images = Mock(
        side_effect=[
            NS(
                data=[NS(compartment_id=None)],
                headers={"opc-next-page": "two"},
                status=200,
            ),
            response,
        ]
    )
    assert len(run(t, b)) == 1
    assert b.sdk.list_images.call_args.kwargs["page"] == "two"


def test_expired_lease_and_mismatched_broker():
    t = fixture("aws", "oci")
    b = FixtureBroker(t)
    real = b.acquire

    @contextmanager
    def expired(*args):
        with real(*args) as lease:
            yield lease.model_copy(update={"expires_at": 0})

    b.acquire = expired
    b.client = Mock()
    with pytest.raises(Denied):
        run(t, b)
    b.client.assert_not_called()
    b.synthetic = False
    with pytest.raises(Denied):
        run(t, b)


def test_permission_audit_and_failure(db, monkeypatch):
    assert client().post(URL, json={}).status_code == 401
    for role in ("Analyst", "Auditor"):
        assert login(db, role.lower(), role).post(URL, json={}).status_code == 403
    admin = login(db, "cloud-admin", "Admin")
    for key in ("credentials", "account", "endpoint", "provider", "operation", "live"):
        assert admin.post(URL, json={key: "invalid"}).status_code == 422
    result = admin.post(URL, json={}).json()
    assert (
        result["synthetic"]
        and not result["inventory_refreshed"]
        and not result["live_connections"]
    )
    assert len(result["services"]) == 8 and all(r["passed"] for r in result["services"])
    assert (
        sum(e["action"] == "adapter.fixture.passed" for e in admin.get("audit").json())
        == 8
    )

    def fail(_):
        raise DiscoveryFailed()

    monkeypatch.setattr(api, "exercise", fail)
    assert not any(r["passed"] for r in admin.post(URL, json={}).json()["services"])
    for _ in range(8):
        assert admin.post(URL, json={}).status_code == 200
    assert admin.post(URL, json={}).status_code == 429
