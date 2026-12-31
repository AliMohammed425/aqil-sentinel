"""Deterministic, offline provider-shaped responses. No provider SDK imports."""

from contextlib import contextmanager
from time import time
from types import SimpleNamespace as NS
from uuid import uuid4

from .cloud import Target, discover
from .contracts import Connection, Denied, Job, Lease, Operation, Scope

DIGEST = "sha256:" + "a" * 64


def fixture(provider, kind):
    account = {
        "aws": "000000000000",
        "azure": "00000000-0000-0000-0000-000000000000",
        "gcp": "synthetic-project",
        "oci": "ocid1.compartment.oc1..synthetic",
    }[provider]
    scope = Scope(
        tenant="local",
        provider=provider,
        account=account,
        region="global" if (provider, kind) == ("gcp", "vm") else "demo",
        environment="test",
    )
    connection = Connection(
        scope=scope,
        allowed=frozenset({Operation.DISCOVER}),
        endpoint_ref="in-process",
        identity_ref="fixture",
        enabled=True,
    )
    resource = "demo" if kind == "oci" and provider != "oci" else ""
    if provider == "azure" and kind == "vm":
        resource = "group/gallery/base"
    return Target(connection=connection, kind=kind, resource=resource)


class Pager:
    def __init__(self, item):
        self.item = item
        self.continuation_token = None

    def by_page(self):
        return self

    def __next__(self):
        return iter([self.item])


class FixtureClient:
    """One VM or container manifest per service in an isolated test scope."""

    def __init__(self, target):
        self.scope = target.connection.scope
        self.meta = NS(region_name=self.scope.region)
        self.gallery_image_versions = self

    def describe_images(self, **params):
        if "Owners" in params:
            return {
                "Images": [
                    {"ImageId": "ami-00000000000000000", "OwnerId": self.scope.account}
                ]
            }
        return {
            "imageDetails": [
                {
                    "registryId": self.scope.account,
                    "repositoryName": "demo",
                    "imageDigest": DIGEST,
                }
            ]
        }

    def list_by_gallery_image(self, group, gallery, image):
        return Pager(
            NS(
                location="demo",
                id=f"/subscriptions/{self.scope.account}/resourceGroups/group/providers/Microsoft.Compute/galleries/gallery/images/base/versions/1.0.0",
            )
        )

    def list_manifest_properties(self, repository):
        return Pager(NS(repository_name="demo", digest=DIGEST))

    def images(self):
        return self

    projects = locations = repositories = dockerImages = images

    def list(self, **params):
        project = self.scope.account
        if "project" in params:
            data = {
                "items": [
                    {
                        "id": "123",
                        "name": "base",
                        "selfLink": f"https://www.googleapis.com/compute/v1/projects/{project}/global/images/base",
                    }
                ]
            }
        else:
            data = {
                "dockerImages": [
                    {
                        "name": f"projects/{project}/locations/demo/repositories/demo/dockerImages/base@{DIGEST}",
                        "uri": f"demo-docker.pkg.dev/{project}/demo/base@{DIGEST}",
                    }
                ]
            }
        return NS(execute=lambda: data)

    def list_images(self, **params):
        row = NS(compartment_id=self.scope.account, id="ocid1.image.oc1.demo.synthetic")
        return NS(status=200, data=[row], headers={})

    def list_container_images(self, **params):
        row = NS(
            compartment_id=self.scope.account,
            id="ocid1.containerimage.oc1.demo.synthetic",
            digest=DIGEST,
        )
        return NS(status=200, data=NS(items=[row]), headers={})


class FixtureBroker:
    synthetic = True

    def __init__(self, target):
        self.approved_target = target
        self.sdk = FixtureClient(target)

    @contextmanager
    def acquire(self, connection, operation):
        if (
            connection != self.approved_target.connection
            or operation != Operation.DISCOVER
        ):
            raise Denied()
        yield Lease(
            connection=connection,
            operation=operation,
            expires_at=int(time()) + 30,
            handle="offline",
        )

    def client(self, lease, target):
        if target != self.approved_target or lease.handle != "offline":
            raise Denied()
        return self.sdk


def exercise(service):
    target = fixture(service.provider, service.kind)
    job = Job(
        job_id=uuid4(), scope=target.connection.scope, operation=Operation.DISCOVER
    )
    rows = discover(job, target, FixtureBroker(target), synthetic=True)
    return len(rows) == 1 and rows[0].kind == target.kind
