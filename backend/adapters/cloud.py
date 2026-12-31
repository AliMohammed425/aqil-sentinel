"""Read-only cloud discovery. SDK clients come from an operator-owned broker.

No SDK initialization, ambient authentication, URL input or egress in the web app.
Each target represents one service and one authorized scope.
"""

import re
from dataclasses import dataclass
from itertools import islice
from typing import Literal, Protocol

from .contracts import (
    Artifact,
    Capabilities,
    Connection,
    Contract,
    CredentialBroker,
    Denied,
    DiscoveryFailed,
    Job,
    Kind,
    Lease,
    Operation,
    Page,
    Registry,
)


class Target(Contract):
    connection: Connection
    kind: Kind
    # Azure gallery: group/gallery/definition. Registry: repository.
    resource: str = ""


class ClientBroker(CredentialBroker, Protocol):
    approved_target: Target
    synthetic: bool

    def client(self, lease: Lease, target: Target) -> object:
        """Resolve this exact lease and target to a scoped, egress-limited client."""
        ...


@dataclass(frozen=True)
class Service:
    label: str
    provider: Literal["aws", "azure", "gcp", "oci"]
    kind: Kind


SERVICES = (
    Service("EC2 AMIs", "aws", "vm"),
    Service("ECR", "aws", "oci"),
    Service("Compute Gallery", "azure", "vm"),
    Service("Container Registry", "azure", "oci"),
    Service("Compute Engine", "gcp", "vm"),
    Service("Artifact Registry", "gcp", "oci"),
    Service("Custom Images", "oci", "vm"),
    Service("Container Registry", "oci", "oci"),
)


def require(condition):
    if not condition:
        raise Denied()


def checked_target(target):
    target = Target.model_validate(target)
    scope = target.connection.scope
    provider = scope.provider
    require(any((s.provider, s.kind) == (provider, target.kind) for s in SERVICES))
    require(target.connection.allowed == frozenset({Operation.DISCOVER}))
    if provider == "aws":
        require(re.fullmatch(r"[0-9]{12}", scope.account))
    if provider == "oci":
        require(scope.account.startswith(("ocid1.compartment.", "ocid1.tenancy.")))
    if provider == "gcp" and target.kind == "vm":
        require(scope.region == "global")
    parts = target.resource.split("/")
    if provider == "azure" and target.kind == "vm":
        require(len(parts) == 3)
    elif target.kind == "oci" and provider != "oci":
        if provider == "gcp":
            require(len(parts) == 1)
    else:
        require(not target.resource)
        return target
    require(
        len(target.resource) <= 256
        and all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", part) for part in parts)
    )
    return target


def records(rows, convert, cursor):
    if not isinstance(rows, (tuple, list)) or len(rows) > 100:
        raise DiscoveryFailed()
    return Page(items=tuple(convert(row) for row in rows), next_cursor=cursor)


class CloudAdapter:
    def __init__(self, target: Target, broker: ClientBroker, *, synthetic: bool):
        self.target = checked_target(target)
        require(broker.approved_target == self.target and broker.synthetic is synthetic)
        self.broker = broker
        self.scope = target.connection.scope
        self.capabilities = Capabilities(
            provider=self.scope.provider,
            revision="1",
            synthetic=synthetic,
            operations=frozenset({Operation.DISCOVER}),
            kinds=frozenset({target.kind}),
        )

    def item(self, native_id, digest=None):
        if self.target.kind == "oci":
            require(isinstance(digest, str))
        return Artifact(
            scope=self.scope,
            kind=self.target.kind,
            native_id=native_id,
            content_digest=digest,
        )

    def discover(self, job, lease, cursor):
        require(job.scope == self.scope and job.operation == Operation.DISCOVER)
        require(
            lease.connection == self.target.connection
            and lease.operation == job.operation
        )
        try:
            require(
                self.broker.approved_target == self.target
                and self.broker.synthetic is self.capabilities.synthetic
            )
            client = self.broker.client(lease, self.target)
            return {
                "aws": self.aws,
                "azure": self.azure,
                "gcp": self.gcp,
                "oci": self.oracle,
            }[self.scope.provider](client, cursor)
        except Denied:
            raise
        except Exception:  # noqa: BLE001 - sanitize errors from all SDK families
            # SDK exceptions may contain request headers, account IDs or URLs.
            raise DiscoveryFailed() from None

    def aws(self, client, cursor):
        require(client.meta.region_name == self.scope.region)
        account = self.scope.account
        if self.target.kind == "vm":
            response = client.describe_images(
                Owners=[account],
                MaxResults=100,
                **({"NextToken": cursor} if cursor else {}),
            )

            def ami(row):
                require(row["OwnerId"] == account)
                require(re.fullmatch(r"ami-[a-f0-9]+", row["ImageId"]))
                return self.item(row["ImageId"])

            return records(response["Images"], ami, response.get("NextToken"))
        repo = self.target.resource
        response = client.describe_images(
            registryId=account,
            repositoryName=repo,
            maxResults=100,
            **({"nextToken": cursor} if cursor else {}),
        )

        def manifest(row):
            require(row["registryId"] == account and row["repositoryName"] == repo)
            return self.item(repo + "@" + row["imageDigest"], row["imageDigest"])

        return records(response["imageDetails"], manifest, response.get("nextToken"))

    def azure(self, client, cursor):
        resource = self.target.resource
        vm = self.target.kind == "vm"
        if cursor is None:
            if vm:
                group, gallery, image = resource.split("/")
                self.prefix = (
                    f"/subscriptions/{self.scope.account}/resourceGroups/{group}"
                    f"/providers/Microsoft.Compute/galleries/{gallery}/images/{image}/versions/"
                )
                listing = client.gallery_image_versions.list_by_gallery_image(
                    group, gallery, image
                )
            else:
                listing = client.list_manifest_properties(resource)
            self.pages = listing.by_page()
        # The SDK maintains continuation state in this single-job iterator.
        page = next(self.pages)
        rows = list(islice(page, 101))

        def convert(row):
            if vm:
                require(row.location.lower() == self.scope.region.lower())
                require(row.id.lower().startswith(self.prefix.lower()))
                require(
                    re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", row.id[len(self.prefix) :])
                )
                return self.item(row.id.lower())
            require(row.repository_name == resource)
            return self.item(resource + "@" + row.digest, row.digest)

        return records(rows, convert, self.pages.continuation_token or None)

    def gcp(self, client, cursor):
        project = self.scope.account
        paging = {"pageToken": cursor} if cursor else {}
        if self.target.kind == "vm":
            result = (
                client.images()
                .list(project=project, maxResults=100, **paging)
                .execute()
            )
            prefix = f"https://www.googleapis.com/compute/v1/projects/{project}/global/images/"

            def image(row):
                require(row["selfLink"] == prefix + row["name"])
                require(re.fullmatch(r"[0-9]+", row["id"]))
                return self.item(row["id"])

            key, convert = "items", image
        else:
            location = self.scope.region
            repo = self.target.resource
            parent = f"projects/{project}/locations/{location}/repositories/{repo}"
            images = client.projects().locations().repositories().dockerImages()
            result = images.list(parent=parent, pageSize=100, **paging).execute()

            def container(row):
                uri = row["uri"]
                require(uri.startswith(f"{location}-docker.pkg.dev/{project}/{repo}/"))
                path = uri.split("/", 3)[3]
                require(row["name"] == parent + "/dockerImages/" + path)
                require(all(part not in ("", ".", "..") for part in path.split("/")))
                require(uri.count("@") == 1)
                return self.item(uri, uri.split("@")[1])

            key, convert = "dockerImages", container
        require(isinstance(result, dict) and "error" not in result)
        if "warning" in result:
            require(result["warning"].get("code") == "NO_RESULTS_ON_PAGE")
        # Google's JSON API can omit empty repeated fields.
        if key not in result:
            require(bool(result))
            require(
                set(result) <= {"id", "kind", "selfLink", "warning", "nextPageToken"}
            )
        token = result.get("nextPageToken")
        require(token is None or type(token) is str)
        return records(result.get(key, []), convert, token or None)

    def oracle(self, client, cursor):
        compartment = self.scope.account
        vm = self.target.kind == "vm"
        listing = client.list_images if vm else client.list_container_images
        response = listing(
            compartment_id=compartment,
            limit=100,
            **({"page": cursor} if cursor else {}),
        )
        require(response.status == 200)
        rows = response.data if vm else response.data.items
        require(isinstance(rows, list) and len(rows) <= 100)
        if vm:
            # Platform images have no owning compartment and are outside this inventory.
            rows = [row for row in rows if row.compartment_id is not None]

        def convert(row):
            require(row.compartment_id == compartment)
            require(
                row.id.startswith("ocid1.image." if vm else "ocid1.containerimage.")
            )
            return self.item(row.id, None if vm else row.digest)

        return records(rows, convert, response.headers.get("opc-next-page"))


def discover(job: Job, target: Target, broker: ClientBroker, *, synthetic: bool):
    """Trusted worker entry point. The HTTP API supplies only the fixture broker."""
    adapter = CloudAdapter(target, broker, synthetic=synthetic)
    registry = Registry(
        [adapter], approved_connection=broker.approved_target.connection
    )
    return registry.discover(job, adapter.target.connection, broker)
