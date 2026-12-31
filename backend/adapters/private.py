"""Scoped, read-only adapters for provider metadata supplied by a trusted reader."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from pydantic import Field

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
    Scope,
)


class MetadataPage(Contract):
    """The reader attests provenance separately from the untrusted record fields."""

    scope: Scope
    endpoint_ref: str
    records: tuple[dict[str, object], ...] = Field(max_length=100)
    next_cursor: str | None = Field(
        default=None, min_length=1, max_length=1024, repr=False
    )


class Reader(CredentialBroker, Protocol):
    approved_connection: Connection
    synthetic: bool

    def read_page(self, lease: Lease, cursor: str | None) -> MetadataPage: ...


def require(condition):
    if not condition:
        raise Denied()


def guid(value):
    if not isinstance(value, str):
        raise DiscoveryFailed()
    parsed = UUID(value)
    if not parsed.int or str(parsed) != value.lower():
        raise DiscoveryFailed()
    return str(parsed)


def vm(scope, identifier):
    return Artifact(scope=scope, kind="vm", native_id=guid(identifier))


def vmware(scope, row):
    require(
        row["library_id"] == scope.account and row["type"] in ("ovf", "vm-template")
    )
    return vm(scope, row["id"])


def openstack(scope, row):
    require(row["owner"] == scope.account and row["status"] == "active")
    return vm(scope, row["id"])


def proxmox(scope, row):
    require(row["node"] == scope.region and row["type"] == "qemu")
    require(type(row["template"]) is int and row["template"] == 1)
    number = row["vmid"]
    require(type(number) is int and 100 <= number <= 999999999)
    return Artifact(scope=scope, kind="vm", native_id=f"qemu/{number}")


def nutanix(scope, row):
    require(row["type"] == "DISK_IMAGE")
    return vm(scope, row["extId"])


def hyperv(scope, row):
    # The broker supplies the host identity alongside the WMI disk metadata.
    require(row["host"] == scope.account)
    return vm(scope, row["VirtualDiskId"])


def registry_image(scope, row):
    require(row["repository"] == scope.account)
    require(
        row["mediaType"]
        in (
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        )
    )
    require(type(row["size"]) is int and row["size"] > 0)
    digest = row["digest"]
    require(isinstance(digest, str))
    return Artifact(
        scope=scope,
        kind="oci",
        native_id=f"{scope.account}@{digest}",
        content_digest=digest,
    )


@dataclass(frozen=True)
class Binding:
    provider: str
    label: str
    kind: Kind
    convert: Callable[[Scope, dict], Artifact]


SERVICES = (
    Binding("vmware", "Content Library templates", "vm", vmware),
    Binding("openstack", "Glance images", "vm", openstack),
    Binding("proxmox", "QEMU templates", "vm", proxmox),
    Binding("nutanix", "Disk images", "vm", nutanix),
    Binding("hyperv", "Virtual disks", "vm", hyperv),
    Binding("registry", "Image manifests", "oci", registry_image),
)


class PrivateAdapter:
    def __init__(self, reader: Reader):
        self.connection = Connection.model_validate(reader.approved_connection)
        self.reader = reader
        self.binding = next(
            (s for s in SERVICES if s.provider == self.connection.scope.provider), None
        )
        require(
            self.binding and self.connection.allowed == frozenset({Operation.DISCOVER})
        )
        self.capabilities = Capabilities(
            provider=self.binding.provider,
            revision="1",
            synthetic=reader.synthetic,
            operations=self.connection.allowed,
            kinds=frozenset({self.binding.kind}),
        )

    def discover(self, job: Job, lease: Lease, cursor: str | None) -> Page:
        require(self.connection.enabled and job.scope == self.connection.scope)
        require(job.operation == lease.operation == Operation.DISCOVER)
        require(lease.connection == self.connection == self.reader.approved_connection)
        require(self.reader.synthetic is self.capabilities.synthetic)
        try:
            batch = MetadataPage.model_validate(self.reader.read_page(lease, cursor))
            require(
                batch.scope == job.scope
                and batch.endpoint_ref == self.connection.endpoint_ref
            )
            require(self.connection == self.reader.approved_connection)
            return Page(
                items=tuple(
                    self.binding.convert(job.scope, row) for row in batch.records
                ),
                next_cursor=batch.next_cursor,
            )
        except Denied:
            raise
        except (KeyError, TypeError, ValueError, OSError, DiscoveryFailed):
            raise DiscoveryFailed() from None


def discover(job: Job, reader: Reader) -> tuple[Artifact, ...]:
    """Use the broker's pre-approved scope. The web app binds only offline readers."""
    adapter = PrivateAdapter(reader)
    registry = Registry([adapter], approved_connection=adapter.connection)
    return registry.discover(job, adapter.connection, reader)
