"""Fixed synthetic data for Phase 7. No external input, credentials or file access."""

from contextlib import contextmanager
from time import time
from uuid import uuid4

from .contracts import Connection, Denied, Job, Lease, Operation, Scope
from .private import MetadataPage, discover

IDENTIFIER = "00000000-0000-4000-8000-000000000001"
DIGEST = "sha256:" + "a" * 64
SAMPLES = {
    "vmware": {"library_id": "demo", "type": "ovf", "id": IDENTIFIER},
    "openstack": {"owner": "demo", "status": "active", "id": IDENTIFIER},
    "proxmox": {"node": "node1", "type": "qemu", "template": 1, "vmid": 101},
    "nutanix": {"extId": IDENTIFIER, "type": "DISK_IMAGE"},
    "hyperv": {"host": "demo", "VirtualDiskId": IDENTIFIER},
    "registry": {
        "repository": "demo",
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": DIGEST,
        "size": 1234,
    },
}


class OfflineReader:
    synthetic = True

    def __init__(self, provider):
        self.approved_connection = Connection(
            scope=Scope(
                tenant="local",
                provider=provider,
                account="demo",
                region="node1",
                environment="test",
            ),
            endpoint_ref="in-process",
            identity_ref="private-fixture",
            enabled=True,
            allowed=frozenset({Operation.DISCOVER}),
        )

    @contextmanager
    def acquire(self, connection, operation):
        if connection != self.approved_connection or operation != Operation.DISCOVER:
            raise Denied()
        yield Lease(
            connection=connection,
            operation=operation,
            expires_at=int(time()) + 30,
            handle="offline",
        )

    def read_page(self, lease, cursor):
        if (
            cursor is not None
            or lease.handle != "offline"
            or lease.connection != self.approved_connection
        ):
            raise Denied()
        scope = lease.connection.scope
        return MetadataPage(
            scope=scope,
            endpoint_ref=lease.connection.endpoint_ref,
            records=(SAMPLES[scope.provider].copy(),),
        )


def exercise(service):
    reader = OfflineReader(service.provider)
    job = Job(
        job_id=uuid4(),
        scope=reader.approved_connection.scope,
        operation=Operation.DISCOVER,
    )
    items = discover(job, reader)
    expected = {"proxmox": "qemu/101", "registry": "demo@" + DIGEST}.get(
        service.provider, IDENTIFIER
    )
    return (
        len(items) == 1
        and items[0].native_id == expected
        and items[0].kind == service.kind
    )
