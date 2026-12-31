"""Only the in-process synthetic adapter is registered during Phase 5."""

from contextlib import contextmanager
from time import time
from typing import Literal
from uuid import UUID

from .contracts import (
    Artifact,
    Capabilities,
    Connection,
    Denied,
    Job,
    Lease,
    Operation,
    Page,
    Registry,
    Scope,
)

Scenario = Literal["complete", "empty", "interrupted"]
SPEC = Capabilities(
    provider="synthetic",
    revision="1",
    synthetic=True,
    operations=frozenset({Operation.DISCOVER}),
    kinds=frozenset({"vm", "oci"}),
)
CONNECTION = Connection(
    scope=Scope(
        tenant="local",
        provider=SPEC.provider,
        account="fixture",
        region="demo-1",
        environment="test",
    ),
    endpoint_ref="in-process",
    identity_ref="synthetic-discovery",
    allowed=SPEC.operations,
    enabled=True,
)


class FixtureBroker:
    @contextmanager
    def acquire(self, connection: Connection, operation: Operation):
        if connection != CONNECTION or operation != Operation.DISCOVER:
            raise Denied()
        yield Lease(
            connection=connection,
            operation=operation,
            expires_at=int(time()) + 30,
            handle="fixture-only",
        )


class MockAdapter:
    capabilities = SPEC

    def __init__(self, scenario: Scenario):
        if scenario not in ("complete", "empty", "interrupted"):
            raise Denied()
        self.scenario = scenario

    def discover(self, job: Job, lease: Lease, cursor: str | None) -> Page:
        if (
            job.scope != CONNECTION.scope
            or lease.connection != CONNECTION
            or lease.handle != "fixture-only"
        ):
            raise Denied()
        if self.scenario == "empty":
            return Page(items=())
        if cursor is None:
            return Page(
                items=(Artifact(scope=job.scope, kind="vm", native_id="synthetic-vm"),),
                next_cursor="second",
            )
        if cursor != "second":
            raise Denied()
        if self.scenario == "interrupted":
            raise TimeoutError("Synthetic interruption")
        image = Artifact(
            scope=job.scope,
            kind="oci",
            native_id="synthetic-oci",
            content_digest="sha256:" + "a" * 64,
        )
        return Page(items=(image,))


def check(job_id: UUID, scenario: Scenario) -> int:
    job = Job(job_id=job_id, scope=CONNECTION.scope, operation=Operation.DISCOVER)
    registry = Registry([MockAdapter(scenario)])
    return len(registry.discover(job, CONNECTION, FixtureBroker()))
