"""Provider-neutral contracts. Registration is explicit and code-owned."""

from collections.abc import Iterable
from contextlib import AbstractContextManager
from enum import StrEnum
from time import time
from typing import Annotated, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError

Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$")]
Kind = Literal["vm", "oci"]


class Operation(StrEnum):
    DISCOVER = "discover"
    SCAN = "scan"
    BUILD = "build"
    RELEASE = "release"
    DEPLOY = "deploy"


class Contract(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, strict=True, revalidate_instances="always"
    )


class Capabilities(Contract):
    provider: Identifier
    revision: Literal["1"]
    operations: frozenset[Operation]
    kinds: frozenset[Kind] = Field(min_length=1)
    synthetic: bool


class Scope(Contract):
    tenant: Identifier
    provider: Identifier
    account: Identifier
    region: Identifier
    environment: Identifier


class Connection(Contract):
    """Trusted configuration only. No secret values or caller-supplied URLs."""

    scope: Scope
    endpoint_ref: Identifier
    identity_ref: Identifier
    allowed: frozenset[Operation]
    enabled: bool
    sync_interval_seconds: int | None = Field(default=None, ge=60)


class Job(Contract):
    job_id: UUID
    scope: Scope
    operation: Operation


class Lease(Contract):
    """Opaque short-lived broker reference. Never a provider token."""

    connection: Connection
    operation: Operation
    expires_at: int
    handle: Identifier = Field(exclude=True, repr=False)


class CredentialBroker(Protocol):
    def acquire(
        self, connection: Connection, operation: Operation
    ) -> AbstractContextManager[Lease]: ...


class Artifact(Contract):
    scope: Scope
    kind: Kind
    native_id: str = Field(min_length=1, max_length=1024, pattern=r"^\S+$")
    content_digest: str | None = Field(default=None, pattern=r"^sha256:[a-f0-9]{64}$")


class Page(Contract):
    items: tuple[Artifact, ...] = Field(max_length=100)
    next_cursor: str | None = Field(
        default=None, min_length=1, max_length=1024, repr=False
    )


class ProviderAdapter(Protocol):
    @property
    def capabilities(self) -> Capabilities: ...

    def discover(self, job: Job, lease: Lease, cursor: str | None) -> Page: ...


class Denied(Exception):
    """Unknown, disabled or out-of-scope requests must never reach a provider."""


class DiscoveryFailed(Exception):
    """A sanitized failure, with no partial page results."""


class Registry:
    def __init__(
        self,
        adapters: Iterable[ProviderAdapter],
        *,
        approved_connection: Connection | None = None,
    ):
        self._approved_connection = approved_connection
        self._entries = {}
        for adapter in adapters:
            spec = Capabilities.model_validate(adapter.capabilities)
            if spec.provider in self._entries:
                raise ValueError("Duplicate adapter")
            self._entries[spec.provider] = (spec, adapter)

    def describe(self, provider: str) -> Capabilities:
        if provider not in self._entries:
            raise Denied()
        return self._entries[provider][0]

    def discover(
        self, job: Job, connection: Connection, broker: CredentialBroker
    ) -> tuple[Artifact, ...]:
        job = Job.model_validate(job)
        connection = Connection.model_validate(connection)
        spec = self.describe(job.scope.provider)
        adapter = self._entries[spec.provider][1]
        if (
            (not spec.synthetic and self._approved_connection != connection)
            or spec != adapter.capabilities
            or not connection.enabled
            or job.scope != connection.scope
            or job.operation != Operation.DISCOVER
            or job.operation not in spec.operations
            or job.operation not in connection.allowed
        ):
            raise Denied()
        try:
            with broker.acquire(connection, job.operation) as raw:
                lease = Lease.model_validate(raw)
                if lease.connection != connection or lease.operation != job.operation:
                    raise Denied()
                items = {}
                cursor = None
                seen = set()
                for _ in range(32):
                    if lease.expires_at <= time():
                        raise Denied()
                    page = Page.model_validate(adapter.discover(job, lease, cursor))
                    if lease.expires_at <= time() or spec != adapter.capabilities:
                        raise Denied()
                    for item in page.items:
                        if item.scope != job.scope or item.kind not in spec.kinds:
                            raise Denied()
                        if item.native_id in items:
                            raise DiscoveryFailed()
                        items[item.native_id] = item
                    cursor = page.next_cursor
                    if cursor is None:
                        return tuple(items.values())
                    if cursor in seen:
                        raise DiscoveryFailed()
                    seen.add(cursor)
        except Denied:
            raise Denied() from None
        except (ValidationError, TimeoutError, OSError, DiscoveryFailed):
            raise DiscoveryFailed() from None
        raise DiscoveryFailed()
