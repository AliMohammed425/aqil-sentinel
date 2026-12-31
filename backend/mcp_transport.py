"""Closed MCP client profile. No caller-provided URL, process or raw payload."""

import asyncio
import ipaddress
import json
import os
import re
import ssl
import sys
from pathlib import Path
from typing import Literal

import h11
import jwt
from pydantic import BaseModel, ConfigDict, Field

from backend.security import digest

VERSION = "2025-11-25"
TOOL = {
    "name": "status",
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
}
LIMIT = 32768
WORKER = Path(__file__).with_name("mcp_worker.py")
PRIVATE = [
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
]


class Blocked(ValueError):
    pass


def require(check):
    if not check:
        raise Blocked("Gateway policy denied request")


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def invalid_constant(_):
    raise Blocked("Non-finite JSON number")


def parse(data):
    return json.loads(
        data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_constant
    )


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scope: Literal["internal", "external"]
    host: str = Field(max_length=253)
    ip: str
    path: str = Field(pattern=r"^/[a-zA-Z0-9/_-]+$", max_length=200)
    server: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    version: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,40}$")
    allow_external: bool = False
    credential_ref: str | None = Field(default=None, pattern=r"^[a-z0-9_-]{1,48}$")
    issuer: str | None = None
    public_key: str | None = None

    def validate_policy(self):
        require(
            "." in self.host
            and all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in self.host.split(".")
            )
        )
        require(self.host.split(".")[-1].isalpha() and not self.path.startswith("//"))
        if not self.credential_ref:
            require(self.issuer is None and self.public_key is None)
        ip = ipaddress.IPv4Address(self.ip)
        # Allow only pinned RFC1918 addresses for internal targets. Exclude
        # platform special addresses even when classified as globally routed.
        require(str(ip) not in ("168.63.129.16", "100.100.100.200"))
        if self.scope == "external":
            require(
                self.allow_external
                and ip.is_global
                and not ip.is_multicast
                and not ip.is_reserved
            )
        else:
            require(any(ip in net for net in PRIVATE))
        if self.credential_ref:
            require(
                self.issuer
                and self.issuer.startswith("https://")
                and self.public_key
                and self.public_key.startswith("-----BEGIN PUBLIC KEY-----")
            )

    def authorization(self):
        if not self.credential_ref:
            return []
        # Operator-managed, read-only vault agent projection. No secret in the registry.
        with (Path("/run/secrets") / self.credential_ref).open("rb") as stream:
            token = stream.read(8193).strip()
        require(len(token) <= 8192 and re.fullmatch(rb"[A-Za-z0-9_.-]+", token))
        jwt.decode(
            token,
            self.public_key,
            algorithms=["RS256"],
            issuer=self.issuer,
            audience="https://" + self.host + self.path,
            options={"strict_aud": True, "require": ["exp", "iat", "sub"]},
        )
        return [(b"authorization", b"Bearer " + token)]


def profiles():
    result = {"local-status": None}
    raw = os.getenv("MCP_TARGETS", "")
    if raw:
        entries = parse(raw.encode())
        require(type(entries) is dict)
        for name, config in entries.items():
            require(re.fullmatch(r"[a-z][a-z0-9_-]{1,47}", name) and name not in result)
            target = Target.model_validate(config)
            target.validate_policy()
            result[name] = target
    return result


def pin(target):
    identity = target.model_dump_json() if target else digest(WORKER.read_text())
    return digest(identity + VERSION + json.dumps(TOOL, sort_keys=True))


async def post(target, body, notification):
    target.validate_policy()
    auth = target.authorization()
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    stream, writer = await asyncio.open_connection(
        target.ip, 443, ssl=context, server_hostname=target.host
    )
    try:
        headers = [
            ("host", target.host),
            ("content-type", "application/json"),
            ("content-length", str(len(body))),
            ("accept", "application/json, text/event-stream"),
            ("mcp-protocol-version", VERSION),
            ("connection", "close"),
            *auth,
        ]
        protocol = h11.Connection(h11.CLIENT, max_incomplete_event_size=8192)
        for event in (
            h11.Request(method="POST", target=target.path, headers=headers),
            h11.Data(data=body),
            h11.EndOfMessage(),
        ):
            writer.write(protocol.send(event))
        await writer.drain()
        payload = bytearray()
        while True:
            event = protocol.next_event()
            if event is h11.NEED_DATA:
                protocol.receive_data(await stream.read(4096))
            elif isinstance(event, h11.Response):
                require(event.status_code == (202 if notification else 200))
                fields = dict(event.headers)
                require(
                    b"mcp-session-id" not in fields
                    and b"content-encoding" not in fields
                )
                if not notification:
                    require(
                        fields.get(b"content-type", b"").split(b";")[0].strip()
                        == b"application/json"
                    )
            elif isinstance(event, h11.Data):
                payload.extend(event.data)
                require(len(payload) <= LIMIT)
            elif isinstance(event, h11.EndOfMessage):
                require(not notification or not payload)
                return bytes(payload)
            else:
                raise Blocked()
    finally:
        writer.close()


async def run(target, call, timeout):
    proc = None

    async def rpc(method, params, seq=None):
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if seq is not None:
            msg["id"] = seq
        body = json.dumps(msg).encode()
        if proc:
            proc.stdin.write(body + b"\n")
            await proc.stdin.drain()
            reply = await proc.stdout.readline() if seq is not None else b""
        else:
            reply = await post(target, body, seq is None)
        if seq is None:
            return None
        require(len(reply) <= LIMIT)
        doc = parse(reply)
        require(
            type(doc) is dict
            and set(doc) == {"jsonrpc", "result", "id"}
            and doc["jsonrpc"] == "2.0"
            and type(doc["id"]) is int
            and doc["id"] == seq
            and type(doc["result"]) is dict
        )
        return doc["result"]

    try:
        async with asyncio.timeout(timeout):
            if target is None:
                proc = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-I",
                    "-S",
                    str(WORKER),
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                    env={},
                    cwd="/",
                    limit=LIMIT,
                    start_new_session=True,
                )
            hello = await rpc(
                "initialize",
                {
                    "protocolVersion": VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "aqil", "version": "0.10.0"},
                },
                1,
            )
            info = (
                {"name": target.server, "version": target.version}
                if target
                else {"name": "aqil-local", "version": "1"}
            )
            require(
                hello
                == {
                    "protocolVersion": VERSION,
                    "serverInfo": info,
                    "capabilities": {"tools": {}},
                }
            )
            await rpc("notifications/initialized", {})
            listing = await rpc("tools/list", {}, 2)
            require(
                json.dumps(listing, sort_keys=True)
                == json.dumps({"tools": [TOOL]}, sort_keys=True)
            )
            if not call:
                return {"tools": ["status"]}
            result = await rpc("tools/call", {"name": "status", "arguments": {}}, 3)
            for state in ("ready", "unavailable"):
                if result == {"content": [{"type": "text", "text": state}]}:
                    return {"status": state}
            raise Blocked()
    finally:
        if proc:
            proc.stdin.close()
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            await proc.wait()
