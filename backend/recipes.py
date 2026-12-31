"""Fixed offline recipes. No command interpreter, registry, guest or provider access."""

from hashlib import sha256
from io import BytesIO
from tarfile import TarFile, TarInfo

from .assessment import canonical, compare, fingerprint

VERSION = "offline-factory-v1"
PRODUCT_CHECKS = {
    "MySQL": (
        "anonymous_accounts_removed",
        "root_restricted",
        "tls_required",
        "local_file_access_restricted",
        "restore_test",
    ),
    "Oracle": (
        "patch_inventory",
        "home_permissions",
        "privileged_grants_reviewed",
        "listener_restricted",
        "unified_audit",
        "restore_test",
    ),
    "SQL Server": (
        "update_inventory",
        "service_accounts_restricted",
        "admin_grants_reviewed",
        "shell_extensions_disabled",
        "tls_required",
        "audit_enabled",
    ),
    "PostgreSQL": (
        "supported_version",
        "role_grants_reviewed",
        "restricted_listeners",
        "tls_required",
        "audit_enabled",
        "restore_test",
    ),
    "Application": (
        "dependencies_pinned",
        "debug_disabled",
        "tls_required",
        "secrets_external",
        "least_privilege",
        "audit_enabled",
    ),
}
VM_FORMATS = {
    "AWS": "AMI",
    "Azure": "Compute Gallery image version",
    "GCP": "Compute Engine image",
    "OCI": "Compute custom image",
}
HOST_CHECKS = (
    "minimal_services",
    "restricted_admin_access",
    "firewall",
    "audit_enabled",
    "unique_machine_identity",
)
CONTAINER_CHECKS = (
    "non_root",
    "read_only_root",
    "capabilities_dropped",
    "no_embedded_credentials",
)


def recipe(options):
    product = options["product"]
    container = options["kind"] == "container"
    return {
        "revision": VERSION,
        "kind": options["kind"],
        "product": product,
        "edition": "fixture",
        "version": "demo-1",
        "platform": "local" if container else options["provider"],
        "format": "OCI layout" if container else VM_FORMATS[options["provider"]],
        "system_checks": list(CONTAINER_CHECKS if container else HOST_CHECKS),
        "product_checks": list(PRODUCT_CHECKS[product]),
        "distroless": False,
        "distroless_reason": "No verified runtime compatibility or vendor support",
        "schema_changes": False,
        "data_migration": False,
        "network": False,
        "test_case": options["test_case"],
        "target": "isolated-fixture",
    }


def hardening(spec, target, observed):
    expected = {k: spec[k] for k in ("product", "edition", "version")}
    checks = list(dict.fromkeys(spec["system_checks"] + spec["product_checks"]))
    compatible = target == expected
    return {
        "target": target,
        "compatible": compatible,
        "unverified": [
            k for k in checks if not compatible or observed.get(k) is not True
        ],
        "expected": checks,
    }


def archive(files):
    out = BytesIO()
    with TarFile(fileobj=out, mode="w") as tar:
        for name, content in sorted(files.items()):
            entry = TarInfo(name)
            entry.mode = 0o444
            entry.size = len(content)
            tar.addfile(entry, BytesIO(content))
    return out.getvalue()


def layout(payload):
    """Deterministic data-only OCI layout. The layer contains a single JSON file."""
    files = {"oci-layout": canonical({"imageLayoutVersion": "1.0.0"})}

    def blob(kind, raw):
        digest = sha256(raw).hexdigest()
        files["blobs/sha256/" + digest] = raw
        return {
            "mediaType": "application/vnd.oci.image." + kind,
            "digest": "sha256:" + digest,
            "size": len(raw),
        }

    layer = blob("layer.v1.tar", archive({"exercise.json": canonical(payload)}))
    config = blob(
        "config.v1+json",
        canonical(
            {
                "architecture": "amd64",
                "os": "linux",
                "config": {
                    "User": "65532:65532",
                    "Labels": {
                        "org.opencontainers.image.title": "AQIL synthetic evidence only"
                    },
                },
                "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]},
            }
        ),
    )
    manifest = blob(
        "manifest.v1+json",
        canonical(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": config,
                "layers": [layer],
            }
        ),
    )
    files["index.json"] = canonical({"schemaVersion": 2, "manifests": [manifest]})
    return archive(files), manifest["digest"]


def artifact(payload):
    if payload["recipe"]["kind"] == "container":
        return layout(payload)
    raw = canonical(payload)
    return raw, "sha256:" + sha256(raw).hexdigest()


def prepare(item):
    entry = item["request"]
    report = item["report"]
    spec = report["plan"]["recipe"]
    data = {
        "synthetic": True,
        "exercise": entry["id"],
        "plan": report["binding"],
        "recipe": spec,
        "parent": report["plan"]["source"]["digest"],
        "approval": fingerprint(item["review"]),
        "sbom": {
            "scope": "simulated workload",
            "components": report["evidence"]["sbom"],
        },
    }
    raw, identifier = artifact(data)
    return {
        "provenance": data,
        "candidate": identifier,
        "file_sha256": sha256(raw).hexdigest(),
        "size": len(raw),
        "published": False,
    }


def validate(candidate):
    data = candidate["provenance"]
    raw, identifier = artifact(data)
    spec = data["recipe"]
    case = spec["test_case"]
    target = {k: spec[k] for k in ("product", "edition", "version")}
    if case == "version mismatch":
        target["version"] = "demo-2"
    observed = dict.fromkeys(spec["system_checks"] + spec["product_checks"], True)
    if case == "hardening failure":
        observed[spec["product_checks"][0]] = False
    controls = hardening(spec, target, observed)
    before = {
        "digest": data["parent"],
        "profile": "synthetic-L1-v1",
        "complete": True,
        "fresh": True,
        "ids": [],
    }
    after = before | {
        "digest": identifier,
        "parent": data["parent"],
        "fresh": case != "stale feed",
        "ids": ["DEMO-NEW"] if case == "new finding" else [],
    }
    delta = compare(before, after)
    checks = {
        "cis": not controls["unverified"],
        "cve": after["fresh"] and not after["ids"],
        "sbom": bool(data["sbom"]["components"]),
        "secrets": case != "secret finding",
        "functional": case != "functional failure",
        "comparison": delta["state"] == "compared",
        "integrity": identifier == candidate["candidate"]
        and sha256(raw).hexdigest() == candidate["file_sha256"],
    }
    return {
        "checkpoint": 2,
        "candidate": identifier,
        "checks": checks,
        "hardening": controls,
        "comparison": delta,
        "before": before,
        "after": after,
        "failed": [k for k, v in checks.items() if v is not True],
    }
