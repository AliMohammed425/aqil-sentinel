# Phase 6 · Public cloud adapters · 0.6.0-dev

The owner accepted Phase 5 and authorized Phase 6 on 2026-12-31. Master Design v2.5 sections 17 and 23 require read-only inventory acceptance per provider. This development build covers the initial four providers. Live acceptance is outstanding for all four. IBM Cloud, Alibaba Cloud and DigitalOcean remain incremental work. The owner accepted the offline scope on 2026-12-31 and authorized Phase 7.

## Release notes and setup

The [service bindings](../backend/adapters/cloud.py) consume operator-supplied client interfaces. The application wires only the [offline broker](../backend/adapters/cloud_fixtures.py). No cloud SDK, live broker, cloud credentials, network target, new database table or background sync is installed. Alembic remains at 0006_adapter_checks.

Follow [local setup](../README.md) in a new project. Sign in with a regular Admin account. Open **Infrastructure Integrations** and select **Run cloud fixture checks**. Each row verifies one simulated service response. A passed row does not verify a cloud account or refresh inventory. Phase 5 mock jobs and their history remain separate.

The same-origin POST `/api/v1/adapters/cloud/checks` requires a session, the X-AQIL header set to 1 and an empty JSON object. It accepts no endpoint, credential, provider or live switch. Each request returns eight synthetic results and records their outcomes in the signed identity audit stream. The limit is ten requests per actor per minute. No raw provider records appear in the HTTP response.

## Read-only client contracts

| Provider | VM source | Container source | Scope for one job |
|---|---|---|---|
| AWS | [EC2 DescribeImages](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/ec2/client/describe_images.html) | [ECR DescribeImages](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/ecr/client/describe_images.html) | One region and 12-digit account. ECR requires one repository. |
| Azure | [Compute Gallery versions](https://learn.microsoft.com/en-us/python/api/azure-mgmt-compute/azure.mgmt.compute.operations.galleryimageversionsoperations?view=azure-python) | [ACR manifests](https://learn.microsoft.com/en-us/python/api/azure-containerregistry/azure.containerregistry.containerregistryclient?view=azure-python) | One subscription and location. Set resource to group/gallery/definition or one repository. Gallery results must match the configured source location. |
| GCP | [Compute images](https://cloud.google.com/compute/docs/reference/rest/v1/images/list) | [Artifact Registry Docker images](https://cloud.google.com/artifact-registry/docs/reference/rest/v1/projects.locations.repositories.dockerImages/list) | One project. Use global for VM images or one location and repository for containers. |
| Oracle Cloud | [Compute images](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/core/client/oci.core.ComputeClient.html) | [Container images](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/artifacts/client/oci.artifacts.ArtifactsClient.html) | One regional client and compartment OCID. Exclude platform VM images without a compartment. |

The trusted worker entry point is `cloud.discover(job, target, broker, synthetic=...)`. A binding represents a single service per job. The broker must independently supply its approved target and synthetic flag, acquire a discovery-only lease and resolve that lease to a client for the exact connection and resource. The bound clients follow Boto3, Azure Python SDK, Google discovery API and Oracle Python SDK interfaces respectively. The Azure iterator must remain bound to one job. Its SDK maintains continuation state. The other services consume explicit page tokens.

Use the provider-native image ID or resource ID for VMs. Container records preserve the SHA-256 digest and a repository-qualified ID or native Oracle OCID. Results are bounded to 32 pages and 100 items per page. A larger page, repeated cursor, duplicate native ID, unrecognized scope, invalid digest, expired lease or client failure rejects the operation. The worker returns an in-memory tuple only. No result is inserted into the inventory.

## Security review and remaining acceptance

The web process cannot select a live client. The default registry still rejects non-synthetic adapters. The worker accepts a scoped connection from a trusted broker. The broker and client implementation are part of the trust boundary. Matching response metadata alone cannot attest to a tenant, subscription, region or registry. Never infer approval from credentials found on a workstation.

Before any live run, obtain owner authorization for the provider, target, region, egress and test scope. Provision a discovery-only identity through an approved broker. Independently verify account and endpoint ownership, certificate and redirect policy, timeouts, SDK paging behavior, credential expiry and key rotation in an isolated worker. Do not pass secrets to the API or include raw inventory in Git. Compare a known synthetic cloud fixture against the provider console and check denial outside the assigned scope. Record the client versions and outcomes separately for each service.

- [ ] AWS live VM and ECR acceptance
- [ ] Azure live gallery and ACR acceptance
- [ ] GCP live Compute and Artifact Registry acceptance
- [ ] Oracle Cloud live custom image and registry acceptance
- [x] Owner accepted Phase 6 at `a817d15` with live cloud validation deferred.

## Validation and rollback

Run `python -m pytest -q tests/test_cloud.py`, `python -m pytest -q`, `python tests/postgres_identity.py`, `PYTHONPATH=. python tests/postgres_inventory.py`, `python tests/browser_smoke.py` and `PYTHONPATH=. python tests/browser_identity.py` after the frontend build. See [observed results](test-results.txt). Fixture passing and SDK interoperability are separate checks.

Stop the isolated review stack with `docker compose stop` using its original project settings. Preserve the volume, audit records and keys. Return to the approved Phase 5 image or rebuild from eeff48f in a separate worktree. Verify the same migration revision and readiness. No downgrade or user database change is needed.
