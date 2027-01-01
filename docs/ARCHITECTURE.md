# Architecture

## System roles

- **Hub control plane:** registry, metadata, policy decisions, installation orchestration, audit, and capability discovery.
- **Build workers:** disposable isolated environments that fetch and build candidate projects. They do not share the control-plane filesystem or credentials.
- **Execution runtimes:** isolated workloads with explicit network, filesystem, CPU, memory, GPU, and time limits.
- **Model/provider services:** local model servers or external inference APIs. Their cost, data handling, and availability are tracked separately.
- **Consumers:** OMEGA AUTONOMOUS and other authorized Omega applications.

## Logical flow

1. Discovery produces a candidate repository record.
2. Inspection captures immutable source reference (commit/tag), provenance, license, dependency manifests, and repository health signals.
3. Evaluation produces a review report: security findings, maintenance, runtime compatibility, model requirements, external services, and cost estimate.
4. An authorized reviewer records an append-only decision against a full commit SHA verified to belong to the registered repository. Revision-specific approval must not be reused for a different commit.
5. A disposable worker builds the pinned revision without privileged credentials.
6. The artifact is scanned, signed/attested, and tested in a restricted runtime.
7. A capability record is published only after its contract and tests pass.
8. Consumers request a scoped capability; policy checks authorize the invocation.
9. Every execution records caller, capability version, input/output metadata, resource usage, result, and timestamps, subject to data-retention policy.

## Trust boundaries

- Git repositories, package registries, model files, build scripts, and runtime outputs are untrusted.
- Control plane and workers must have separate identities and network policies.
- Workers receive short-lived, narrowly scoped credentials only when strictly necessary.
- Runtime workloads must not access the host Docker socket or control-plane secrets.
- Public API access must be authenticated and authorized before deployment.
- Model prompts and tool outputs are data, not trusted instructions.

## Capability contract

Each executable capability should declare:

- stable capability ID, semantic version, source repository and pinned revision;
- purpose and supported operations;
- JSON input and output schemas;
- required permissions and data classification;
- runtime image digest and entrypoint;
- network destinations and external provider dependencies;
- CPU, RAM, GPU, disk, timeout, concurrency, and cost ceilings;
- health check and conformance tests;
- provenance, license, security scan, and approval references.

## Deployment topology

Start with a single API service and persistent database. Add a job queue and isolated worker pool before implementing installation. Add remote GPU workers as a separately managed pool. Keep execution data and large model artifacts in object storage rather than the relational registry database.

SQLite is used only for the initial development scaffold. A production deployment should migrate to PostgreSQL, managed backups, migrations, and tested restore procedures.


## Independent Repository Vault

Third-party source approved for installation is first copied into a standalone OMEGA-controlled repository. The vault stores upstream identity and commit SHA, destination identity, licence evidence, source-tree integrity data, and separate provenance for external model/data assets. The destination is not a fork and is never automatically synchronised with upstream. Build workers consume the pinned vault revision, not the upstream URL. This is a source-availability control, not a transfer of copyright. See [INDEPENDENT_REPOSITORY_VAULT.md](INDEPENDENT_REPOSITORY_VAULT.md) for the mandatory lifecycle and verification rules.
