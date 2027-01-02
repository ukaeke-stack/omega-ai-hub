# SQLite schema migrations

OMEGA AI HUB now applies database schema changes through
`app.migrations.migrate_database` during application startup.

## Current migration sequence

| Version | Name | Scope |
|---|---|---|
| 1 | `core_repository_and_installation_schema` | Repository, capability, review, installation-job, event and audit tables |
| 2 | `worker_lease_tables` | Worker lease state and append-only lease events |
| 3 | `worker_identity_registry_tables` | Worker identities, certificate fingerprints and append-only identity events |

The runner records each version, migration name, SHA-256 checksum and UTC application
timestamp in `omega_schema_migrations`.

## Safety properties

- Each pending migration and its history record run inside one SQLite
  `BEGIN IMMEDIATE` transaction. A failed migration rolls back its DDL and
  version record.
- Migrations are applied in order. Gaps, unknown versions and name/checksum
  mismatches stop startup rather than silently continuing.
- Repeated startup is idempotent.
- Existing unversioned databases are adopted only when the complete legacy
  core table set is present and its required columns validate. Existing records
  are not dropped or rewritten. The runner records the core baseline and then
  applies the worker-table migrations.
- A partial unversioned core schema is rejected for manual inspection; it is
  not treated as an empty database.
- Required tables, columns, migration-declared indexes and append-only
  triggers are checked after migrations. Missing objects are reported as schema
  drift.

## Operational boundaries

- Back up the SQLite database before deploying a schema-changing release.
- Do not edit an already released migration. Add a new migration version.
- The migration ledger is not a backup, data-integrity proof, or protection
  against a privileged operator rewriting both schema and ledger.
- The implementation is SQLite/single-node only. It is not a PostgreSQL
  migration adapter and does not make SQLite suitable for multiple worker hosts.
- Worker execution, mTLS, production worker transport and capability activation
  remain disabled. Completing database migrations does not approve those
  capabilities.


Migration v5 adds immutable installation job artifact storage. It stores the exact compressed vault archive bytes, SHA-256 digest and base signed job envelope under the installation job ID. Append-only triggers prevent artifact replacement or deletion. The control plane re-signs a fresh job UUID for each lease attempt while retaining the immutable source archive.
