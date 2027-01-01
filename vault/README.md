# OMEGA Independent Repository Vault

This directory tracks independently preserved source snapshots used by OMEGA AI HUB.

- Source inventory and pinned commits: [catalog.json](catalog.json)
- Copy worker: [independent-copy.sh](../scripts/vault/independent-copy.sh)
- Safe credential check: [OMEGA Vault Credential Preflight](../.github/workflows/vault-preflight.yml)
- Manual copy workflow: [OMEGA Independent Vault Copy](../.github/workflows/vault-mirror.yml)

## Current state

The catalog records candidates and pinned upstream revisions. A source is **not copied** until the workflow completes and its status changes to `snapshot_verified`.

The workflow creates a new **private, standalone** GitHub repository, copies all branches and tags from a mirror clone, verifies the pinned default-branch SHA and the copied branch/tag refs, then records the result. It does not configure upstream synchronization. If the upstream default branch has moved since the catalog pin was recorded, the workflow stops rather than silently copying a different revision.

## One-time GitHub setup

In the OMEGA AI HUB repository, add an Actions secret named `OMEGA_VAULT_GITHUB_TOKEN`. The token must be authorized to create repositories under `ukaeke-stack` and push to the new repositories. Keep it as a GitHub Actions secret; never put it in source files or chat.

Run **Actions → OMEGA Vault Credential Preflight** first. It checks that the secret exists, authenticates as `ukaeke-stack`, and can reach the public source repositories; it does not create anything and cannot prove repository-creation permission. If it passes, open **Actions → OMEGA Independent Vault Copy → Run workflow**, select one approved source, and confirm to create its private standalone snapshot. The copy workflow is the only step that tests destination creation and push permissions.

Large model weights, datasets, container images, and external package assets are separate preservation tasks and are not included merely by copying Git history.
