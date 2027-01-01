# OMEGA Independent Repository Vault

This directory tracks independently preserved source snapshots used by OMEGA AI HUB.

- Source inventory and pinned commits: [catalog.json](catalog.json)
- Copy worker: [independent-copy.sh](../scripts/vault/independent-copy.sh)
- Manual workflow: [OMEGA Independent Vault Copy](../.github/workflows/vault-mirror.yml)

## Current state

The catalog records candidates and pinned upstream revisions. A source is **not copied** until the workflow completes and its status changes to `snapshot_verified`.

The workflow creates a new **private, standalone** GitHub repository, copies all branches and tags from a mirror clone, verifies the pinned default-branch SHA and the copied branch/tag refs, then records the result. It does not configure upstream synchronization. If the upstream default branch has moved since the catalog pin was recorded, the workflow stops rather than silently copying a different revision.

## One-time GitHub setup

In the OMEGA AI HUB repository, add an Actions secret named `OMEGA_VAULT_GITHUB_TOKEN`. The token must be authorized to create repositories under `ukaeke-stack` and push to the new repositories. Keep it as a GitHub Actions secret; never put it in source files or chat.

Then open **Actions → OMEGA Independent Vault Copy → Run workflow**, select one approved source, and confirm. The workflow defaults to private repositories.

Large model weights, datasets, container images, and external package assets are separate preservation tasks and are not included merely by copying Git history.
