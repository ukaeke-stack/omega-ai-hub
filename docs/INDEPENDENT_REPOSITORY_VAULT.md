# OMEGA Independent Repository Vault

## Policy

Every third-party source repository that OMEGA AI HUB approves for installation must first be preserved as an **independent OMEGA-controlled repository copy**. OMEGA must build and install from that preserved copy, not from a live dependency on the upstream owner's repository.

The purpose is source availability and change isolation: if the upstream owner deletes, renames, privatizes, archives, or changes the original repository, the already-preserved OMEGA source copy must remain available under OMEGA's control.

This is source preservation and operational independence. It does not transfer copyright, authorship, trademarks, or ownership of third-party intellectual property.

## Required lifecycle gate

`discover → inspect → evaluate → approve source and licence → preserve independent copy → verify copy → build from preserved copy → install → test → register capability`

An installation job must not start its build from upstream. It must reference a verified OMEGA vault repository and immutable vault commit.

If a source cannot lawfully be redistributed or copied under its applicable licence/terms, OMEGA must not silently copy it. Mark it `copy_blocked_licence` or `manual_legal_review`; do not install it under the default independent-copy policy unless a documented lawful alternative is approved. Missing licence is not permission to redistribute.

## Copy requirements

For each preserved tool, record:

- Upstream canonical URL, owner/repository name, default branch, and source commit SHA.
- Capture timestamp and the exact source revision used.
- OMEGA-owned destination repository URL and repository ID.
- Independent-copy method and status; destination must not be a GitHub fork with an active upstream relationship.
- Source tree completeness, including submodules and Git LFS pointers/objects where redistribution is permitted and technically feasible.
- Original licence identifier, full licence text snapshot (when present), licence-file path and content hash, and any additional notices.
- README and manifest evidence, dependency lockfiles, build instructions, and provenance.
- SHA-256 integrity manifest for preserved files or a deterministic source archive.
- Model weights, datasets, binaries, and other external assets as separate provenance/licence records. Do not assume their licence matches the source-code licence.
- OMEGA modifications as separate commits with an auditable change history.

The vault must preserve the source at the pinned revision. It must not automatically pull, merge, or synchronise upstream changes. New upstream revisions are separate candidates requiring fresh inspection, review, preservation, and approval.

## Independence checks

Before a copy is marked `verified`, verify that:

1. The destination is a standalone repository controlled by the OMEGA owner/account, not a fork.
2. Its source tree corresponds to the recorded upstream commit.
3. Required source files and permitted assets are present.
4. The integrity manifest matches the copied content.
5. The destination has no submodule, build script, package manifest, or runtime fetch that silently retrieves the tool's own source from upstream.
6. Installation plans and workers use the OMEGA destination URL and pinned vault SHA.
7. No upstream synchronisation is configured.

A successful metadata API response alone is not proof of a complete copy.

## Repository naming and classification

Use a predictable destination naming convention such as `omega-vault-<normalized-tool-name>`, subject to GitHub naming limits and collision handling. Store a stable internal vault ID independently of the name.

Classify records as:

- `omega_snapshot`: untouched preserved source at a pinned revision.
- `omega_modified`: OMEGA has made tracked changes.
- `omega_maintained`: OMEGA actively maintains a derivative with recorded releases.
- `copy_blocked_licence`: copying is not permitted or not established.
- `copy_failed`: preservation did not complete or verification failed.

## Security and credentials

Repository creation and pushing require an explicitly authorized GitHub connection with the minimum repository permissions needed. Never place GitHub tokens in source code, logs, the public repository, or tool metadata. Do not create public copies of private or access-restricted repositories. Do not bypass authentication, rate limits, or access controls.

The copy operation itself must run in a disposable worker, with bounded storage/network/time, no access to control-plane secrets, and auditable job records. Do not execute repository build scripts during copying or source verification.

## What this protects — and what it does not

An independent repository copy protects the preserved source tree from deletion or modification of the upstream repository. It does not guarantee availability of external package registries, container images, model hosting URLs, datasets, license servers, APIs, or other external services. Those dependencies must be inventoried and, where legally permitted, separately cached or mirrored with hashes and provenance.

Copying does not grant broader legal rights than the applicable licence or terms. Preserve notices and comply with attribution, source-distribution, copyleft, patent, trademark, and other conditions. A source-code licence does not automatically license model weights or datasets.

## Non-negotiable installation rule

**No third-party tool is marked installed or operational until its approved source has been preserved in the OMEGA Independent Repository Vault, the copy has passed integrity checks, and the installation has been built from that OMEGA-controlled copy.** Exceptions require an explicit, recorded policy decision and must never be presented as independent-copy compliant.
