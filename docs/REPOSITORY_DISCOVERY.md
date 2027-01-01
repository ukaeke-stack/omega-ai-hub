# Repository discovery

## Current GitHub provider

The first provider is the public GitHub REST API. It supports:

- searching repositories by GitHub search syntax, sorted by stars;
- inspecting repository metadata and the root directory listing;
- recording language, license metadata, timestamps, topics, stars, archive status, default branch, and common root manifest hints.

Endpoints:

- `GET /v1/discovery/github/search?query=...&limit=10`
- `GET /v1/discovery/github/inspect?url=https%3A%2F%2Fgithub.com%2Fowner%2Frepo`

An optional `GITHUB_TOKEN` environment variable increases GitHub API rate limits. Use a least-privilege token with public repository read access only. Do not put the token in source control.

## What this does not establish

This provider does not clone repositories or read their source code. It does not inspect dependency trees, run static analysis, detect vulnerabilities, validate licenses, install packages, download model weights, or prove that a project works. A detected manifest only suggests a possible runtime family.

The inspection output deliberately includes a `not_checked` list and a conservative `candidate_for_manual_review` recommendation. It must not be interpreted as an approval score.

## Next inspection layer

1. Resolve the default branch to an immutable commit SHA.
2. Fetch bounded manifest files by content API and parse them as data.
3. Identify Docker build instructions, dependency lockfiles, model download requirements, and external service dependencies.
4. Run dependency and source scanners in a separate disposable worker.
5. Produce an evidence-backed report with timestamps and pinned revision.
6. Require human review before any build or installation job.
