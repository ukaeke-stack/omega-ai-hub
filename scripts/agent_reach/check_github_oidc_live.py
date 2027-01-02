"""Perform a credential-free live compatibility check of GitHub Actions OIDC metadata.

This checks only public discovery metadata and public signing keys. It does not
request a GitHub OIDC token, use repository secrets, or authenticate as a worker.
"""
from __future__ import annotations

import json
import sys

from worker.github_oidc_jwks import GitHubOIDCJWKSCache


def main() -> int:
    try:
        keyset = GitHubOIDCJWKSCache().get(timeout=5.0)
    except Exception as exc:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "error_type": type(exc).__name__,
                    "message": str(exc),
                },
                sort_keys=True,
            )
        )
        return 1

    keys = keyset.jwks.get("keys", [])
    result = {
        "status": "passed",
        "issuer": keyset.issuer,
        "key_count": len(keys),
        "key_ids": sorted(key["kid"] for key in keys),
        "cache_lifetime_seconds": max(
            0, int(keyset.expires_at - keyset.fetched_at)
        ),
        "token_requested": False,
        "credentials_used": False,
    }
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
