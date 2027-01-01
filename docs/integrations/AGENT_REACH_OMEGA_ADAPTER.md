# OMEGA-controlled Agent Reach adapter

**Status:** implementation staged on branch `agent-reach-omega-adapter`; not installed, executed against Agent Reach, or enabled in production.

## Reuse strategy

OMEGA reuses Agent Reach's existing web and GitHub channel implementations. It does not reimplement search, reading, repository lookup, or issue/PR retrieval. The immutable vault remains unchanged:

- Vault: `ukaeke-stack/omega-vault-agent-reach`
- Source revision: `6b0b283ef90c6078ba1e49d84bfd8b1b24b05722`
- Package: `agent-reach==1.6.3`

The OMEGA patch changes channel loading only in a disposable runtime copy. The public registry interface is retained. Direct selection loads only the requested channel; iterating the full registry still loads all fourteen channels in their original order. Social, browser, video and other components remain preserved for later capability packs.

## Fixed adapter operations

- `search_web(query, limit, timeout)`
- `read_web(target, timeout)`
- `search_github(query, limit, timeout)`
- `read_github(target, timeout)`

GitHub calls force Agent Reach's REST backend. The `gh` CLI path is not used. Arbitrary web URL reading is deliberately disabled until the hosted reader's SSRF and redirect behavior is independently validated. The adapter rejects GitHub token environment variables and an existing Agent Reach config file under HOME. Inputs, result counts and timeouts are bounded. Results include source revision, retrieval time and a SHA-256 digest.

No shell, arbitrary CLI arguments, install/update, browser/CDP, cookies, social login, or write operations are exposed.

## Security limits

The adapter is not a sandbox or network firewall.

1. Agent Reach's shared HTTP helper follows redirects without independently revalidating every destination.
2. Web reading delegates retrieval to Jina/Exa. Local URL syntax validation does not prove that a remote reader safely handles DNS rebinding or redirect-to-private-network cases.
3. GitHub REST also uses the shared HTTP helper.
4. Clean HOME checks do not replace a credential-free image and secret-free process environment.

Before runtime activation, enforce deny-by-default worker egress, constrain provider destinations, validate DNS and redirects for direct fetches, and run adversarial URL tests. **Arbitrary web URL reading must remain disabled until remote-reader SSRF/redirect behavior is validated or replaced by a controlled fetch path.**

## Required gates

1. Fetch and verify the immutable vault commit and manifest.
2. Apply the lazy-registry patch to a disposable source copy only.
3. Test import closure: selecting web/GitHub must not load YouTube, social, browser, CDP, or tool-manager modules.
4. Run adapter unit tests.
5. Resolve a platform-specific hash lock from the actual patched import closure.
6. Review package licences/provenance and generate an SPDX or CycloneDX SBOM.
7. Verify a hash-locked offline install in a separate disposable build environment.
8. Provision an ephemeral non-root worker with no host mounts, Docker socket, cloud metadata/control-plane route, and strict resource limits.
9. Run positive and negative integration tests; destroy the worker after evidence collection.
10. Keep capabilities disabled until an administrator approves the tested image digest and exact contract.

The adapter is an integration foundation, not runtime approval. Public GitHub REST and web search may proceed to isolated validation after import-closure and supply-chain gates. Browser, session, social, video and write-capable channels remain preserved for separate reviews.
