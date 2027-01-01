# OMEGA-controlled Agent Reach adapter

**Status:** OMEGA adapter and three source overlays are staged on `agent-reach-omega-adapter`. CI validates the frozen source, applies both overlays in a disposable checkout, imports the selected web/GitHub modules for import-closure checks, and passes the adapter tests. The package is not installed as a distribution; no channel network call, isolated runtime deployment, or production activation has occurred.

## Reuse strategy

OMEGA reuses Agent Reach's existing web and GitHub channel implementations. It does not reimplement search, reading, repository lookup, or issue/PR retrieval. The immutable vault remains unchanged:

- Vault: `ukaeke-stack/omega-vault-agent-reach`
- Source revision: `6b0b283ef90c6078ba1e49d84bfd8b1b24b05722`
- Package: `agent-reach==1.6.3`

The OMEGA overlays change channel loading and GitHub credential handling only in a disposable source copy. The immutable vault is not modified. The public registry interface is retained: direct selection loads only the requested channel, while full iteration still loads all fourteen channels in their original order. Social, browser, video and other components remain preserved for later capability packs.

## Fixed adapter operations

- `search_web(query, limit, timeout)`
- `read_web(target, timeout)`
- `search_github(query, limit, timeout)`
- `read_github(target, timeout)`

GitHub calls force Agent Reach's REST backend. The `gh` CLI path is not used. The third overlay restricts the shared HTTP helper to HTTPS on `api.github.com` and `mcp.exa.ai`, validates every redirect target, ignores ambient proxy variables and caps redirects. A second OMEGA overlay removes the saved-config and environment-token fallback from the GitHub REST helper; the adapter also rejects GitHub token environment variables and an existing Agent Reach config file under HOME. Arbitrary web URL reading is deliberately disabled until the hosted reader's SSRF and redirect behavior is independently validated. Inputs, result counts, timeouts and normalized response sizes are bounded. Results include source revision, retrieval time and a SHA-256 digest.

No shell, arbitrary CLI arguments, install/update, browser/CDP, cookies, social login, or write operations are exposed.

## Security limits

The adapter is not a sandbox or network firewall.

1. The OMEGA HTTP overlay validates the initial URL, every redirect target and the final response URL against the two exact HTTPS provider hosts. It ignores environment proxies and limits redirect hops. This is application-layer host control, not an IP-level firewall: worker egress must still deny private, loopback, link-local, CGNAT, metadata and internal networks, including DNS-rebinding outcomes.
2. Web reading delegates retrieval to Jina/Exa. Local URL syntax validation does not prove that a remote reader safely handles DNS rebinding or redirect-to-private-network cases; URL reading therefore remains disabled.
3. GitHub REST also uses the shared HTTP helper. The credential overlay removes config/token fallback, but the worker must still run with a clean, secret-free environment.
4. CI import-closure tests confirm the selected web/GitHub module imports do not load YouTube/social/browser channels or `yt_dlp`, `requests`, `loguru`, `yaml`, Playwright or Selenium. This is a tested import closure, not a network sandbox or production isolation proof.

Before runtime activation, enforce deny-by-default worker egress, constrain provider destinations, validate DNS and redirects for direct fetches, and run adversarial URL tests. **Arbitrary web URL reading must remain disabled until remote-reader SSRF/redirect behavior is validated or replaced by a controlled fetch path.**

## Required gates

1. Fetch and verify the immutable vault commit and manifest.
2. Apply all three OMEGA overlays to a disposable source copy only.
3. Test import closure: selecting web/GitHub must not load YouTube, social, browser, CDP, tool-manager modules or unnecessary third-party packages.
4. Run adapter unit tests and source-policy tests.
5. Resolve whether the adapter can operate directly from the verified source snapshot with zero third-party runtime dependencies; separately pin and verify any build tooling needed to produce a runtime image.
6. Review package licences/provenance and generate an SPDX or CycloneDX SBOM.
7. Verify a hash-locked offline install in a separate disposable build environment.
8. Provision an ephemeral non-root worker with no host mounts, Docker socket, cloud metadata/control-plane route, and strict resource limits.
9. Run positive and negative integration tests; destroy the worker after evidence collection.
10. Keep capabilities disabled until an administrator approves the tested image digest and exact contract.

The adapter is an integration foundation, not runtime approval. CI run [53216201069](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53216201069) passed: 82 tests, frozen source inventory and hashes, two overlay applications, and AST parsing of 92 Python files. The third fixed-host/redirect overlay and adversarial HTTP policy tests are now added and awaiting the next CI result. A separate preflight run [53215907705](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53215907705) also passed the 11 adapter/lazy-registry tests. No third-party Agent Reach runtime package was installed and no channel network operation was performed. Public GitHub REST and web search may proceed to isolated validation after egress-policy and supply-chain gates. Browser, session, social, video and write-capable channels remain preserved for separate reviews.
