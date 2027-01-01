from __future__ import annotations

import re
from typing import Any

# Recognized open-source SPDX identifiers commonly used by self-hostable projects.
# This is a screening allowlist, not a legal opinion or a substitute for reading the license.
OPEN_SOURCE_LICENSES = {
    "0BSD", "AFL-3.0", "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later",
    "Apache-2.0", "Artistic-2.0", "BSD-2-Clause", "BSD-3-Clause",
    "BSL-1.0", "CC0-1.0", "ECL-2.0", "EPL-1.0", "EPL-2.0",
    "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0",
    "GPL-3.0-only", "GPL-3.0-or-later", "ISC", "LGPL-2.1",
    "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0",
    "LGPL-3.0-only", "LGPL-3.0-or-later", "MIT", "MPL-2.0",
    "OFL-1.1", "OpenSSL", "Unlicense", "Zlib",
}

MANDATORY_PAID_PATTERNS = [
    r"\b(?:paid|commercial)\s+(?:api\s+)?(?:plan|subscription)\s+(?:is\s+)?required\b",
    r"\bsubscription\s+required\b",
    r"\bpayment\s+required\s+to\s+(?:use|run|access)\b",
    r"\brequires?\s+(?:a\s+)?paid\s+(?:api|account|plan|subscription)\b",
]
MANDATORY_KEY_PATTERNS = [
    r"\b(?:api\s+key|access\s+token|secret\s+key)\s+(?:is\s+)?(?:required|mandatory)\b",
    r"\bmust\s+(?:provide|supply|configure|set)\s+(?:an?\s+)?(?:api\s+key|access\s+token|secret\s+key)\b",
    r"\bmust\s+(?:provide|supply|configure|set)\s+(?:an?\s+)?(?:openai|anthropic|google|replicate|runpod|hugging\s*face)\s+(?:api\s+)?(?:key|token)\b",
    r"\b(?:requires?|requires\s+you\s+to\s+configure)\s+(?:an?\s+)?(?:openai|anthropic|google|replicate|runpod|hugging\s*face)\s+(?:api\s+)?(?:key|token)\b",
]
MANDATORY_ACCOUNT_PATTERNS = [
    r"\b(?:account|registration)\s+(?:is\s+)?(?:required|mandatory)\s+to\s+(?:run|use|access)\b",
    r"\bmust\s+(?:sign\s+up|register|connect\s+an?\s+account)\s+before\s+(?:using|running)\b",
    r"\brequires?\s+(?:a\s+)?(?:third[- ]party|external|cloud provider)\s+account\b",
]


def _matches(text: str, patterns: list[str]) -> list[str]:
    return [pattern for pattern in patterns if re.search(pattern, text, flags=re.IGNORECASE)]


def evaluate_free_self_hosted_policy(
    repository: dict[str, Any],
    readme_text: str | None,
    readme_available: bool,
) -> dict[str, Any]:
    """Screen whether a project fits OMEGA's no-mandatory-paid-API catalogue policy.

    This is deliberately conservative: a positive result is only a candidate for
    isolated installation testing, never proof that the software or model is free.
    """
    license_id = repository.get("license_spdx_id")
    normalized_license = license_id.strip() if isinstance(license_id, str) else ""
    text = readme_text or ""

    paid_matches = _matches(text, MANDATORY_PAID_PATTERNS)
    key_matches = _matches(text, MANDATORY_KEY_PATTERNS)
    account_matches = _matches(text, MANDATORY_ACCOUNT_PATTERNS)

    blockers: list[str] = []
    unknowns: list[str] = []
    if paid_matches:
        blockers.append("README explicitly indicates a mandatory paid plan or subscription.")
    if key_matches:
        blockers.append("README explicitly indicates a mandatory external API key or token.")
    if account_matches:
        blockers.append("README explicitly indicates a mandatory external account or registration.")

    if not normalized_license:
        unknowns.append("No SPDX license identifier was detected in GitHub repository metadata.")
    elif normalized_license not in OPEN_SOURCE_LICENSES:
        blockers.append(f"License '{normalized_license}' is not on OMEGA's recognized open-source screening allowlist.")

    if not readme_available:
        unknowns.append("README evidence could not be retrieved; mandatory external dependencies cannot be screened.")
    elif not text.strip():
        unknowns.append("README evidence is empty; installation and provider requirements remain unverified.")

    if blockers:
        decision = "blocked"
    elif unknowns:
        decision = "manual_review"
    else:
        decision = "candidate_for_free_self_hosted_testing"

    return {
        "policy": "omega_free_self_hosted_v1",
        "decision": decision,
        "eligible_for_free_catalogue": decision == "candidate_for_free_self_hosted_testing",
        "license": {
            "spdx_id": normalized_license or None,
            "recognized_open_source_screen": bool(normalized_license in OPEN_SOURCE_LICENSES),
        },
        "mandatory_dependency_screen": {
            "paid_service_indicators": len(paid_matches),
            "external_api_credential_indicators": len(key_matches),
            "external_account_indicators": len(account_matches),
        },
        "blocking_reasons": blockers,
        "unknowns": unknowns,
        "limitations": [
            "README keyword screening can miss requirements or produce false positives; inspect installation files and source before approval.",
            "Repository license metadata does not establish the license of every dependency, model weight, dataset, or downloaded asset.",
            "No network-isolated installation or runtime test has been performed by this screen.",
            "Cloud compute, storage, bandwidth, and locally downloaded model weights may still incur costs.",
            "A candidate is not labelled FREE AND OPERATIONAL until an isolated test succeeds without paid API credentials or compulsory external accounts.",
        ],
        "next_step": "manual_review" if decision == "manual_review" else "isolated_installation_test" if decision.startswith("candidate") else "reject_or_find_alternative",
    }
