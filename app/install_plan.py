from __future__ import annotations

from typing import Any

# This registry describes installation adapters that can be implemented safely.
# It deliberately does not emit shell commands or execute repository build scripts.
RUNTIME_ADAPTERS = {
    "requirements.txt": {
        "runtime": "python",
        "package_manager": "pip",
        "status": "planned_adapter",
        "install_strategy": "Create an isolated virtual environment and install pinned/resolved dependencies.",
    },
    "pyproject.toml": {
        "runtime": "python",
        "package_manager": "pip_or_project_backend",
        "status": "planned_adapter",
        "install_strategy": "Inspect the declared build backend, then install in an isolated environment.",
    },
    "package.json": {
        "runtime": "node",
        "package_manager": "npm_or_declared_lockfile_manager",
        "status": "planned_adapter",
        "install_strategy": "Require a supported lockfile and install with scripts disabled during dependency resolution.",
    },
    "go.mod": {
        "runtime": "go",
        "package_manager": "go_modules",
        "status": "planned_adapter",
        "install_strategy": "Resolve modules in a restricted build worker and compile without privileged access.",
    },
    "Cargo.toml": {
        "runtime": "rust",
        "package_manager": "cargo",
        "status": "planned_adapter",
        "install_strategy": "Resolve crates and build in a restricted worker with resource and network limits.",
    },
    "pom.xml": {
        "runtime": "java",
        "package_manager": "maven",
        "status": "not_yet_supported",
        "install_strategy": "Requires a dedicated Maven adapter and lock/provenance policy.",
    },
    "build.gradle": {
        "runtime": "java",
        "package_manager": "gradle",
        "status": "not_yet_supported",
        "install_strategy": "Requires a dedicated Gradle adapter and wrapper validation.",
    },
    "build.gradle.kts": {
        "runtime": "java",
        "package_manager": "gradle",
        "status": "not_yet_supported",
        "install_strategy": "Requires a dedicated Gradle adapter and wrapper validation.",
    },
}


def build_install_plan(analysis: dict[str, Any]) -> dict[str, Any]:
    """Create a non-executable installation preflight from pinned manifest evidence."""
    evidence = analysis.get("manifest_evidence", [])
    paths = [
        item.get("path")
        for item in evidence
        if isinstance(item, dict) and item.get("status") in {"read_and_parsed", "read_not_parsed"}
    ]
    adapters = [
        {"manifest": path, **RUNTIME_ADAPTERS[path]}
        for path in paths
        if path in RUNTIME_ADAPTERS
    ]
    supported = [item for item in adapters if item["status"] == "planned_adapter"]
    unsupported = [item for item in adapters if item["status"] != "planned_adapter"]
    runtimes = sorted({item["runtime"] for item in adapters})
    blockers: list[str] = []
    warnings: list[str] = []

    if not adapters:
        blockers.append("No recognized root manifest was available to select an installation adapter.")
    if unsupported:
        blockers.append("One or more detected runtimes do not yet have an installation adapter.")
    if len(runtimes) > 1:
        warnings.append("Multiple runtimes were detected; a coordinated multi-stage build plan is required.")
    if not paths:
        warnings.append("No supported root manifest was successfully read.")
    warnings.extend([
        "This is a preflight plan only; no repository code, build script, package lifecycle hook, or dependency was executed.",
        "Lockfiles, transitive dependencies, model weights, system packages, GPU requirements, and external service requirements still need inspection.",
        "README screening is not proof that the project works without paid credentials; an isolated credential-free test is mandatory.",
    ])

    return {
        "plan_version": "omega_install_preflight_v1",
        "source_revision": analysis.get("source_revision"),
        "detected_manifests": paths,
        "detected_runtimes": runtimes,
        "adapters": adapters,
        "installable_by_current_adapter_registry": bool(supported) and not unsupported,
        "adapter_coverage": {
            "planned_adapter_count": len(supported),
            "unsupported_adapter_count": len(unsupported),
        },
        "blockers": blockers,
        "warnings": warnings,
        "execution_status": "not_started",
        "next_step": "manual_review_and_worker_design" if blockers else "implement_and_test_disposable_worker_adapter",
    }
