from app.install_plan import build_install_plan


def test_python_manifest_produces_non_executable_adapter_plan():
    result = build_install_plan({
        "source_revision": "a" * 40,
        "manifest_evidence": [
            {"path": "requirements.txt", "status": "read_and_parsed"},
        ],
    })
    assert result["detected_runtimes"] == ["python"]
    assert result["installable_by_current_adapter_registry"] is True
    assert result["execution_status"] == "not_started"
    assert "no repository code" in result["warnings"][0].lower()


def test_mixed_supported_and_unsupported_runtimes_block_automatic_install():
    result = build_install_plan({
        "manifest_evidence": [
            {"path": "requirements.txt", "status": "read_and_parsed"},
            {"path": "pom.xml", "status": "read_not_parsed"},
        ],
    })
    assert result["detected_runtimes"] == ["java", "python"]
    assert result["installable_by_current_adapter_registry"] is False
    assert result["blockers"]
    assert any("Multiple runtimes" in item for item in result["warnings"])


def test_unknown_or_missing_manifests_require_manual_review():
    result = build_install_plan({"manifest_evidence": []})
    assert result["installable_by_current_adapter_registry"] is False
    assert result["execution_status"] == "not_started"
    assert result["blockers"]
