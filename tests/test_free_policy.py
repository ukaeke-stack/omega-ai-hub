from app.free_policy import evaluate_free_self_hosted_policy


def test_permissive_license_and_readme_without_mandatory_cloud_dependencies_is_candidate():
    result = evaluate_free_self_hosted_policy(
        {"license_spdx_id": "MIT"},
        "Run locally with the downloaded model weights. No account is needed.",
        True,
    )
    assert result["decision"] == "candidate_for_free_self_hosted_testing"
    assert result["eligible_for_free_catalogue"] is True


def test_mandatory_paid_api_key_blocks_catalogue_candidate():
    result = evaluate_free_self_hosted_policy(
        {"license_spdx_id": "Apache-2.0"},
        "You must provide an OpenAI API key. A paid subscription is required to run this service.",
        True,
    )
    assert result["decision"] == "blocked"
    assert result["eligible_for_free_catalogue"] is False
    assert len(result["blocking_reasons"]) == 2


def test_mandatory_external_account_blocks_catalogue_candidate():
    result = evaluate_free_self_hosted_policy(
        {"license_spdx_id": "MIT"},
        "A third-party account is required to use this hosted service.",
        True,
    )
    assert result["decision"] == "blocked"


def test_missing_license_or_readme_is_manual_review_not_approval():
    result = evaluate_free_self_hosted_policy({}, None, False)
    assert result["decision"] == "manual_review"
    assert result["eligible_for_free_catalogue"] is False
    assert len(result["unknowns"]) == 2


def test_non_allowlisted_license_is_blocked():
    result = evaluate_free_self_hosted_policy(
        {"license_spdx_id": "LicenseRef-Proprietary"},
        "Run the application locally.",
        True,
    )
    assert result["decision"] == "blocked"
    assert result["license"]["recognized_open_source_screen"] is False
