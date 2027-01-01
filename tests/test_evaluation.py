from datetime import datetime, timezone

from app.evaluation import evaluate_repository_metadata


def test_recent_active_repository_has_strong_metadata_signals():
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    result = evaluate_repository_metadata(
        {
            "archived": False,
            "disabled": False,
            "pushed_at": "2026-12-20T12:00:00Z",
            "license_spdx_id": "MIT",
        },
        now=now,
    )
    assert result["score"] == 100
    assert result["band"] == "strong_metadata_signals"
    assert result["recommendation"] == "continue_review_not_approval"


def test_archived_and_stale_repository_receives_penalties():
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    result = evaluate_repository_metadata(
        {
            "archived": True,
            "disabled": True,
            "pushed_at": "2024-01-01T00:00:00Z",
        },
        now=now,
    )
    assert result["score"] == 0
    assert {item["factor"] for item in result["factors"] if item["impact"] < 0} == {
        "archived",
        "disabled",
        "last_push",
    }


def test_missing_or_invalid_metadata_is_unknown_not_negative():
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    result = evaluate_repository_metadata({"pushed_at": "not-a-date"}, now=now)
    assert result["score"] == 100
    assert all(item["impact"] is None for item in result["factors"])
    assert any("not a quality" in item for item in result["limitations"])


def test_naive_timestamp_is_treated_as_utc():
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    result = evaluate_repository_metadata(
        {"archived": False, "disabled": False, "pushed_at": "2026-12-31T00:00:00"},
        now=now,
    )
    push = next(item for item in result["factors"] if item["factor"] == "last_push")
    assert push["age_days"] == 1
