import pytest

from app.worker_protocol import (
    InvalidWorkerTransition,
    issue_lease_credential,
    lease_generation_matches,
    lease_token_matches,
    validate_worker_transition,
)


@pytest.mark.parametrize(
    ("current", "target"),
    [
        ("queued", "claimed"),
        ("claimed", "building"),
        ("building", "scanning"),
        ("scanning", "testing"),
        ("testing", "succeeded"),
        ("claimed", "queued"),
        ("queued", "cancelled"),
        ("building", "failed"),
    ],
)
def test_allowed_worker_transitions(current, target):
    validate_worker_transition(current, target)


@pytest.mark.parametrize(
    ("current", "target"),
    [
        ("queued", "building"),
        ("claimed", "succeeded"),
        ("building", "testing"),
        ("succeeded", "queued"),
        ("failed", "claimed"),
        ("cancelled", "building"),
        ("unknown", "queued"),
    ],
)
def test_rejects_invalid_or_terminal_worker_transitions(current, target):
    with pytest.raises(InvalidWorkerTransition):
        validate_worker_transition(current, target)


def test_lease_token_is_random_and_only_hash_is_persistable():
    credential = issue_lease_credential()
    assert len(credential.token) >= 40
    assert len(credential.token_sha256) == 64
    assert credential.token not in credential.token_sha256
    assert lease_token_matches(credential.token, credential.token_sha256)
    assert not lease_token_matches("wrong-token", credential.token_sha256)
    assert not lease_token_matches(credential.token, "invalid")


def test_lease_generation_fences_stale_workers():
    assert lease_generation_matches(3, 3)
    assert not lease_generation_matches(2, 3)
    assert not lease_generation_matches(0, 3)
    assert not lease_generation_matches(True, 1)
