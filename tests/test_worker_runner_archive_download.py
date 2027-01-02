import hashlib

import pytest

from worker.run_worker import WorkerRunError, _download_archive


class FakeResponse:
    def __init__(self, body, headers=None, status_code=200, redirect=False):
        self.body = body
        self.headers = headers or {}
        self.status_code = status_code
        self.is_redirect = redirect

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_raw(self):
        yield from self.body


class FakeClient:
    def __init__(self, response):
        self.response = response
        self.request = None

    def stream(self, method, path, **kwargs):
        self.request = (method, path, kwargs)
        return self.response


def call(client, digest):
    return _download_archive(
        client,
        job_id="123e4567-e89b-12d3-a456-426614174000",
        lease_token="x" * 48,
        lease_generation=1,
        expected_digest=digest,
    )


def test_worker_archive_download_streams_and_verifies_exact_bytes():
    body = [b"archive-", b"payload"]
    raw = b"".join(body)
    digest = hashlib.sha256(raw).hexdigest()
    client = FakeClient(FakeResponse(
        body,
        {"content-length": str(len(raw)), "x-omega-archive-sha256": digest},
    ))
    assert call(client, digest) == raw
    assert client.request[0:2] == (
        "POST", "/v1/jobs/123e4567-e89b-12d3-a456-426614174000/archive"
    )


def test_worker_archive_download_rejects_digest_mismatch():
    raw = b"source"
    expected = hashlib.sha256(b"other").hexdigest()
    client = FakeClient(FakeResponse(
        [raw],
        {"content-length": str(len(raw)), "x-omega-archive-sha256": expected},
    ))
    with pytest.raises(WorkerRunError, match="does not match"):
        call(client, expected)


@pytest.mark.parametrize("headers", [
    {"content-length": str(25 * 1024 * 1024 + 1)},
    {"content-length": "not-a-number"},
    {"content-encoding": "gzip"},
])
def test_worker_archive_download_rejects_unsafe_headers(headers):
    client = FakeClient(FakeResponse([b"x"], headers))
    with pytest.raises(WorkerRunError):
        call(client, hashlib.sha256(b"x").hexdigest())


def test_worker_archive_download_enforces_stream_limit_without_content_length():
    raw = b"x" * (25 * 1024 * 1024 + 1)
    client = FakeClient(FakeResponse(
        [raw],
        {"x-omega-archive-sha256": hashlib.sha256(raw).hexdigest()},
    ))
    with pytest.raises(WorkerRunError, match="size limit"):
        call(client, hashlib.sha256(raw).hexdigest())


def test_worker_archive_download_rejects_empty_body():
    digest = hashlib.sha256(b"").hexdigest()
    client = FakeClient(FakeResponse([], {"x-omega-archive-sha256": digest}))
    with pytest.raises(WorkerRunError, match="empty"):
        call(client, digest)
