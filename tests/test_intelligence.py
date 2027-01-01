import base64
import json

from app import intelligence


def test_analysis_pins_revision_and_parses_bounded_manifests(monkeypatch):
    revision = "a" * 40
    package = {"dependencies": {"fastapi": "^0.115.0"}, "devDependencies": {"pytest": "^8"}}
    calls = []

    def fake_request(path, params=None):
        calls.append((path, params))
        if path == "/repos/example/tool":
            return {"full_name": "example/tool", "name": "tool", "default_branch": "main"}
        if path == "/repos/example/tool/commits/main":
            return {"sha": revision}
        if path == "/repos/example/tool/contents":
            return [
                {"type": "file", "name": "package.json", "path": "package.json", "size": 100},
                {"type": "file", "name": "requirements.txt", "path": "requirements.txt", "size": 40},
                {"type": "file", "name": "README.md", "path": "README.md", "size": 60},
                {"type": "file", "name": "large.whl", "path": "large.whl", "size": 900000},
            ]
        if path.endswith("/contents/package.json"):
            raw = json.dumps(package).encode()
            return {"encoding": "base64", "content": base64.b64encode(raw).decode(), "sha": "blob123"}
        if path.endswith("/contents/requirements.txt"):
            raw = b"fastapi>=0.115\n# comment\nhttpx<1\n"
            return {"encoding": "base64", "content": base64.b64encode(raw).decode(), "sha": "blob456"}
        if path.endswith("/contents/README.md"):
            raw = b"Run locally with downloaded model weights. No paid API key is required."
            return {"encoding": "base64", "content": base64.b64encode(raw).decode(), "sha": "readme789"}
        raise AssertionError(f"Unexpected GitHub request: {path}")

    monkeypatch.setattr(intelligence.discovery, "_request", fake_request)
    result = intelligence.analyze_github_repository("https://github.com/example/tool")

    assert result["source_revision"] == revision
    assert result["source_ref"] == "main"
    assert result["dependency_count"] == 4
    assert {item["name"] for item in result["dependencies"]} == {"fastapi", "pytest", "httpx"}
    assert all(params == {"ref": revision} for path, params in calls if "/contents" in path)
    assert result["recommendation"] == "candidate_for_manual_review"
    assert result["readme_evidence"]["status"] == "read"
    assert "No paid API key" in result["readme_text"]


def test_analysis_rejects_missing_immutable_sha(monkeypatch):
    def fake_request(path, params=None):
        if path == "/repos/example/tool":
            return {"default_branch": "main"}
        if path.endswith("/commits/main"):
            return {"sha": "not-a-commit"}
        raise AssertionError(path)

    monkeypatch.setattr(intelligence.discovery, "_request", fake_request)
    from fastapi import HTTPException
    try:
        intelligence.analyze_github_repository("https://github.com/example/tool")
    except HTTPException as exc:
        assert exc.status_code == 502
    else:
        raise AssertionError("Invalid commit SHA must be rejected")


def test_dependency_parser_does_not_treat_flags_as_packages():
    parsed = intelligence._dependencies_from_manifest(
        "requirements.txt",
        "# comment\n-r other.txt\n-e git+https://example/repo\nrequests>=2.0\n",
    )
    assert parsed == [{"name": "requests", "constraint": ">=2.0"}]
