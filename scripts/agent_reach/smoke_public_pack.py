from __future__ import annotations

import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root))
from omega import adapter

assert adapter._channel("web").name == "web"
assert adapter._channel("github").name == "github"
try:
    adapter._channel("twitter")
except adapter.AdapterPolicyError:
    pass
else:
    raise AssertionError("uninstalled channels must be rejected")
assert "agent_reach.channels.twitter" not in sys.modules
try:
    adapter.read_web("https://example.com")
except adapter.AdapterPolicyError as exc:
    assert "disabled" in str(exc)
else:
    raise AssertionError("web reading must remain disabled")
try:
    adapter.search_github("test", limit=True)
except adapter.AdapterPolicyError as exc:
    assert "limit" in str(exc)
else:
    raise AssertionError("boolean result limit must be rejected")
assert not any(name.startswith(("requests", "yaml", "loguru", "yt_dlp")) for name in sys.modules)
print("Public web/GitHub isolated source smoke test passed; no provider calls or credentials.")
