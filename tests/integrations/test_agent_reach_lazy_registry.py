from __future__ import annotations

import importlib.util
import os
import sys
import types
import unittest
from unittest import skipUnless
from pathlib import Path
from unittest.mock import patch


@skipUnless(os.environ.get("AGENT_REACH_SOURCE_DIR"), "requires the disposable Agent Reach source overlay")
class LazyRegistryTests(unittest.TestCase):
    def setUp(self):
        source_root = Path(os.environ["AGENT_REACH_SOURCE_DIR"])
        init_file = source_root / "agent_reach" / "channels" / "__init__.py"
        package_name = "omega_test_agent_reach_channels"
        package = types.ModuleType(package_name)
        package.__path__ = [str(init_file.parent)]
        sys.modules[package_name] = package
        base = types.ModuleType(package_name + ".base")
        base.Channel = type("Channel", (), {})
        sys.modules[package_name + ".base"] = base
        spec = importlib.util.spec_from_file_location(
            package_name, init_file, submodule_search_locations=[str(init_file.parent)]
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules[package_name] = module
        assert spec and spec.loader
        spec.loader.exec_module(module)
        self.module = module
        self.loaded = []

    def tearDown(self):
        for name in list(sys.modules):
            if name == "omega_test_agent_reach_channels" or name.startswith("omega_test_agent_reach_channels."):
                del sys.modules[name]

    def _fake_import(self, module_name, package):
        self.loaded.append(module_name)
        short_name = module_name.rsplit(".", 1)[-1]
        class_names = {
            "github": "GitHubChannel", "twitter": "TwitterChannel", "youtube": "YouTubeChannel",
            "reddit": "RedditChannel", "facebook": "FacebookChannel", "instagram": "InstagramChannel",
            "bilibili": "BilibiliChannel", "xiaohongshu": "XiaoHongShuChannel",
            "linkedin": "LinkedInChannel", "boss": "BossChannel", "v2ex": "V2EXChannel",
            "xueqiu": "XueqiuChannel", "xiaoyuzhou": "XiaoyuzhouChannel", "web": "WebChannel",
        }
        cls_name = class_names[short_name]
        channel_type = type(cls_name, (), {"name": short_name})
        return types.SimpleNamespace(**{cls_name: channel_type})

    def test_selected_channel_does_not_import_the_rest(self):
        with patch.object(self.module, "import_module", side_effect=self._fake_import):
            self.assertEqual(self.module.get_channel("web").name, "web")
            self.assertEqual(self.loaded, [".web"])
            self.assertEqual(self.module.get_channel("github").name, "github")
            self.assertEqual(self.loaded, [".web", ".github"])

    def test_full_registry_retains_all_fourteen_channels_in_order(self):
        with patch.object(self.module, "import_module", side_effect=self._fake_import):
            channels = self.module.get_all_channels()
        self.assertEqual(len(channels), 14)
        self.assertEqual(
            [channel.name for channel in channels],
            ["github", "twitter", "youtube", "reddit", "facebook", "instagram",
             "bilibili", "xiaohongshu", "linkedin", "boss", "v2ex", "xueqiu",
             "xiaoyuzhou", "web"],
        )
        self.assertEqual(len(self.loaded), 14)


if __name__ == "__main__":
    unittest.main()
