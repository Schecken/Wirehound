"""Offline stock version and feed input checks. No SDK or signing keys needed."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import prepare
from build import stock_versions


class StockVersionTest(unittest.TestCase):
    def test_shared_recipe(self):
        recipe = "PKG_VERSION:=2.4.1\nPKG_RELEASE:=17\n"
        self.assertEqual(stock_versions(recipe), ("2.4.1-17", "2.4.1-r17"))
        self.assertEqual(prepare.APK_VERSION, prepare.STOCK_VERSION.replace("-", "-r"))

    def test_invalid_recipe(self):
        base = "PKG_VERSION:=2.4.1\n"
        for extra in ("", "PKG_RELEASE:=$(REV)", "PKG_RELEASE:=01",
                      "PKG_RELEASE:=7\nPKG_RELEASE:=8", "PKG_RELEASE:=3/4"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                stock_versions(base + extra)

    def test_wrong_pair_never_reaches_signing(self):
        arch = "x86_64"
        with tempfile.TemporaryDirectory() as tmp:
            sdk = Path(tmp)
            repo = sdk / "wirehound-repo"
            repo.mkdir()
            for name in ("wirehound", "luci-app-wirehound"):
                (repo / f"{name}-{prepare.APK_VERSION}.apk").write_bytes(b"fixture")
            for target, version in (("noarch", "0.0.0-r1"), (arch, prepare.APK_VERSION)):
                with self.subTest(target=target), tempfile.TemporaryDirectory() as work:
                    def metadata(tool, command, *args):
                        self.assertEqual(command, "adbdump")
                        name = "wirehound" if args[-1].name.startswith("wirehound-") else "luci-app-wirehound"
                        cpu, rev = (arch, prepare.APK_VERSION) if name == "wirehound" else (target, version)
                        return json.dumps({"info": {"name": name, "arch": cpu, "version": rev}})

                    with patch.object(prepare, "run", metadata), self.assertRaisesRegex(ValueError, "APK metadata"):
                        prepare.apks(sdk, arch, Path(work), None)


if __name__ == "__main__":
    unittest.main()
