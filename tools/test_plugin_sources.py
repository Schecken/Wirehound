"""Run with python3 -B -m unittest discover -s tools -p test_plugin_sources.py."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import plugin_sources as src


class Sources(unittest.TestCase):
    def test_version(self):
        self.assertEqual(src.port_version("DISTVERSION= 1.10.0\nPORTREVISION= 2\nPORTEPOCH= 1"),
                         "1.10.0_2,1")
        self.assertEqual(src.port_version("PORTVERSION= 5.0.d20251224\nPORTEPOCH= 1"),
                         "5.0.d20251224,1")

    def test_fetch_and_tamper(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            fixture = base / "fixture"
            fixture.write_bytes(b"example")
            sha = src.digest(fixture)
            target = base / "sources/sample.tar"
            with self.assertRaises(ValueError):
                src.obtain(target, fixture.as_uri(), True, 6, sha)
            with self.assertRaises(ValueError):
                src.obtain(target, fixture.as_uri(), True, 7, "0" * 64)
            self.assertFalse(target.exists())
            src.obtain(target, fixture.as_uri(), True, 7, sha)
            target.write_bytes(b"example!")
            with self.assertRaises(ValueError):
                src.obtain(target, "", False, 7, sha)
            target.write_bytes(b"tamper!")
            with self.assertRaises(ValueError):
                src.obtain(target, "", False, 7, sha)

    def test_offline_and_symlink(self):
        with tempfile.TemporaryDirectory() as directory, patch("urllib.request.urlopen") as client:
            base = Path(directory)
            with self.assertRaises(ValueError):
                src.obtain(base / "missing", "", False)
            (base / "link").symlink_to(base / "missing")
            with self.assertRaises(ValueError):
                src.obtain(base / "link", "", True)
            client.assert_not_called()
