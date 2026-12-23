"""The release script: consistent versions, and the same zip every time."""
import importlib.util
import os
import shutil
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("release", os.path.join(ROOT, "scripts", "release.py"))
release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release)


class Release(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.out, True)

    def test_this_checkout_is_consistent(self):
        self.assertEqual(release.problems(), [])

    def test_a_wrong_version_or_tag_is_found(self):
        self.assertTrue(any("the tag is v9.9.9" in text for text in release.problems("v9.9.9")))
        with mock.patch.object(release, "version", return_value="9.9.9"):
            self.assertGreaterEqual(len(release.problems()), 2)

    def test_same_files_give_the_same_zip(self):
        one, path = release.build(os.path.join(self.out, "a"))
        two, _path = release.build(os.path.join(self.out, "b"))
        self.assertEqual(one, two)
        with open(os.path.join(self.out, "a", "SHA256SUMS")) as handle:
            self.assertEqual(handle.read(), "%s  %s\n" % (one, os.path.basename(path)))
        with zipfile.ZipFile(path) as packed:
            names = packed.namelist()
            self.assertIsNone(packed.testzip())
        for name in ("ghostscan/LICENSE", "ghostscan/THIRD_PARTY_NOTICES.md", "ghostscan/hooks/hooks.json",
                     "ghostscan/.claude-plugin/plugin.json", "ghostscan/scripts/ghostscan.py"):
            self.assertIn(name, names)
        self.assertFalse([name for name in names if "tests" in name or name.endswith(".pyc")])

    def test_foreign_imports_are_noticed(self):
        path = os.path.join(self.out, "x.py")
        with open(path, "w") as handle:
            handle.write("import json\nimport requests\nfrom . import y\n")
        if hasattr(release.sys, "stdlib_module_names"):
            self.assertEqual(release.foreign(path), ["requests"])


if __name__ == "__main__":
    unittest.main()
