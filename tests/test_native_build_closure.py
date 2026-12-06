import json
import tempfile
import unittest
from pathlib import Path

from tools.native_build_closure import parse_link_log, validate_manifest


class LinkLogTests(unittest.TestCase):
    def test_msvc_and_gnu_symbols_are_deduplicated(self):
        log = """
        file.obj : error LNK2001: unresolved external symbol ?GetStats@BackendModifiers@Agent@RawrXD@@
        file.obj : error LNK2019: unresolved external symbol ?GetStats@BackendModifiers@Agent@RawrXD@@, referenced in function main
        undefined reference to `RawrXD::Agent::BackendModifiers::PreparePrompt()`
        """
        parsed = parse_link_log(log)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["code"], "LNK2001")
        self.assertIn("PreparePrompt", parsed[1]["symbol"])

    def test_manifest_checks_existence_and_registration(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "CMakeLists.txt").write_text("add_library(core src/core.cpp)\n", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src/core.cpp").write_text("int core() { return 0; }\n", encoding="utf-8")
            manifest = {"targets": {"core": {"required_sources": ["src/core.cpp"]}}}
            result = validate_manifest(root, manifest)
            self.assertTrue(result["pass"])

    def test_manifest_fails_closed_on_missing_or_unregistered_source(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "CMakeLists.txt").write_text("add_library(core src/other.cpp)\n", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src/core.cpp").write_text("", encoding="utf-8")
            manifest = {"targets": {"core": {"required_sources": ["src/core.cpp", "src/missing.cpp"]}}}
            result = validate_manifest(root, manifest)
            self.assertFalse(result["pass"])
            self.assertEqual(result["targets"][0]["missing_sources"], ["src/missing.cpp"])
            self.assertFalse(result["targets"][0]["registration"][0]["registered"])


if __name__ == "__main__":
    unittest.main()
