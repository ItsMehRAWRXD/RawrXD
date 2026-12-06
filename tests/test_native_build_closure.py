import tempfile
import unittest
from pathlib import Path

from tools.native_build_closure import (
    audit_cmake_targets,
    parse_link_log,
    validate_manifest,
)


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
            self.assertTrue(validate_manifest(root, manifest)["pass"])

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


class CMakeInventoryTests(unittest.TestCase):
    def test_multiline_targets_and_comments(self):
        with tempfile.TemporaryDirectory() as temp:
            cmake = Path(temp) / "CMakeLists.txt"
            cmake.write_text(
                "# add_library(fake ignored.cpp)\n"
                "add_library(real STATIC\n"
                "  src/core.cpp # inline comment\n"
                "  \"src/quoted.cpp\"\n"
                ")\n",
                encoding="utf-8",
            )
            result = audit_cmake_targets([cmake])
            self.assertEqual(len(result["targets"]), 1)
            self.assertEqual(
                result["targets"][0]["literal_sources"],
                ["src/core.cpp", "src/quoted.cpp"],
            )

    def test_duplicate_direct_source_is_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            cmake = Path(temp) / "CMakeLists.txt"
            cmake.write_text(
                "add_library(first src/deep2/vulkan_compute.cpp)\n"
                "add_executable(second src/deep2/vulkan_compute.cpp)\n",
                encoding="utf-8",
            )
            result = audit_cmake_targets([cmake])
            self.assertIn("src/deep2/vulkan_compute.cpp", result["repeated_direct_source_membership"])
            self.assertFalse(result["pass"])

    def test_variable_expansion_is_reported_as_unresolved_scope(self):
        with tempfile.TemporaryDirectory() as temp:
            cmake = Path(temp) / "CMakeLists.txt"
            cmake.write_text("add_library(core ${ENGINE_SOURCES} src/core.cpp)\n", encoding="utf-8")
            result = audit_cmake_targets([cmake])
            self.assertTrue(any("${ENGINE_SOURCES}" in x["argument"] for x in result["unevaluated_arguments"]))


if __name__ == "__main__":
    unittest.main()
