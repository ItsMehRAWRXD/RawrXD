"""Fail-closed release workflow source-contract negative controls."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "release_truth", ROOT / "scripts/closure/validate_release_workflow_truth.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
WORKFLOW = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")

class ReleaseWorkflowTruthTests(unittest.TestCase):
    def test_actual_source_contract(self):
        self.assertEqual(module.verify(WORKFLOW), [])
    def test_fake_ci_success_is_denied(self):
        self.assertTrue(module.verify(WORKFLOW + "\n# ✅ Latest tests passed"))
    def test_public_release_is_denied(self):
        self.assertTrue(module.verify(WORKFLOW.replace("draft: true", "draft: false")))
    def test_missing_exact_sha_is_denied(self):
        self.assertTrue(module.verify(WORKFLOW.replace("head_sha: sha", "head_sha: 'main'")))
    def test_missing_ctest_is_denied(self):
        self.assertTrue(module.verify(WORKFLOW.replace("RELEASE_CTEST=FAIL", "CTEST_MISSING")))
    def test_missing_native_ide_gate_is_denied(self):
        self.assertTrue(module.verify(WORKFLOW.replace(
            "RELEASE_PACKAGE=FAIL: a native IDE binary was not built", "EMPTY")))
    def test_missing_runtime_assets_is_denied(self):
        self.assertTrue(module.verify(WORKFLOW.replace(
            "RELEASE_PACKAGE=FAIL: installed shader/runtime registry assets missing or empty", "EMPTY")))
    def test_fake_staging_claim_denied(self):
        self.assertTrue(module.verify(WORKFLOW + "\n# Staging deployment complete"))
    def test_missing_production_refusal_denied(self):
        self.assertTrue(module.verify(WORKFLOW.replace(
            "PRODUCTION_DEPLOYMENT=NOT_CONFIGURED", "PRODUCTION=FAKE")))
    def test_unsupported_architectures_denied(self):
        self.assertTrue(module.verify(WORKFLOW.replace(
            "platform: [x64]", "platform: [x64, x86, ARM64]")))
    def test_smoke_only_binary_denied(self):
        self.assertTrue(module.verify(WORKFLOW + "\n# quant_scalar_smoke.exe"))

if __name__ == "__main__":
    unittest.main()
