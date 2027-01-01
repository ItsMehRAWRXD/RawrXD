import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "validate_wave15_inventory", ROOT / "scripts/closure/validate_wave15_inventory.py")
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)
MASTER = (ROOT / "docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
WAVE = (ROOT / "docs/closure/wave15_batches_81_100_300_evidence_rotation_20261207.md").read_text(encoding="utf-8")

class Wave15InventoryTests(unittest.TestCase):
    def test_actual_inventory(self):
        self.assertEqual([], module.validate(MASTER, WAVE))
    def test_duplicate_master_mapping_fails(self):
        self.assertTrue(module.validate(MASTER, WAVE.replace("master 02.02", "master 02.01", 1)))
    def test_missing_item_fails(self):
        self.assertTrue(module.validate(MASTER, WAVE.replace(
            next(line for line in WAVE.splitlines() if line.startswith("- [ ] **W81.01")), "", 1)))
    def test_fabricated_checkmark_fails(self):
        self.assertTrue(module.validate(MASTER, WAVE.replace("- [ ] **W81.01", "- [x] **W81.01", 1)))
    def test_batch_order_fails(self):
        self.assertTrue(module.validate(MASTER, WAVE.replace("## Batch 81", "## Batch 101", 1)))
    def test_fake_desc_fails(self):
        self.assertTrue(module.validate(MASTER, WAVE.replace(
            "Capture CPU reference prefill logits", "Pretend CPU logits are perfect", 1)))
    def test_lane_removed_fails(self):
        self.assertTrue(module.validate(MASTER, WAVE.replace(
            "### Deep2 / inference backend", "### Vendor cloud / inference backend", 1)))
    def test_master_modified_fails(self):
        self.assertTrue(module.validate(MASTER.replace(
            "Prove package-only reconstruction with original GGUF absent",
            "Assert unverified package-only reconstruction", 1), WAVE))

if __name__ == "__main__":
    unittest.main()
