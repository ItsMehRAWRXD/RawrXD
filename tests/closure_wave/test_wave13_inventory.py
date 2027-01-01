"""Negative controls for Wave 13 structural inventory. Does not certify features."""
import importlib.util
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("wave13", HERE / "scripts/closure/validate_wave13_inventory.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

def fixture():
    out = ["# Test inventory\n"]
    for b in range(41, 61):
        out.append(f"## Batch {b} / {'primary' if b <= 50 else 'kicker'} — fixture\n")
        for i in range(1, 16):
            out.append(f"- [ ] **W{b:02d}.{i:02d}** independent fixture {i}\n")
    return "".join(out)

class InventoryTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(mod.validate(fixture()), [])
    def test_missing_target(self):
        self.assertTrue(mod.validate(fixture().replace("- [ ] **W43.03** independent fixture 3\n", "")))
    def test_duplicate_target(self):
        self.assertTrue(mod.validate(fixture().replace("**W43.03**", "**W43.02**")))
    def test_checked_without_evidence(self):
        self.assertTrue(mod.validate(fixture().replace("- [ ] **W42.01**", "- [x] **W42.01**")))
    def test_out_of_order(self):
        self.assertTrue(mod.validate(fixture().replace("## Batch 50 / primary", "## Batch 61 / primary")))
    def test_wrong_kicker_category(self):
        self.assertTrue(mod.validate(fixture().replace("## Batch 51 / kicker", "## Batch 51 / primary")))
    def test_malformed_checkbox(self):
        self.assertTrue(mod.validate(fixture().replace("- [ ] **W43.03**", "- [!] **W43.03**")))
    def test_missing_batch(self):
        self.assertTrue(mod.validate(fixture().replace("## Batch 50 / primary", "### Batch 50 / primary")))
if __name__ == "__main__":
    unittest.main()
