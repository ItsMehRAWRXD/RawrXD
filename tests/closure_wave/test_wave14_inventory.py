import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wave14_inventory", ROOT / "scripts/closure/validate_wave14_inventory.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def fixture():
    lines = ["# Test", ""]
    for b in range(61, 81):
        lines.append(f"## Batch {b} / {'primary' if b <= 70 else 'kicker'} — check")
        for j in range(1, 16):
            lines.append(f"- [ ] **W{b}.{j:02d}** real acceptance target {j}")
    return "\n".join(lines) + "\n"

class Wave14InventoryTests(unittest.TestCase):
    def test_valid(self):
        self.assertFalse(module.check(fixture()))
    def test_missing(self):
        self.assertTrue(module.check(fixture().replace("- [ ] **W61.01** real acceptance target 1\n", "")))
    def test_duplicate(self):
        self.assertTrue(module.check(fixture().replace("**W62.02**", "**W62.01**")))
    def test_checked(self):
        self.assertTrue(module.check(fixture().replace("- [ ] **W63.03**", "- [x] **W63.03**")))
    def test_invalid_checkbox(self):
        self.assertTrue(module.check(fixture().replace("- [ ] **W64.04**", "- [!] **W64.04**")))
    def test_wrong_kicker(self):
        self.assertTrue(module.check(fixture().replace("## Batch 71 / kicker", "## Batch 71 / primary")))
    def test_wrong_order(self):
        self.assertTrue(module.check(fixture().replace("## Batch 70 / primary", "## Batch 81 / primary")))
    def test_extra(self):
        self.assertTrue(module.check(fixture().replace("**W80.15**", "**W80.16**")))
if __name__ == "__main__":
    unittest.main()
