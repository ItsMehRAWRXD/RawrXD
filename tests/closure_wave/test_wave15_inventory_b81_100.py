"""Wave 15 inventory positive and negative controls."""
import importlib.util
from pathlib import Path
import unittest

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wave15_inventory", root / "scripts/closure/validate_wave15_inventory_b81_100.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def fixture():
    lines = ["# Fixture"]
    for b in range(81, 101):
        lines.append(f"## Batch {b} / {'primary' if b <= 90 else 'kicker'} — test")
        for j in range(1, 16):
            lines.append(f"- [ ] **W{b}.{j:02d}** verify some capability")
    return "\n".join(lines) + "\n"

class Wave15InventoryTests(unittest.TestCase):
    def test_valid(self): self.assertEqual(module.verify(fixture()), [])
    def test_missing(self): self.assertTrue(module.verify(fixture().replace("- [ ] **W81.01** verify some capability\n", "")))
    def test_duplicate(self): self.assertTrue(module.verify(fixture().replace("**W82.02**", "**W82.01**")))
    def test_checked(self): self.assertTrue(module.verify(fixture().replace("- [ ] **W83.03**", "- [x] **W83.03**")))
    def test_invalid_checkbox(self): self.assertTrue(module.verify(fixture().replace("- [ ] **W84.04**", "- [!] **W84.04**")))
    def test_wrong_kicker(self): self.assertTrue(module.verify(fixture().replace("## Batch 91 / kicker", "## Batch 91 / primary")))
    def test_wrong_order(self): self.assertTrue(module.verify(fixture().replace("## Batch 90 / primary", "## Batch 99 / primary")))
    def test_extra(self): self.assertTrue(module.verify(fixture().replace("**W100.15**", "**W100.16**")))

if __name__ == "__main__":
    unittest.main()
