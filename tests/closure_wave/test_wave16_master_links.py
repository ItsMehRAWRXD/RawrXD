"""Wave 16 canonical crosswalk negative controls."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wave16", ROOT / "scripts/closure/validate_wave16_master_links.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def fixture():
    master = []
    for b in range(1, 32):
        for i in range(1, 16):
            master.append(f"- [ ] **{b:02d}.{i:02d}** Canonical requirement {b}.{i}")
    targets = []
    selected = [(b, i) for b in range(1, 21) for i in range(1, 16)]
    for b in range(101, 121):
        targets.append(f"## Batch {b} / {'primary' if b <= 110 else 'kicker'} — fixture")
        for i in range(1, 16):
            c, n = selected[(b - 101) * 15 + i - 1]
            targets.append(f"- [ ] **W{b}.{i:02d}** [master:{c:02d}.{n:02d}] Canonical requirement {c}.{n}")
    return "\n".join(master), "\n".join(targets)

class Wave16CrosswalkTests(unittest.TestCase):
    def setUp(self):
        self.master, self.ledger = fixture()
    def test_clean(self):
        self.assertEqual(module.verify(self.master, self.ledger), [])
    def test_missing(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("- [ ] **W101.01** [master:01.01] Canonical requirement 1.1", "")))
    def test_duplicate_master_link(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("[master:01.02]", "[master:01.01]")))
    def test_rewritten_description(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("Canonical requirement 1.2", "Wrong claim", 1)))
    def test_false_check(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("- [ ] **W101.01**", "- [x] **W101.01**")))
    def test_wrong_batch_category(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("Batch 111 / kicker", "Batch 111 / primary")))
    def test_unknown_master(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("[master:01.01]", "[master:99.01]")))
    def test_bad_wave_number(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("**W120.15**", "**W120.16**")))
    def test_missing_master_target(self):
        self.assertTrue(module.verify(self.master.replace("- [ ] **31.15** Canonical requirement 31.15", ""), self.ledger))
if __name__ == "__main__":
    unittest.main()
