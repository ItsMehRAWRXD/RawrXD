"""Wave 19 canonical crosswalk negative controls."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wave19", ROOT / "scripts/closure/validate_wave19_master_links_crosswalk.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def fixture():
    master = []
    for b in range(1, 32):
        for i in range(1, 16):
            master.append(f"- [ ] **{b:02d}.{i:02d}** Canonical requirement {b}.{i}")
    targets = []
    # This wave covers six immediate ledgers and advanced batches 17–30.
    selected = [(b, i) for b in [1,2,3,4,5,6,*range(17,31)] for i in range(1,16)]
    for b in range(121, 141):
        targets.append(f"## Batch {b} / {'primary' if b <= 130 else 'kicker'} — fixture")
        for i in range(1, 16):
            c, n = selected[(b - 121) * 15 + i - 1]
            targets.append(f"- [ ] **W{b}.{i:02d}** [master:{c:02d}.{n:02d}] Canonical requirement {c}.{n}")
    return "\n".join(master), "\n".join(targets)

class Wave19CrosswalkTests(unittest.TestCase):
    def setUp(self):
        self.master, self.ledger = fixture()
    def test_clean(self):
        self.assertEqual(module.verify(self.master, self.ledger), [])
    def test_missing(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("- [ ] **W121.01** [master:01.01] Canonical requirement 1.1", "")))
    def test_duplicate_master_link(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("[master:01.02]", "[master:01.01]")))
    def test_rewritten_description(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("Canonical requirement 1.2", "Wrong claim", 1)))
    def test_false_check(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("- [ ] **W121.01**", "- [x] **W121.01**")))
    def test_wrong_batch_category(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("Batch 131 / kicker", "Batch 131 / primary")))
    def test_unknown_master(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("[master:01.01]", "[master:99.01]")))
    def test_bad_wave_number(self):
        self.assertTrue(module.verify(self.master, self.ledger.replace("**W140.15**", "**W140.16**")))
    def test_missing_master_target(self):
        self.assertTrue(module.verify(self.master.replace("- [ ] **31.15** Canonical requirement 31.15", ""), self.ledger))
if __name__ == "__main__":
    unittest.main()
