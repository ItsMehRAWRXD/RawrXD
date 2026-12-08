"""Wave18 inventory contract tests; synthetic fixtures are not engine PASS."""
import importlib.util
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wave18", ROOT / "scripts/closure/validate_wave18_master_links.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def fixture():
    master = "\n".join(f"- [ ] **{b:02d}.{j:02d}** Requirement {b}.{j}" for b in range(1,32) for j in range(1,16))
    wave = []
    for b in range(141,161):
        wave.append(f"## Batch {b} / {'primary' if b <= 150 else 'kicker'} — fixture")
        for j in range(1,16):
            x = (b-141)*15+j-1
            src, idx = x//15+1,x%15+1
            wave.append(f"- [ ] **W{b}.{j:02d}** [master:{src:02d}.{idx:02d}] Requirement {src}.{idx}")
    return master+"\n", "\n".join(wave)+"\n"

class Wave18Tests(unittest.TestCase):
    def setUp(self):
        self.master, self.wave = fixture()
    def test_valid(self): self.assertEqual(module.validate(self.master, self.wave), [])
    def test_missing_item(self): self.assertTrue(module.validate(self.master, self.wave.replace("- [ ] **W141.01** [master:01.01] Requirement 1.1\n","")))
    def test_checked_item(self): self.assertTrue(module.validate(self.master, self.wave.replace("- [ ] **W141.01**","- [x] **W141.01**")))
    def test_changed_description(self): self.assertTrue(module.validate(self.master, self.wave.replace("Requirement 1.1", "Fabricated",1)))
    def test_duplicate_master_id(self): self.assertTrue(module.validate(self.master, self.wave.replace("[master:01.02]","[master:01.01]")))
    def test_wrong_batch_type(self): self.assertTrue(module.validate(self.master, self.wave.replace("Batch 151 / kicker","Batch 151 / primary")))
    def test_bad_item_order(self): self.assertTrue(module.validate(self.master, self.wave.replace("**W160.15**","**W160.16**")))
    def test_missing_master(self): self.assertTrue(module.validate(self.master.replace("- [ ] **31.15** Requirement 31.15\n",""),self.wave))
if __name__ == "__main__":
    unittest.main()
