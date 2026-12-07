import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wave17", ROOT / "scripts/closure/validate_wave17_master_rotation.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def fixture():
    master = []
    for b in range(1, 32):
        for j in range(1, 16):
            master.append(f"- [ ] **{b:02d}.{j:02d}** Task {b}.{j}")
    selected = [(b, j) for b in range(1, 21) for j in range(1, 16)]
    wave = []
    for b in range(121, 141):
        wave.append(f"## Batch {b} / {'primary' if b <= 130 else 'kicker'} — test")
        for j in range(1, 16):
            src, seq = selected[(b-121)*15+j-1]
            wave.append(f"- [ ] **W{b}.{j:02d}** [master:{src:02d}.{seq:02d}] Task {src}.{seq}")
    return "\n".join(master)+"\n", "\n".join(wave)+"\n"

class TestWave17(unittest.TestCase):
    def setUp(self):
        self.master, self.wave = fixture()
    def test_valid(self): self.assertEqual(m.validate(self.master,self.wave), [])
    def test_missing(self): self.assertTrue(m.validate(self.master,self.wave.replace("- [ ] **W121.01** [master:01.01] Task 1.1\n","")))
    def test_duplicate_master(self): self.assertTrue(m.validate(self.master,self.wave.replace("[master:01.02]","[master:01.01]")))
    def test_false_pass(self): self.assertTrue(m.validate(self.master,self.wave.replace("- [ ] **W121.01**","- [x] **W121.01**")))
    def test_wrong_description(self): self.assertTrue(m.validate(self.master,self.wave.replace("Task 1.1", "Modified 1.1")))
    def test_wrong_category(self): self.assertTrue(m.validate(self.master,self.wave.replace("Batch 131 / kicker","Batch 131 / primary")))
    def test_bad_numbering(self): self.assertTrue(m.validate(self.master,self.wave.replace("**W140.15**","**W140.16**")))
    def test_missing_master(self): self.assertTrue(m.validate(self.master.replace("- [ ] **31.15** Task 31.15\n",""),self.wave))

if __name__ == "__main__":
    unittest.main()
