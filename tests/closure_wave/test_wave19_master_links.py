"""Wave19 no-false-pass and master-crosswalk regressions."""
import importlib.util
from pathlib import Path
import unittest

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wave19", root / "scripts/closure/validate_wave19_master_links.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

def fixture():
    master = "\n".join(f"- [ ] **{b:02d}.{j:02d}** Exact target {b}:{j}" for b in range(1,32) for j in range(1,16))+"\n"
    lines = []
    for b in range(161,181):
        lines.append(f"## Batch {b} / {'primary' if b <= 170 else 'kicker'} — fixture")
        for j in range(1,16):
            i = (b-161)*15 + j-1
            src, sub = i//15+1, i%15+1
            lines.append(f"- [ ] **W{b}.{j:02d}** [master:{src:02d}.{sub:02d}] Exact target {src}:{sub}")
    return master, "\n".join(lines)+"\n"

class Wave19Test(unittest.TestCase):
    def setUp(self): self.master, self.wave = fixture()
    def test_valid(self): self.assertEqual(checker.verify(self.master,self.wave), [])
    def test_missing(self): self.assertTrue(checker.verify(self.master,self.wave.replace("- [ ] **W161.01** [master:01.01] Exact target 1:1\n", "")))
    def test_duplicate(self): self.assertTrue(checker.verify(self.master,self.wave.replace("[master:01.02]","[master:01.01]")))
    def test_modified_description(self): self.assertTrue(checker.verify(self.master,self.wave.replace("Exact target 1:2","Forged",1)))
    def test_claimed_pass(self): self.assertTrue(checker.verify(self.master,self.wave.replace("- [ ] **W161.01**", "- [x] **W161.01**")))
    def test_bad_label(self): self.assertTrue(checker.verify(self.master,self.wave.replace("Batch 171 / kicker", "Batch 171 / primary")))
    def test_bad_number(self): self.assertTrue(checker.verify(self.master,self.wave.replace("**W180.15**", "**W180.16**")))
    def test_missing_master(self): self.assertTrue(checker.verify(self.master.replace("- [ ] **31.15** Exact target 31:15\n", ""),self.wave))
    def test_invalid_checkbox(self): self.assertTrue(checker.verify(self.master,self.wave.replace("- [ ] **W161.01**", "- [!] **W161.01**")))
if __name__ == "__main__":
    unittest.main()
