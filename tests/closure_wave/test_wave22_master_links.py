"""Wave 22 B161–180 source-inventory regression, not engine certification."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
mod_path = ROOT / "scripts/closure/validate_wave22_master_links.py"
spec = importlib.util.spec_from_file_location("wave22", mod_path)
wave22 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wave22)

def fixture():
    master = "\n".join(f"- [ ] **{b:02d}.{j:02d}** Requirement {b}.{j}"
                       for b in range(1, 32) for j in range(1, 16)) + "\n"
    lines = []
    for batch in range(161, 181):
        group = "primary" if batch <= 170 else "kicker"
        lines.append(f"## Batch {batch} / {group} — fixture")
        source = batch - 160
        for j in range(1, 16):
            lines.append(f"- [ ] **W{batch}.{j:02d}** [master:{source:02d}.{j:02d}] Requirement {source}.{j}")
    return master, "\n".join(lines) + "\n"

class MasterInventoryTests(unittest.TestCase):
    def setUp(self):
        self.master, self.wave = fixture()

    def bad(self, wave=None, master=None):
        self.assertTrue(wave22.validate(self.master if master is None else master,
                                        self.wave if wave is None else wave))
    def test_synthetic_good(self):
        self.assertEqual(wave22.validate(self.master, self.wave), [])
    def test_real_repository_sources(self):
        master = (ROOT / "docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
        wave = (ROOT / "docs/closure/batches_161_180_300_master_linked_checks_20261207_sixledger.md").read_text(encoding="utf-8")
        self.assertEqual(wave22.validate(master, wave), [])
    def test_missing_item(self):
        self.bad(wave=self.wave.replace("- [ ] **W161.01** [master:01.01] Requirement 1.1\n",""))
    def test_claimed_pass(self):
        self.bad(wave=self.wave.replace("- [ ] **W161.01**","- [x] **W161.01**"))
    def test_wrong_description(self):
        self.bad(wave=self.wave.replace("Requirement 1.1", "Fake PASS description",1))
    def test_duplicate_master_id(self):
        self.bad(wave=self.wave.replace("[master:01.02]","[master:01.01]"))
    def test_unknown_source_id(self):
        self.bad(wave=self.wave.replace("[master:20.15]","[master:31.15]"))
    def test_wrong_primary_kicker(self):
        self.bad(wave=self.wave.replace("Batch 171 / kicker","Batch 171 / primary"))
    def test_out_of_order_batch(self):
        self.bad(wave=self.wave.replace("Batch 180 / kicker","Batch 181 / kicker"))
    def test_out_of_order_item(self):
        self.bad(wave=self.wave.replace("**W180.15**","**W180.16**"))
    def test_duplicate_source_master(self):
        self.bad(master=self.master.replace("- [ ] **31.15** Requirement 31.15",
                                            "- [ ] **01.01** Requirement 1.1"))
    def test_removed_source_requirement(self):
        self.bad(master=self.master.replace("- [ ] **31.15** Requirement 31.15\n",""))
    def test_unchecked_header_requirement(self):
        self.bad(wave=self.wave.replace("**W161.03**","**W161.33**"))
    def test_extra_item(self):
        self.bad(wave=self.wave + "- [ ] **W180.16** [master:21.01] Requirement 21.1\n")
    def test_damaged_item_syntax(self):
        self.bad(wave=self.wave.replace("**W161.02** [master:", "**W161.02** [master_id:"))

if __name__ == "__main__":
    unittest.main()
