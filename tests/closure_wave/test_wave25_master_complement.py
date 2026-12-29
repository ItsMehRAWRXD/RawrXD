import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
SPEC=importlib.util.spec_from_file_location("check_wave25",ROOT/"scripts/closure/validate_wave25_master_complement.py")
mod=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)
master=(ROOT/"docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
wave=(ROOT/"docs/closure/batches_221_240_300_complement_20261207.md").read_text(encoding="utf-8")

class StrictWave25(unittest.TestCase):
    def test_exact_master_all_465(self):
        self.assertEqual([],mod.validate(master,wave))
    def test_no_checked_items_without_receipts(self):
        self.assertTrue(mod.validate(master,wave.replace("- [ ] **W221.01","- [x] **W221.01",1)))
    def test_no_duplicate_checkpoint_ids(self):
        self.assertTrue(mod.validate(master,wave.replace("**W221.02**","**W221.01**",1)))
    def test_no_duplicate_master_ids(self):
        self.assertTrue(mod.validate(master,wave.replace("[master:01.02]","[master:01.01]",1)))
    def test_no_master_description_drift(self):
        self.assertTrue(mod.validate(master,wave.replace("Prove package-only reconstruction with original GGUF absent","Fake target",1)))
    def test_missing_item_rejected(self):
        line=next(l for l in wave.splitlines() if l.startswith("- [ ] **W221.03"))
        self.assertTrue(mod.validate(master,wave.replace(line+"\n","",1)))
    def test_missing_batch_rejected(self):
        self.assertTrue(mod.validate(master,wave.replace("## Batch 240 / kicker","## Batch 240 / primary",1)))
    def test_wrong_carry_tag_rejected(self):
        self.assertTrue(mod.validate(master,wave.replace("— CARRY-IN; evidence:","— RECHECK; evidence:",1)))
    def test_bad_master_id_rejected(self):
        self.assertTrue(mod.validate(master,wave.replace("[master:01.01]","[master:99.99]",1)))
    def test_empty_evidence_rejected(self):
        self.assertTrue(mod.validate(master,wave.replace("evidence: source SHA, named native regression, applicable physical Win32/AMD receipt","evidence: ",1)))
    def test_master_source_corruption_rejected(self):
        self.assertTrue(mod.validate(master.replace("- [ ] **01.01**","- [ ] **99.99**",1),wave))

if __name__=="__main__":
    unittest.main()
