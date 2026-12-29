import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
SPEC=importlib.util.spec_from_file_location("validator",ROOT/"scripts/closure/validate_wave24_master_complement.py")
mod=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)
master=(ROOT/"docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
wave=(ROOT/"docs/closure/batches_201_220_300_master_complement_20261207.md").read_text(encoding="utf-8")
class Wave24Tests(unittest.TestCase):
    def test_exact_source(self):
        self.assertEqual([],mod.validate(master,wave))
    def test_checked_without_receipt(self):
        self.assertTrue(mod.validate(master,wave.replace("- [ ] **W201.01","- [x] **W201.01",1)))
    def test_duplicated_checkpoint(self):
        self.assertTrue(mod.validate(master,wave.replace("**W201.02**","**W201.01**",1)))
    def test_duplicated_master(self):
        self.assertTrue(mod.validate(master,wave.replace("[master:01.02]","[master:01.01]",1)))
    def test_renamed_requirement(self):
        self.assertTrue(mod.validate(master,wave.replace("Prove package-only reconstruction with original GGUF absent","Pretend package validated",1)))
    def test_missing_item(self):
        s=next(x for x in wave.splitlines() if x.startswith("- [ ] **W201.03"))
        self.assertTrue(mod.validate(master,wave.replace(s+"\n","",1)))
    def test_missing_batch(self):
        self.assertTrue(mod.validate(master,wave.replace("## Batch 220 / kicker","## Batch 220 / primary",1)))
    def test_missing_crosswave_tag(self):
        self.assertTrue(mod.validate(master,wave.replace("— CARRY-IN; evidence:","— RECHECK; evidence:",1)))
    def test_invalid_master_id(self):
        self.assertTrue(mod.validate(master,wave.replace("[master:01.01]","[master:99.99]",1)))
    def test_missing_evidence(self):
        self.assertTrue(mod.validate(master,wave.replace("evidence: exact source SHA, named regression, real applicable hardware/GUI receipt","evidence: ",1)))
    def test_master_source_corruption(self):
        self.assertTrue(mod.validate(master.replace("- [ ] **01.01**","- [ ] **99.99**",1),wave))
if __name__=="__main__":
    unittest.main()
