import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
SPEC=importlib.util.spec_from_file_location("wave22",ROOT/"scripts/closure/validate_wave22_master_complement.py")
MODULE=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
MASTER=(ROOT/"docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
WAVE=(ROOT/"docs/closure/batches_141_160_300_complement_master_20261207.md").read_text(encoding="utf-8")
class MasterComplementTests(unittest.TestCase):
    def test_all_465_covered(self):
        self.assertEqual([],MODULE.validate(MASTER,WAVE))
    def test_deleted_line_fails(self):
        self.assertTrue(MODULE.validate(MASTER,WAVE.replace(next(x for x in WAVE.splitlines() if x.startswith("- [ ] **W141.01")), "", 1)))
    def test_unbacked_pass_fails(self):
        self.assertTrue(MODULE.validate(MASTER,WAVE.replace("- [ ] **W141.01","- [x] **W141.01",1)))
    def test_master_description_drift_fails(self):
        self.assertTrue(MODULE.validate(MASTER,WAVE.replace("Prove package-only reconstruction with original GGUF absent","Assert fabricated complete package-only run",1)))
    def test_duplicate_id_fails(self):
        self.assertTrue(MODULE.validate(MASTER,WAVE.replace("[master:01.02]","[master:01.01]",1)))
    def test_wrong_ordinal_fails(self):
        self.assertTrue(MODULE.validate(MASTER,WAVE.replace("**W141.02**","**W141.07**",1)))
    def test_unrecognized_category_fails(self):
        self.assertTrue(MODULE.validate(MASTER,WAVE.replace("— RECHECK; evidence:","— CARRY-IN; evidence:",1)))
    def test_missing_kicker_batch_fails(self):
        self.assertTrue(MODULE.validate(MASTER,WAVE.replace("## Batch 160 / kicker","## Batch 160 / primary",1)))
    def test_corrupted_master_fails(self):
        self.assertTrue(MODULE.validate(MASTER, WAVE.replace(
            "[master:01.01]","[master:99.99]",1)))
    def test_pinned_anchor_coverage_fails(self):
        self.assertTrue(MODULE.validate(MASTER,WAVE.replace(
            "— CARRY-IN; evidence:","— RECHECK; evidence:",1)))
if __name__=="__main__":
    unittest.main()
