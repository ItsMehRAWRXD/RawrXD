"""Wave27 master complement negative tests; no hardware certification."""
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("wave27",ROOT/"scripts/closure/validate_wave27_master_complement.py")
checker=importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
MASTER_PATH=ROOT/"docs/closure/31_batch_465_target_ledger_20261207.md"
WAVE_PATH=ROOT/"docs/closure/batches_261_280_300_master_complement_20261207.md"

class Wave27Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.master=MASTER_PATH.read_text(encoding="utf-8")
        cls.wave=WAVE_PATH.read_text(encoding="utf-8")
    def run_check(self, master=None,wave=None):
        return checker.validate(self.master if master is None else master,
                                self.wave if wave is None else wave)
    def test_authentic_ledger(self):self.assertEqual(self.run_check(),[])
    def test_false_check(self):self.assertTrue(self.run_check(wave=self.wave.replace("- [ ] **W261.01**","- [x] **W261.01**")))
    def test_modified_description(self):
        self.assertTrue(self.run_check(wave=self.wave.replace("[master:01.01]","[master:01.02]",1)))
    def test_missing_batch(self):self.assertTrue(self.run_check(wave=self.wave.replace("## Batch 280 / kicker","## Batch 281 / kicker")))
    def test_wrong_category(self):self.assertTrue(self.run_check(wave=self.wave.replace("Batch 271 / kicker","Batch 271 / primary")))
    def test_duplicate_id(self):self.assertTrue(self.run_check(wave=self.wave.replace("[master:01.02]","[master:01.01]",1)))
    def test_missing_master(self):self.assertTrue(self.run_check(master=self.master.replace("**31.15**","**31.16**",1)))
    def test_missing_item(self):
        lines=self.wave.splitlines(keepends=True)
        lines=[x for x in lines if not x.startswith("- [ ] **W261.01**")]
        self.assertTrue(self.run_check(wave="".join(lines)))
    def test_invalid_marker(self):self.assertTrue(self.run_check(wave=self.wave.replace("- [ ] **W261.01**","- [!] **W261.01**")))
    def test_pinned_baseline(self):self.assertEqual(len(checker.PINNED_B241_260),300)

if __name__=="__main__":unittest.main()
