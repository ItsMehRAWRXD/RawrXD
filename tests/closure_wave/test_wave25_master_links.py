"""Actual-source and mutation-negative acceptance inventory tests."""
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
SOURCE=ROOT/"scripts/closure/validate_wave25_master_links.py"
spec=importlib.util.spec_from_file_location("wave25", SOURCE)
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class Wave25SourceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.master=(ROOT/"docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
        cls.ledger=(ROOT/"docs/closure/batches_221_240_300_source_bound_acceptance_20261207.md").read_text(encoding="utf-8")
    def bad(self, master=None, ledger=None):
        with self.assertRaises(ValueError):
            module.verify(self.master if master is None else master,
                          self.ledger if ledger is None else ledger)
    def test_actual_ledger(self):
        self.assertEqual(module.verify(self.master,self.ledger),
                         {"batches":20,"requirements":300,"families":31,"certified":False})
    def test_duplicate_canonical(self):
        self.bad(ledger=self.ledger.replace("[01.02]", "[01.01]",1))
    def test_mutated_text(self):
        self.bad(ledger=self.ledger.replace("Prove package-only reconstruction with original GGUF absent",
                                           "Assume package-only works",1))
    def test_checked_with_no_evidence(self):
        self.bad(ledger=self.ledger.replace("- [ ] **B221.01**","- [x] **B221.01**",1))
    def test_wrong_header(self):
        self.bad(ledger=self.ledger.replace("## Primary B222","## Primary B221",1))
    def test_wrong_role(self):
        self.bad(ledger=self.ledger.replace("## Kicker B231","## Primary B231",1))
    def test_missing(self):
        self.bad(ledger="\n".join(x for x in self.ledger.splitlines()
                                  if "**B221.01**" not in x))
    def test_forged_release(self):
        self.bad(ledger=self.ledger+"\nCERTIFIED=1\n")
    def test_missing_master(self):
        self.bad(master=self.master.replace("- [ ] **01.01** Prove package-only reconstruction with original GGUF absent\n","",1))
    def test_extra_task(self):
        self.bad(ledger=self.ledger+"\n- [x] **B240.16** fake\n")
    def test_master_rewrite(self):
        self.bad(master=self.master.replace("Prove package-only reconstruction with original GGUF absent","not true",1))
    def test_wrong_task_position(self):
        self.bad(ledger=self.ledger.replace("**B221.01**","**B221.02**",1))
if __name__=="__main__":
    unittest.main()
