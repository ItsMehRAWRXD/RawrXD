"""Production-source-linked inventory verification with rejection controls."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
P = ROOT/"scripts/closure/validate_wave26_master_links_source_bound.py"
SPEC = importlib.util.spec_from_file_location("wave26_source_validation", P)
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)

class Wave26Contract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.master = (ROOT/"docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
        cls.ledger = (ROOT/"docs/closure/batches_241_260_300_source_bound_acceptance_20261207.md").read_text(encoding="utf-8")

    def reject(self, master=None, ledger=None):
        with self.assertRaises(ValueError):
            m.verify(self.master if master is None else master,
                     self.ledger if ledger is None else ledger)

    def test_real_source_inventory(self):
        self.assertEqual(m.verify(self.master, self.ledger),
                         {"batches":20,"checks":300,"families":31,"certified":False})

    def test_no_premature_pass(self):
        self.reject(ledger=self.ledger.replace("- [ ] **B241.01**", "- [x] **B241.01**", 1))

    def test_duplicate_id(self):
        self.reject(ledger=self.ledger.replace("[01.08]", "[01.07]", 1))

    def test_modified_requirement(self):
        self.reject(ledger=self.ledger.replace("Prove range-entropy decoder exactness",
                                               "Assume range codec is exact", 1))

    def test_missing_entry(self):
        self.reject(ledger="\n".join(x for x in self.ledger.splitlines()
                                     if "**B241.01**" not in x))

    def test_wrong_primary_label(self):
        self.reject(ledger=self.ledger.replace("## Primary B242", "## Kicker B242", 1))

    def test_wrong_kicker_label(self):
        self.reject(ledger=self.ledger.replace("## Kicker B251", "## Primary B251", 1))

    def test_duplicate_batch(self):
        self.reject(ledger=self.ledger.replace("## Primary B242", "## Primary B241", 1))

    def test_rewrite_master(self):
        self.reject(master=self.master.replace("Prove range-entropy decoder exactness",
                                               "Invent exact decoder", 1))

    def test_remove_master(self):
        self.reject(master=self.master.replace("- [ ] **01.07** Prove range-entropy decoder exactness\n", "", 1))

    def test_fabricate_release(self):
        self.reject(ledger=self.ledger + "\nPROMOTE=1\n")

    def test_extra_task(self):
        self.reject(ledger=self.ledger + "\n- [x] **B260.16** forged\n")

if __name__ == "__main__":
    unittest.main()
