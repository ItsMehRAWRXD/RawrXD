"""Source-bound 20x15 validation with no fake-runtime certification."""
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
P=ROOT/"scripts/closure/validate_wave27_master_links.py"
SPEC=importlib.util.spec_from_file_location("wave27_source_contract",P)
V=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)

class MasterLinkContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.master=(ROOT/"docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
        cls.ledger=(ROOT/"docs/closure/batches_261_280_300_verified_source_tasks_20261207.md").read_text(encoding="utf-8")

    def bad(self, master=None, ledger=None):
        with self.assertRaises(ValueError):
            V.validate(self.master if master is None else master,
                       self.ledger if ledger is None else ledger)

    def test_real_master_link_300(self):
        self.assertEqual(V.validate(self.master,self.ledger),
                         {"batches":20,"targets":300,"families":31,"certified":False})
    def test_duplicate_target(self):
        self.bad(ledger=self.ledger.replace("[01.05]", "[01.04]", 1))
    def test_wrong_position(self):
        self.bad(ledger=self.ledger.replace("**B261.01**", "**B261.02**", 1))
    def test_malformed_target(self):
        self.bad(ledger=self.ledger.replace("**B261.01**", "B261.01", 1))
    def test_forged_check(self):
        self.bad(ledger=self.ledger.replace("- [ ] **B261.01**", "- [x] **B261.01**", 1))
    def test_removed_target(self):
        self.bad(ledger="\n".join(x for x in self.ledger.splitlines()
                                   if "**B261.01**" not in x))
    def test_wrong_primary(self):
        self.bad(ledger=self.ledger.replace("## Primary B262", "## Kicker B262", 1))
    def test_wrong_kicker(self):
        self.bad(ledger=self.ledger.replace("## Kicker B271", "## Primary B271", 1))
    def test_duplicated_batch(self):
        self.bad(ledger=self.ledger.replace("## Primary B262", "## Primary B261", 1))
    def test_modified_master(self):
        self.bad(master=self.master.replace("Confirm DICTIONARY reference bounds",
                                           "Fake dictionary validity", 1))
    def test_modified_description(self):
        self.bad(ledger=self.ledger.replace("Confirm DICTIONARY reference bounds",
                                           "Always valid dictionary", 1))
    def test_forged_release_status(self):
        self.bad(ledger=self.ledger + "\nPROMOTE=1\n")
    def test_extra_checked(self):
        self.bad(ledger=self.ledger + "\n- [x] **B280.16** fake\n")

if __name__=="__main__":
    unittest.main()
