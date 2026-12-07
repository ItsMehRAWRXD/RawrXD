#!/usr/bin/env python3
"""Mutation-negative tests against the exact live canonical ledger."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / "scripts/closure/validate_wave23_master_links.py"
spec = importlib.util.spec_from_file_location("wave23_validate", PATH)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

class Wave23Contracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.master = (ROOT / "docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
        cls.ledger = (ROOT / "docs/closure/batches_181_200_300_master_linked_checks_20261207.md").read_text(encoding="utf-8")

    def rejected(self, master=None, ledger=None):
        with self.assertRaises(ValueError):
            v.validate(self.master if master is None else master,
                       self.ledger if ledger is None else ledger)

    def test_real_300_source_bound_checks(self):
        self.assertEqual(v.validate(self.master, self.ledger),
                         {"batches": 20, "targets": 300, "families": 31, "certified": False})

    def test_checked_entry(self):
        self.rejected(ledger=self.ledger.replace("- [ ] **B181.01**", "- [x] **B181.01**", 1))

    def test_duplicate_id(self):
        self.rejected(ledger=self.ledger.replace("[01.05]", "[01.04]", 1))

    def test_description_forgery(self):
        self.rejected(ledger=self.ledger.replace("Confirm DICTIONARY reference bounds",
                                                "Fabricated parity PASS", 1))

    def test_missing_check(self):
        self.rejected(ledger="\n".join(line for line in self.ledger.splitlines()
                                        if "**B181.01**" not in line))

    def test_duplicate_batch_heading(self):
        self.rejected(ledger=self.ledger.replace("## Primary B182", "## Primary B181", 1))

    def test_kicker_mislabeled(self):
        self.rejected(ledger=self.ledger.replace("## Kicker B191", "## Primary B191", 1))

    def test_master_source_changed(self):
        self.rejected(master=self.master.replace("Confirm DICTIONARY reference bounds",
                                                "Changed task", 1))

    def test_release_promotion_forgery(self):
        self.rejected(ledger=self.ledger + "\nPROMOTE=1\n")

    def test_master_missing_entry(self):
        self.rejected(master=self.master.replace(
            "- [ ] **01.04** Confirm DICTIONARY reference bounds\n", "", 1))

    def test_wrong_index(self):
        self.rejected(ledger=self.ledger.replace("**B181.01**", "**B181.02**", 1))

    def test_extra_check(self):
        self.rejected(ledger=self.ledger + "\n- [x] **B200.16** fabricated\n")

if __name__ == "__main__":
    unittest.main()
