"""B181–200 exact-master policy regression; no simulated inference success."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
module_path = ROOT / "scripts/closure/validate_wave23_master_links_crosswalk15.py"
spec = importlib.util.spec_from_file_location("wave23", module_path)
wave23 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wave23)

def fixture():
    master = "\n".join(f"- [ ] **{b:02d}.{j:02d}** Requirement {b}.{j}"
                       for b in range(1, 32) for j in range(1, 16)) + "\n"
    wave = []
    for idx, source in enumerate(wave23.SOURCES):
        b = 181 + idx
        wave.append(f"## Batch {b} / {'primary' if b<=190 else 'kicker'} — fixture")
        for j in range(1, 16):
            wave.append(f"- [ ] **W{b}.{j:02d}** [master:{source:02d}.{j:02d}] Requirement {source}.{j}")
    return master, "\n".join(wave) + "\n"

class SourceCrosswalkTests(unittest.TestCase):
    def setUp(self):
        self.master, self.wave = fixture()
    def expect_bad(self, ledger=None, master=None):
        self.assertTrue(wave23.validate(self.master if master is None else master,
                                        self.wave if ledger is None else ledger))
    def test_valid_fixture(self):
        self.assertEqual(wave23.validate(self.master, self.wave), [])
    def test_repository_ledger(self):
        a = (ROOT / "docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
        b = (ROOT / "docs/closure/batches_181_200_300_master_linked_checks_20261207_crosswalk15.md").read_text(encoding="utf-8")
        self.assertEqual(wave23.validate(a,b), [])
    def test_false_completion(self):
        self.expect_bad(ledger=self.wave.replace("- [ ] **W181.01**", "- [x] **W181.01**"))
    def test_duplicate_target(self):
        self.expect_bad(ledger=self.wave.replace("[master:01.02]", "[master:01.01]"))
    def test_wrong_source_batch(self):
        self.expect_bad(ledger=self.wave.replace("[master:21.01]", "[master:07.01]"))
    def test_altered_description(self):
        self.expect_bad(ledger=self.wave.replace("Requirement 1.1", "Fabricated", 1))
    def test_missing_line(self):
        self.expect_bad(ledger=self.wave.replace("- [ ] **W181.01** [master:01.01] Requirement 1.1\n", ""))
    def test_extra_line(self):
        self.expect_bad(ledger=self.wave + "- [ ] **W200.16** [master:20.01] Requirement 20.1\n")
    def test_item_numbering(self):
        self.expect_bad(ledger=self.wave.replace("**W200.15**", "**W200.16**"))
    def test_primary_kicker(self):
        self.expect_bad(ledger=self.wave.replace("Batch 191 / kicker", "Batch 191 / primary"))
    def test_extra_batch(self):
        self.expect_bad(ledger=self.wave + "\n## Batch 201 / kicker — fake\n")
    def test_missing_batch(self):
        self.expect_bad(ledger=self.wave.replace("## Batch 200 / kicker", "## Batch 199 / kicker"))
    def test_missing_master(self):
        self.expect_bad(master=self.master.replace("- [ ] **31.15** Requirement 31.15\n", ""))
    def test_duplicate_master(self):
        self.expect_bad(master=self.master.replace("- [ ] **31.15** Requirement 31.15",
                                            "- [ ] **01.01** Requirement 1.1"))
    def test_forged_id_syntax(self):
        self.expect_bad(ledger=self.wave.replace("**W181.03** [master:", "**W181.03** [source:"))

if __name__ == "__main__":
    unittest.main()
