import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
file = ROOT / "scripts/closure/validate_wave27_master_links.py"
spec = importlib.util.spec_from_file_location("validator", file)
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)
MASTER = (ROOT / "docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
WAVE = (ROOT / "docs/closure/batches_261_280_300_master_linked_20261207.md").read_text(encoding="utf-8")

class TestWave27(unittest.TestCase):
    def test_valid_master(self): validator.validate(MASTER, WAVE)
    def reject(self, modified_master, modified_wave):
        with self.assertRaises(ValueError): validator.validate(modified_master, modified_wave)
    def test_checked_without_evidence(self): self.reject(MASTER, WAVE.replace("- [ ] **B261.01**", "- [x] **B261.01**", 1))
    def test_rewritten(self): self.reject(MASTER, WAVE.replace("Prove package-only reconstruction", "Claim package-only reconstruction", 1))
    def test_duplicate(self): self.reject(MASTER, WAVE.replace("[01.02] Confirm RAW", "[01.01] Confirm RAW", 1))
    def test_missing_batch(self): self.reject(MASTER, WAVE.replace("## Kicker B271", "## Kicker B299", 1))
    def test_missing_item(self): self.reject(MASTER, "\n".join(x for x in WAVE.splitlines() if not x.startswith("- [ ] **B261.01**")))
    def test_wrong_proof(self): self.reject(MASTER, WAVE.replace("proof: commit, executable test, exact-SHA receipt", "proof: source exists", 1))
    def test_corrupt_master(self): self.reject(MASTER.replace("Prove package-only reconstruction", "Changed requirement", 1), WAVE)

if __name__ == "__main__": unittest.main()
