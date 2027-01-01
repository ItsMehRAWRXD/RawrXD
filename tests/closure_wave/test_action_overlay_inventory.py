"""Negative controls: no duplicated or prematurely certified closure tasks."""
import importlib.util
from pathlib import Path
import unittest
BASE=Path(__file__).resolve().parents[2]
MOD=BASE/"scripts/closure/validate_action_overlay.py"
spec=importlib.util.spec_from_file_location("overlay", MOD)
overlay=importlib.util.module_from_spec(spec)
spec.loader.exec_module(overlay)

def batches():
    return "\n".join(
        f"## Batch {b:02d} / {'primary' if b<=50 else 'kicker'} — checklist\n" +
        "\n".join(f"- [ ] **W{b:02d}.{j:02d}** Requirement" for j in range(1,16))
        for b in range(41,61))
def beaconism():
    return "\n".join(f"- [ ] **BEA-{j:02d}** Obligation" for j in range(1,49))
class Inventory(unittest.TestCase):
    def test_exact_actions(self): self.assertEqual(overlay.check_actions(batches()),300)
    def test_exact_beaconism(self): self.assertEqual(overlay.check_beaconism(beaconism()),48)
    def test_duplicate_action(self):
        with self.assertRaisesRegex(ValueError,"duplicate"):
            overlay.check_actions(batches()+"\n- [ ] **W41.01** Another")
    def test_missing_action(self):
        with self.assertRaisesRegex(ValueError,"missing"):
            overlay.check_actions(batches().replace("- [ ] **W60.15** Requirement",""))
    def test_missing_beaconism(self):
        with self.assertRaisesRegex(ValueError,"missing"):
            overlay.check_beaconism(beaconism().replace("- [ ] **BEA-48** Obligation",""))
    def test_duplicate_beaconism(self):
        with self.assertRaisesRegex(ValueError,"duplicate"):
            overlay.check_beaconism(beaconism()+"\n- [ ] **BEA-02** Another")
    def test_premature_action(self):
        with self.assertRaisesRegex(ValueError,"revision-bound"):
            overlay.check_actions(batches().replace("- [ ] **W41.01**","- [x] **W41.01**"))
    def test_premature_beaconism(self):
        with self.assertRaisesRegex(ValueError,"evidence"):
            overlay.check_beaconism(beaconism().replace("- [ ] **BEA-01**","- [x] **BEA-01**"))
    def test_reordered_batch(self):
        with self.assertRaisesRegex(ValueError,"ordered"):
            overlay.check_actions(batches().replace("## Batch 60 / kicker","## Batch 60 / primary"))
if __name__=="__main__":unittest.main()
