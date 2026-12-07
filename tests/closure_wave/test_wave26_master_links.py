import importlib.util
import pathlib
import unittest

R = pathlib.Path(__file__).resolve().parents[2]
S = importlib.util.spec_from_file_location("check", R / "scripts/closure/validate_wave26_master_links.py")
V = importlib.util.module_from_spec(S)
S.loader.exec_module(V)
M = (R / "docs/closure/31_batch_465_target_ledger_20261207.md").read_text(encoding="utf-8")
W = (R / "docs/closure/batches_241_260_300_master_linked_20261207.md").read_text(encoding="utf-8")

class Tests(unittest.TestCase):
    def test_reference(self): V.validate(M,W)
    def test_forged_pass(self):
        with self.assertRaises(ValueError): V.validate(M,W.replace("- [ ] **B241.01**","- [x] **B241.01**",1))
    def test_bad_description(self):
        with self.assertRaises(ValueError): V.validate(M,W.replace("Prove package-only reconstruction","Claim package-only reconstruction",1))
    def test_duplicate(self):
        with self.assertRaises(ValueError): V.validate(M,W.replace("01.02 Confirm RAW","01.01 Confirm RAW",1))
    def test_lost_batch(self):
        with self.assertRaises(ValueError): V.validate(M,W.replace("## Kicker B251","## Kicker B299",1))
    def test_deleted_item(self):
        with self.assertRaises(ValueError): V.validate(M,"\n".join(x for x in W.splitlines() if not x.startswith("- [ ] **B241.01**")))
    def test_corrupt_master(self):
        with self.assertRaises(ValueError): V.validate(M.replace("Prove package-only reconstruction","Replace package-only reconstruction",1),W)
if __name__=="__main__": unittest.main()
