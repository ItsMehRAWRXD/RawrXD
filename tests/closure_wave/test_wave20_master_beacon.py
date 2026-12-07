"""Wave20 crosswalk and 48-gate Beaconism integrity regressions."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wave20", ROOT / "scripts/closure/validate_wave20_master_beacon.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def fixture():
    master = "\n".join(f"- [ ] **{b:02d}.{j:02d}** Master {b}:{j}" for b in range(1,32) for j in range(1,16))+"\n"
    wave = []
    for b in range(181,201):
        wave.append(f"## Batch {b} / {'primary' if b <= 190 else 'kicker'} — fixture")
        for j in range(1,16):
            i=(b-181)*15+j-1
            source,sub=i//15+1,i%15+1
            wave.append(f"- [ ] **W{b}.{j:02d}** [master:{source:02d}.{sub:02d}] Master {source}:{sub}")
    beacon = "\n".join(f"- [ ] **BEA-{j:02d}** Beacon requirement {j}" for j in range(1,49))+"\n"
    return master, "\n".join(wave)+"\n", beacon

class Wave20Test(unittest.TestCase):
    def setUp(self): self.master,self.wave,self.beacon=fixture()
    def check(self, master=None, wave=None, beacon=None):
        return m.validate(self.master if master is None else master,
                          self.wave if wave is None else wave,
                          self.beacon if beacon is None else beacon)
    def test_valid(self): self.assertEqual(self.check(), [])
    def test_missing_wave(self): self.assertTrue(self.check(wave=self.wave.replace("- [ ] **W181.01** [master:01.01] Master 1:1\n","")))
    def test_duplicate_master_link(self): self.assertTrue(self.check(wave=self.wave.replace("[master:01.02]","[master:01.01]")))
    def test_wrong_master_description(self): self.assertTrue(self.check(wave=self.wave.replace("Master 1:1", "Invented", 1)))
    def test_false_wave_pass(self): self.assertTrue(self.check(wave=self.wave.replace("- [ ] **W181.01**","- [x] **W181.01**")))
    def test_wrong_batch_type(self): self.assertTrue(self.check(wave=self.wave.replace("Batch 191 / kicker","Batch 191 / primary")))
    def test_wrong_wave_id(self): self.assertTrue(self.check(wave=self.wave.replace("**W200.15**","**W200.16**")))
    def test_missing_beacon_gate(self): self.assertTrue(self.check(beacon=self.beacon.replace("- [ ] **BEA-48** Beacon requirement 48\n","")))
    def test_duplicate_beacon_gate(self): self.assertTrue(self.check(beacon=self.beacon.replace("**BEA-48**","**BEA-47**")))
    def test_checked_beacon(self): self.assertTrue(self.check(beacon=self.beacon.replace("- [ ] **BEA-01**","- [x] **BEA-01**")))
    def test_malformed_beacon(self): self.assertTrue(self.check(beacon=self.beacon.replace("- [ ] **BEA-01**","- [!] **BEA-01**")))
    def test_missing_master(self): self.assertTrue(self.check(master=self.master.replace("- [ ] **31.15** Master 31:15\n","")))
if __name__ == "__main__":
    unittest.main()
