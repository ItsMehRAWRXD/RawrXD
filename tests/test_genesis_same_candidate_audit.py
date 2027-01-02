"""Synthetic unit fixtures: never claim they came from a native runtime."""
import json
import unittest
from genesis_episode_audit import digest
from genesis_same_candidate_audit import audit
import test_genesis_dialogue_rescore as trace_fixtures

class JoinTests(unittest.TestCase):
    def setUp(self):
        self.d=trace_fixtures.AuditTests("test_full_agreement")
        self.d.setUp()
        self.addCleanup(self.d.tearDown)
        self.d.upgrade_to_v4()
        root=self.d.root
        self.exp=root/"inputs";self.obs=root/"episodes";self.recall=root/"recall";self.man=root/"stress.json"
        n=163
        inp=[dict(sequence=i,text=f"fixture turn {i}") for i in range(1,n+1)]
        obs=[dict(**r,page=(r["sequence"]-1)//80+1,slot=(r["sequence"]-1)%80+1) for r in inp]
        rec=[dict(**inp[i-1],process_id=9) for i in (1,160,161,162,163)]
        for p,rows in ((self.exp,inp),(self.obs,obs),(self.recall,rec)):
            p.write_text("".join(json.dumps(r)+"\n" for r in rows))
        self.meta=dict(schema="genesis-episode-audit-v1",target=n,page_capacity=80,
          recorded_turns=n,retained_bytes=5000,writer_process_ids=[8],recall_process_id=9,
          write_failures=0,sequence_drops=0,unindexed_records=0,journal_write_failures=0,process_errors=0,
          exe_sha256=self.d.e,exe_after_sha256=self.d.e,dictionary_sha256=self.d.d,
          dictionary_after_sha256=self.d.d,expected_sha256=digest(self.exp),
          episodes_sha256=digest(self.obs),recall_sha256=digest(self.recall))
        self.save()
    def save(self):self.man.write_text(json.dumps(self.meta))
    def check(self,sha=None,iterations=1,target=163):
        return audit(self.d.exe,self.d.dictionary,self.d.root,self.exp,self.obs,self.recall,self.man,
                     sha or self.d.e,target=target,min_iterations=iterations)
    def test_match(self):
        result=self.check()
        self.assertEqual(result["status"],"MATCH");self.assertFalse(result["certified"])
        self.assertEqual(result["episodes"]["records_matched"],163)
    def test_wrong_exe(self):
        self.meta["exe_sha256"]="a"*64;self.save()
        with self.assertRaisesRegex(ValueError,"exe identity mismatch"):self.check()
    def test_wrong_dict(self):
        self.meta["dictionary_after_sha256"]="a"*64;self.save()
        with self.assertRaisesRegex(ValueError,"stress dictionary identity mismatch"):self.check()
    def test_missing_dict(self):
        del self.meta["dictionary_sha256"];self.save()
        with self.assertRaisesRegex(ValueError,"stress dictionary identity mismatch"):self.check()
    def test_legacy_trace(self):
        self.d.upgrade_to_v3()
        with self.assertRaisesRegex(ValueError,"not schema-4"):self.check()
    def test_insufficient_trace(self):
        with self.assertRaisesRegex(ValueError,"dialogue audit incomplete"):self.check(iterations=6)
    def test_incomplete_stress(self):
        with self.assertRaisesRegex(ValueError,"scope mismatch"):self.check(target=100123)
    def test_wrong_pin(self):
        with self.assertRaisesRegex(ValueError,"candidate pin mismatch"):self.check(sha="a"*64)
    def test_mixed_or_corrupt_export(self):
        self.obs.write_text("changed\n")
        with self.assertRaisesRegex(ValueError,"episodes identity mismatch"):self.check()
if __name__=="__main__":
    unittest.main()
