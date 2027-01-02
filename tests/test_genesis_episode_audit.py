"""Auditor unit tests on explicitly synthetic records, never runtime evidence."""
import json
import tempfile
from pathlib import Path
import unittest
from genesis_episode_audit import audit,digest

class TestAudit(unittest.TestCase):
    def setUp(self):
        self.dir=tempfile.TemporaryDirectory()
        d=Path(self.dir.name)
        self.paths=[d/x for x in ("fixture.bin","input.jsonl","episodes.jsonl","recall.jsonl","manifest.json")]
        self.paths[0].write_bytes(b"synthetic identity fixture; NOT Genesis")
        self.expected=[dict(sequence=i,text=f"turn {i}") for i in range(1,164)]
        self.episodes=[dict(**r,page=(r["sequence"]-1)//80+1,slot=(r["sequence"]-1)%80+1) for r in self.expected]
        self.recall=[dict(**self.expected[i-1],process_id=22) for i in (1,160,161,162,163)]
        self.meta=dict(schema="genesis-episode-audit-v1",target=163,page_capacity=80,recorded_turns=163,
                       retained_bytes=4096,writer_process_ids=[11,12],recall_process_id=22,
                       write_failures=0,sequence_drops=0,unindexed_records=0,journal_write_failures=0,process_errors=0)
    def tearDown(self):
        self.dir.cleanup()
    def persist(self):
        for p,rows in zip(self.paths[1:4],(self.expected,self.episodes,self.recall)):
            p.write_text("".join(json.dumps(x)+"\n" for x in rows))
        for name,p in zip(("exe","expected","episodes","recall"),self.paths):
            self.meta[name+"_sha256"]=digest(p)
        self.meta["exe_after_sha256"]=digest(self.paths[0])
        self.paths[4].write_text(json.dumps(self.meta))
    def run_audit(self):
        return audit(*self.paths,target=163)
    def rejected(self):
        self.persist()
        with self.assertRaises(ValueError): self.run_audit()
    def test_good_partial(self):
        self.persist(); r=self.run_audit()
        self.assertEqual((r["records_matched"],r["final_page"],r["final_page_slots"],r["restart_probes_matched"]),(163,3,3,5))
        self.assertFalse(r["certified"])
    def test_short(self): self.episodes.pop(); self.rejected()
    def test_extra(self): self.episodes.append(self.episodes[-1]); self.rejected()
    def test_duplicate_sequence(self): self.episodes[80]["sequence"]=80; self.rejected()
    def test_wrong_payload(self): self.episodes[-1]["text"]="wrong"; self.rejected()
    def test_wrong_page(self): self.episodes[-1]["page"]=2; self.rejected()
    def test_wrong_slot(self): self.episodes[-1]["slot"]=4; self.rejected()
    def test_missing_probe(self): self.recall.pop(); self.rejected()
    def test_duplicate_probe(self): self.recall.append(self.recall[-1]); self.rejected()
    def test_probe_wrong_text(self): self.recall[-1]["text"]="wrong"; self.rejected()
    def test_same_process(self): self.meta["recall_process_id"]=11; self.rejected()
    def test_wrong_recall_process(self): self.recall[-1]["process_id"]=11; self.rejected()
    def test_reported_errors(self): self.meta["write_failures"]=1; self.rejected()
    def test_budget(self): self.meta["retained_bytes"]=50*1024*1024+1; self.rejected()
    def test_incomplete_counter(self): self.meta["recorded_turns"]=162; self.rejected()
    def test_bool_counter(self): self.meta["process_errors"]=False; self.rejected()
    def test_changed_executable(self):
        self.persist(); self.paths[0].write_bytes(b"changed")
        with self.assertRaises(ValueError): self.run_audit()
    def test_changed_export(self):
        self.persist(); self.paths[2].write_text("edited")
        with self.assertRaises(ValueError): self.run_audit()

if __name__=="__main__":
    unittest.main()
