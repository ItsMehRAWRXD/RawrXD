"""Audit-unit fixtures only: these authored records test scoring/validation.
They are not captured Genesis outputs or evidence of native gate closure."""
import base64
import json
from pathlib import Path
import tempfile
import unittest
from genesis_dialogue_trace import CASES, score
from genesis_dialogue_rescore import audit, digest

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.exe=self.root/"identity.fixture"
        self.dictionary=self.root/"dictionary.fixture"
        self.exe.write_bytes(b"test identity bytes")
        self.dictionary.write_bytes(b"test dictionary bytes")
        self.e=digest(self.exe.read_bytes()); self.d=digest(self.dictionary.read_bytes())
        self.rows=[]
        for term,d1,d2,s1,s2 in CASES:
            for j,prompt in enumerate((f"What does {term} mean {d1}?",f"What about {d2}?","Explain that meaning more")):
                turn=dict(user=prompt,genesis=f"{term} {d2}",senses=s1 if j==0 else s2,
                          intent=("semantic_explain","contextual_domain_switch","explanatory_followup")[j])
                raw=json.dumps({"turns":[turn]}).encode()
                self.rows.append(dict(iteration=0,case=term,turn_index=j,input=prompt,journal="journal-000",
                     returncode=0,error=None,turn=turn,stdout=raw.decode(),stderr="",stdout_b64=base64.b64encode(raw).decode(),
                     stderr_b64="",stdout_sha256=digest(raw),stderr_sha256=digest(b""),
                     exe_sha256_before=self.e,exe_sha256_after=self.e,
                     dictionary_sha256_before=self.d,dictionary_sha256_after=self.d))
        self.manifest=dict(schema_version=2,exe_sha256=self.e,dictionary_sha256=self.d,iterations=1,expected_turns=12)
        self.write()

    def tearDown(self): self.tmp.cleanup()
    def write(self):
        groups=[dict(iteration=0,case=case[0],**score(self.rows[i*3:i*3+3],case)) for i,case in enumerate(CASES)]
        raw="".join(json.dumps(r)+"\n" for r in self.rows).encode()
        error_counts={}
        for r in self.rows:
            if r["error"]:error_counts[r["error"]]=error_counts.get(r["error"],0)+1
        legacy=sum(sum(g["legacy"]) for g in groups); strict=sum(sum(g["strict"]) for g in groups)
        self.summary=dict(schema_version=2,exe_sha256=self.e,dictionary_sha256=self.d,
                     processes_sha256=digest(raw),iterations=1,turns=12,denominator=12,
                     legacy_correct=legacy,strict_correct=strict,process_errors=sum(error_counts.values()),
                     error_counts=error_counts,unchanged_inputs=True,pass_diagnostic=legacy==strict==12 and not error_counts,
                     per_case=groups)
        (self.root/"manifest.json").write_text(json.dumps(self.manifest))
        (self.root/"summary.json").write_text(json.dumps(self.summary))
        (self.root/"processes.jsonl").write_bytes(raw)
    def check(self):
        return audit(self.root,self.exe,self.dictionary,self.e)
    def test_full_agreement(self):
        r=self.check()
        self.assertTrue(r["audit_agrees"] and r["pass_diagnostic"])
        self.assertEqual((r["legacy_correct"],r["strict_correct"]),(12,12))
    def test_wrong_sense_separate_from_legacy(self):
        r=self.rows[1]; r["turn"]["senses"]="thread.material"
        raw=json.dumps({"turns":[r["turn"]]}).encode()
        r.update(stdout=raw.decode(),stdout_b64=base64.b64encode(raw).decode(),stdout_sha256=digest(raw))
        self.write();result=self.check()
        self.assertTrue(result["audit_agrees"])
        self.assertFalse(result["pass_diagnostic"])
        self.assertEqual((result["legacy_correct"],result["strict_correct"]),(12,11))
    def test_failed_child_kept(self):
        r=self.rows[1];r.update(returncode=7,error="child_exit")
        self.write();result=self.check()
        self.assertTrue(result["audit_agrees"]);self.assertFalse(result["pass_diagnostic"])
        self.assertEqual(result["process_errors"],1)
    def test_cached_turn_mismatch(self):
        self.rows[1]["turn"]["senses"]="thread.material"
        self.write()
        with self.assertRaisesRegex(ValueError,"cached turn"):self.check()
    def test_duplicate_position(self):
        self.rows[1]["turn_index"]=0
        self.write()
        with self.assertRaisesRegex(ValueError,"turn order"):self.check()
    def test_omitted_turn(self):
        f=self.root/"processes.jsonl"
        data=b"\n".join(f.read_bytes().splitlines()[:-1])+b"\n";f.write_bytes(data)
        self.summary["processes_sha256"]=digest(data);(self.root/"summary.json").write_text(json.dumps(self.summary))
        with self.assertRaisesRegex(ValueError,"missing or extra"):self.check()
    def test_raw_bytes_changed(self):
        self.rows[1]["stdout_b64"]=base64.b64encode(b"changed").decode()
        self.write()
        with self.assertRaisesRegex(ValueError,"raw stdout digest"):self.check()
    def test_mixed_candidate(self):
        self.rows[1]["exe_sha256_before"]="0"*64
        self.write()
        with self.assertRaisesRegex(ValueError,"identity drift"):self.check()
    def test_bad_aggregate(self):
        self.summary["legacy_correct"]=11
        (self.root/"summary.json").write_text(json.dumps(self.summary))
        result=self.check();self.assertFalse(result["audit_agrees"])
        self.assertIn("legacy_correct",result["aggregate_mismatches"])
    def test_wrong_candidate_file(self):
        self.exe.write_bytes(b"different bytes")
        with self.assertRaisesRegex(ValueError,"identity mismatch"):self.check()

if __name__=="__main__":unittest.main()
