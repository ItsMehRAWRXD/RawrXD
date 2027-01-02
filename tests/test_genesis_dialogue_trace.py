"""Process-capture tests only. These child commands deliberately exercise
harness failure modes; they are not a Genesis model or native acceptance run."""
import json
import sys
import unittest
from genesis_dialogue_trace import capture, score, CASES

class CaptureTests(unittest.TestCase):
    def child(self, source, timeout=5):
        return capture([sys.executable, "-c", source], timeout)

    def test_child_exit(self):
        r=self.child("import sys; print('child out'); print('child diagnostic', file=sys.stderr); sys.exit(7)")
        self.assertEqual((r["error"], r["returncode"]), ("child_exit",7))
        self.assertIn("child out", r["stdout"])
        self.assertIn("child diagnostic", r["stderr"])

    def test_timeout(self):
        r=self.child("import time; print('partial',flush=True); time.sleep(4)",.5)
        self.assertEqual(r["error"],"timeout")
        self.assertIn("partial",r["stdout"])

    def test_launch_error(self):
        r=capture([sys.executable+"/nonexistent"],1)
        self.assertEqual(r["error"],"launch_error")

    def test_malformed_and_empty(self):
        for code in ("print('not JSON')","print('{}')","print('{\"turns\": []}')",
                     "print('{\"turns\": [1]}')", "pass"):
            self.assertEqual(self.child(code)["error"],"invalid_output")

    def test_valid_and_strict_score(self):
        case=CASES[0]
        rows=[]
        for i,(sid, intent) in enumerate(((case[3],"semantic_explain"),
                 (case[4],"contextual_domain_switch"),(case[4],"explanatory_followup"))):
            turn=dict(user="test input",intent=intent,senses=sid,genesis="thread in execution")
            r=self.child("print("+repr(json.dumps({"turns":[turn]}))+")")
            self.assertIsNone(r["error"])
            rows.append(r)
        self.assertEqual(score(rows,case),dict(legacy=[True]*3,strict=[True]*3))
        rows[1]["turn"]["senses"]=case[3]
        self.assertEqual(score(rows,case)["strict"],[True,False,True])
        rows[1]["error"]="child_exit"
        self.assertEqual(score(rows,case)["legacy"],[True,False,True])

if __name__=="__main__":
    unittest.main()
