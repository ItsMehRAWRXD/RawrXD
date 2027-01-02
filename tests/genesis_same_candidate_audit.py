#!/usr/bin/env python3
"""Join real raw DLG01 and P09 exports on the same executable and dictionary.
This checks supplied records, not runtime provenance or all 224 gates."""
import argparse
import json
from pathlib import Path
from genesis_episode_audit import audit as audit_episodes, digest, parse, require
from genesis_dialogue_rescore import audit as audit_dialogue

def audit(exe,dictionary,trace,expected,episodes,recall,manifest,
          expected_sha, *, target=100123, min_iterations=6):
    trace=Path(trace)
    paths={k:Path(v) for k,v in dict(exe=exe,dictionary=dictionary,expected=expected,
           episodes=episodes,recall=recall,stress_manifest=manifest,
           trace_manifest=trace/"manifest.json",trace_summary=trace/"summary.json",
           trace_records=trace/"processes.jsonl").items()}
    require(len({p.resolve() for p in paths.values()})==len(paths),"aliased evidence paths")
    hashes={k:digest(p) for k,p in paths.items()}
    require(hashes["exe"]==expected_sha.lower(),"candidate pin mismatch")
    dm=parse(paths["trace_manifest"].read_text(encoding="utf-8"))
    require(dm.get("schema_version")==4 and dm.get("launch_platform")=="nt"
            and dm.get("child_creationflags")==0x08000008,"not schema-4 isolated Windows trace")
    sm=parse(paths["stress_manifest"].read_text(encoding="utf-8"))
    require(sm.get("dictionary_sha256")==hashes["dictionary"]
            and sm.get("dictionary_after_sha256")==hashes["dictionary"],"stress dictionary identity mismatch")
    d=audit_dialogue(trace,exe,dictionary,expected_sha)
    require(d["audit_agrees"] and d["pass_diagnostic"] and d["iterations"]>=min_iterations
            and d["console_interrupts"]==0 and d["process_errors"]==0,"dialogue audit incomplete/failed")
    s=audit_episodes(exe,expected,episodes,recall,manifest,target,80)
    require(s["status"]=="MATCH" and s["sha256"]["exe"]==hashes["exe"],"episode audit mismatch")
    require(all(digest(p)==hashes[k] for k,p in paths.items()),"input changed during combined audit")
    return dict(status="MATCH",certified=False,scope="Independent DLG01 diagnostic and P09 record comparison only; provenance, canonical DLG12, KT, native integration, and 224-gate certification not inferred",
                candidate_sha256=hashes["exe"],dictionary_sha256=hashes["dictionary"],
                dialogue=d,episodes=s,artifact_sha256=hashes)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("exe","dictionary","trace","expected","episodes","recall","manifest"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--expected-sha256",required=True)
    a=p.parse_args()
    try:
        print(json.dumps(audit(a.exe,a.dictionary,a.trace,a.expected,a.episodes,a.recall,a.manifest,a.expected_sha256),indent=2))
    except (ValueError,KeyError,TypeError,OSError) as e:
        p.exit(1,f"combined audit rejected: {e}\n")
