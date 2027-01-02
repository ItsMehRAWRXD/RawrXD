"""Independent audit of Wave 6/8 DLG01 diagnostic receipts.

Does not import the runner or use its cached turn labels as scoring inputs.
Requires exact input executable and dictionary bytes for identity comparison.
A successful audit is not a full canonical DLG11 pass or native model run.
"""
import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path

# Frozen independent expectations, including exact turn order.
EXPECT = (
 ("thread",("What does thread mean in sewing fabric?","What about in operating system execution?","Explain that meaning more"),("thread.material","thread.execution"),"in"),
 ("weight",("What does weight mean on a gym scale?","What about in machine learning?","Explain that meaning more"),("weight.physical","weight.learned"),"in"),
 ("token",("What does token mean for auth login?","What about in LLM text?","Explain that meaning more"),("token.auth","token.text"),"in"),
 ("graph",("What does graph mean as a bar chart?","What about with nodes and edges?","Explain that meaning more"),("graph.chart","graph.nodes"),"with"),
)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def hash_file(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):
            h.update(b)
    return h.hexdigest()

def require(ok, message):
    if not ok:
        raise ValueError(message)

def decode_output(record, prompt):
    values={}
    for name in ("stdout","stderr"):
        data=base64.b64decode(record[name+"_b64"],validate=True)
        require(digest(data)==record[name+"_sha256"],"raw "+name+" digest mismatch")
        require(data.decode("utf-8",errors="replace")==record[name],"display "+name+" mismatch")
        values[name]=data
    rc=record["returncode"]
    stated=record["error"]
    if stated=="identity_changed":
        return {},stated
    if rc is None:
        require(stated in ("timeout","launch_error"),"missing child result not classified")
        return {},stated
    require(type(rc) is int,"invalid process result")
    if rc!=0:
        require(stated=="child_exit","nonzero child exit not preserved")
        return {},stated
    # Reparse the exact child bytes, rather than trusting serialized cached turn.
    try:
        payload=json.loads(values["stdout"].decode("utf-8-sig"))
        turns=payload["turns"]
        if not isinstance(turns,list) or len(turns)!=1: raise ValueError("turn count")
        t=turns[0]
        if not isinstance(t,dict) or any(type(t.get(k)) is not str for k in ("user","genesis","intent","senses")) or not t["genesis"].strip():
            raise ValueError("invalid turn")
    except (UnicodeError,ValueError,KeyError,TypeError):
        require(stated=="invalid_output","malformed output classification mismatch")
        return {},stated
    require(record.get("turn")==t,"cached turn differs from raw stdout")
    if t["user"]!=prompt:
        require(stated=="turn_mismatch","wrong user turn not classified")
        return {},stated
    require(stated is None,"valid output classified as error")
    return t,None

def audit(root,exe,dict_path,expected_sha):
    root=Path(root)
    manifest=json.loads((root/"manifest.json").read_text(encoding="utf-8"))
    claimed=json.loads((root/"summary.json").read_text(encoding="utf-8"))
    data=(root/"processes.jsonl").read_bytes()
    version=manifest["schema_version"]
    require(version==claimed["schema_version"] and version in (2,3,4),"unsupported trace version")
    if version in (3,4):
        platform=manifest["launch_platform"]
        flags=(0x08000008 if version==4 else 0x08000000) if platform=="nt" else 0
        require(platform in ("nt","posix"),"unsupported child platform")
        require(manifest["child_creationflags"]==flags,"child launch policy mismatch")
    else:
        platform=None
        flags=None
    exe_hash,dict_hash=hash_file(exe),hash_file(dict_path)
    require(exe_hash==expected_sha.lower()==manifest["exe_sha256"]==claimed["exe_sha256"],
            "executable identity mismatch")
    require(dict_hash==manifest["dictionary_sha256"]==claimed["dictionary_sha256"],"dictionary identity mismatch")
    require(digest(data)==claimed["processes_sha256"],"transcript digest mismatch")
    repetitions=manifest["iterations"]
    require(type(repetitions) is int and repetitions>0,"invalid repetition count")
    lines=data.splitlines()
    require(len(lines)==12*repetitions==manifest["expected_turns"],"missing or extra turns")
    groups=[]; errors=Counter(); identity_unchanged=True
    pos=0; console_interrupts=0
    for i in range(repetitions):
        for term,prompts,senses,cue in EXPECT:
            legacy=[]; strict=[]
            for j,prompt in enumerate(prompts):
                r=json.loads(lines[pos]);pos+=1
                require((r["iteration"],r["case"],r["turn_index"],r["input"],r["journal"])==
                        (i,term,j,prompt,f"journal-{i:03d}"),"wrong/duplicate turn order")
                require(r["exe_sha256_before"]==exe_hash and r["dictionary_sha256_before"]==dict_hash,
                        "pre-process identity drift")
                same=(r["exe_sha256_after"]==exe_hash and r["dictionary_sha256_after"]==dict_hash)
                require(same==(r["error"]!="identity_changed"),"post-process identity classification mismatch")
                identity_unchanged &= same
                if version in (3,4):
                    require(r["launch_platform"]==platform and r["creationflags"]==flags,
                            "per-child creation policy mismatch")
                    rc=r["returncode"]
                    require(rc is None or type(rc) is int,"invalid child exit status")
                    kind=(None if rc is None else "ok" if rc==0 else
                          "console_control_c" if platform=="nt" and rc%2**32==3221225786 else
                          "signal_interrupt" if platform=="posix" and rc==-2 else "nonzero_exit")
                    require(r["exit_kind"]==kind,"child exit classification mismatch")
                    console_interrupts+=int(kind=="console_control_c")
                turn,error=decode_output(r,prompt)
                if error:errors[error]+=1
                label=turn.get("senses","").partition(",")[0].strip()
                reply=turn.get("genesis","").lower()
                intent=turn.get("intent")
                # Keep original subject/qualifier metric; do not substitute exact-sense score.
                l=(label.startswith(term+".") if j==0 else
                   label.startswith(term+".") and cue in reply if j==1 else
                   term in reply and intent!="greeting")
                strict_expected=senses[0] if j==0 else senses[1]
                s=label==strict_expected and (j==0 or intent==("contextual_domain_switch" if j==1 else "explanatory_followup"))
                legacy.append(bool(l));strict.append(bool(s))
            groups.append(dict(iteration=i,case=term,legacy=legacy,strict=strict))
    agreement=[]
    require(isinstance(claimed.get("per_case"),list) and len(claimed["per_case"])==len(groups),"missing claimed case scores")
    for a,b in zip(groups,claimed["per_case"]):
        if a!=b: agreement.append(dict(recomputed=a,claimed=b))
    legacy_total=sum(sum(g["legacy"]) for g in groups)
    strict_total=sum(sum(g["strict"]) for g in groups)
    expected_fields=dict(iterations=repetitions,turns=pos,denominator=pos,
                         legacy_correct=legacy_total,strict_correct=strict_total,
                         process_errors=sum(errors.values()),error_counts=dict(errors),
                         unchanged_inputs=identity_unchanged,
                         pass_diagnostic=identity_unchanged and not errors and legacy_total==strict_total==pos)
    if version in (3,4):
        expected_fields.update(launch_platform=platform,child_creationflags=flags,console_interrupts=console_interrupts)
    aggregate_mismatches={k:{"claimed":claimed.get(k),"recomputed":v} for k,v in expected_fields.items() if claimed.get(k)!=v}
    return dict(scope="Independent reconstruction of isolated DLG01 only; not canonical DLG11",
                exe_sha256=exe_hash,dictionary_sha256=dict_hash,transcript_sha256=digest(data),
                cases=len(groups),case_matches=len(groups)-len(agreement),case_mismatches=agreement,
                aggregate_mismatches=aggregate_mismatches,audit_agrees=not agreement and not aggregate_mismatches,
                **expected_fields)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--trace",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--dictionary",type=Path,required=True)
    p.add_argument("--expected-sha256",required=True)
    a=p.parse_args()
    try:
        result=audit(a.trace,a.exe,a.dictionary,a.expected_sha256)
    except (ValueError,KeyError,TypeError,OSError) as e:
        print(json.dumps({"audit_agrees":False,"error":str(e)}))
        return 2
    print(json.dumps(result,indent=2))
    return 0 if result["audit_agrees"] and result["pass_diagnostic"] else 1

if __name__=="__main__":
    raise SystemExit(main())
