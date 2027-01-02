"""Build one hosted production component library per compiler configuration,
then run the four established independent oracle suites on that identical
artifact. This is NOT the Windows-native Genesis.exe or GPT-like model.
All bridges expose real static production helpers; no engine stubs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from genesis_py_scalar_portable import WRAPPER as SCALAR_WRAPPER

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/"src/asm/genesis/v3"
CC=os.environ.get("CC","cc")
CORE=("gv3_aixd_ir.c","gv3_lang_synth.c","gv3_py_synth.c")
SUITES=("genesis_py_scalar_portable.py","genesis_synthesis_pipeline_portable.py",
        "genesis_lang_senses_portable.py","genesis_context_tokens_portable.py")
LEXICAL=r'''
#include "gv3_lang_senses.h"
int choose(const GlSyn *syn,unsigned nsy,const GlSense *s,unsigned ns,const char *text,GlFocus *f,GlResult *r) {
    return gl_select(syn,nsy,s,ns,text,f,r);
}
int restore(GlFocus *f,const GlSense *s,unsigned ns,const char *word,const char *label) {
    return gl_focus_restore(f,s,ns,word,label);
}
'''
CONTEXT=r'''
#include "gv3_context_tokens.h"
int next(const char *s,GvCxSize n,GvCxSize *pos,GvCxSize *a,GvCxSize *b) { return cx_lex_next(s,n,pos,a,b); }
int page(const char *s,GvCxSize n,GvCxSize pos,GvCxSize cap,GvCxSize *end,GvCxSize *count) { return cx_lex_page(s,n,pos,cap,end,count); }
int admit(const char *s,GvCxSize n,GvCxSize prev,int reset,GvCxSize cap,GvCxSize *added) { return cx_lex_admit(s,n,prev,reset,cap,added); }
'''
IR_ABI='''#include "gv3_aixd_ir.h"
u32 ir_size(void) { return (u32)sizeof(AixdIr); }
'''
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(ubsan):
    flags=["-std=c11","-O2","-Wall","-Wextra","-Werror","-shared","-fPIC","-Wl,--no-undefined"]
    if ubsan:flags+=["-fsanitize=undefined","-fno-sanitize-recover=undefined"]
    with tempfile.TemporaryDirectory(prefix="genesis-same-core-") as tmp:
        tmp=Path(tmp)
        glue_sources={"scalar.c":SCALAR_WRAPPER,"lexical.c":LEXICAL,"context.c":CONTEXT,"ir_abi.c":IR_ABI}
        for file,data in glue_sources.items():(tmp/file).write_text(data)
        lib=tmp/"genesis_components.so"
        subprocess.run([CC,*flags,"-I",str(SRC),*(str(SRC/f) for f in CORE),
                        *(str(tmp/f) for f in glue_sources),"-o",str(lib)],check=True,timeout=120)
        identity=sha(lib)
        reports={}
        for suite in SUITES:
            if sha(lib)!=identity:raise RuntimeError("component artifact changed before suite")
            args=[sys.executable,str(ROOT/"tests"/suite),"--component-artifact",str(lib)]
            if ubsan: args.append("--ubsan")
            raw=subprocess.check_output(args,text=True,timeout=300)
            row=json.loads(raw)
            if row.get("status")!="PASS" or row.get("component_artifact_sha256")!=identity or sha(lib)!=identity:
                raise RuntimeError("wrong or changed artifact: "+suite)
            reports[suite]=row
        inputs={name:sha(SRC/name) for name in CORE+("gv3.h","gv3_aixd_ir.h","gv3_lang_synth.h","gv3_py_synth.h",
                         "gv3_py_scalar.h","gv3_lang_senses.h","gv3_context_tokens.h")}
        return dict(status="PASS",scope="Same hosted production component shared library per mode; not complete native executable, Windows store, or full DLG runtime",
                    ubsan=ubsan,artifact_sha256=identity,artifact_bytes=lib.stat().st_size,compiled_inputs=inputs,
                    glue_sha256={k:sha(tmp/k) for k in glue_sources},
                    test_source_sha256={k:sha(ROOT/"tests"/k) for k in SUITES},
                    suites_passed=len(reports),suites_total=len(SUITES),reports=reports)
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--ubsan",action="store_true");p.add_argument("--receipt",type=Path)
    a=p.parse_args();r=run(a.ubsan)
    print(json.dumps(r,indent=2))
    if a.receipt:a.receipt.write_text(json.dumps(r,indent=2)+"\n")
