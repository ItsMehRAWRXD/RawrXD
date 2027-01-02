"""Independent test of exact production context lexer, admission and page
slicing. This is NOT a Windows context runtime/retention/retrieval benchmark."""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import random
import re
import subprocess as S
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
HDR=ROOT/"src/asm/genesis/v3/gv3_context_tokens.h"
CC=os.environ.get("CC","cc")
U=C.c_ulonglong
RX=re.compile(rb"(?:[A-Za-z0-9_-]|(?<=[0-9])\.(?=[0-9]))+")
LIMIT=2_000_000
PAGE=4096

def run(ubsan, artifact=None):
    counts={"lexical_span_cases":0,"lexical_spans":0,"page_boundary_cases":0,
            "capacity_admits":0,"capacity_refusals":0}
    flags=["-std=c11","-O2","-Wall","-Wextra","-Werror","-shared","-fPIC","-Wl,--no-undefined"]
    if ubsan: flags+=["-fsanitize=undefined","-fno-sanitize-recover=undefined"]
    rng=random.Random(20270102)
    with tempfile.TemporaryDirectory(prefix="genesis-ctx-") as tmp:
        tmp=Path(tmp);p=tmp/"probe.c"
        p.write_text("""#include "gv3_context_tokens.h"
int next(const char *s,GvCxSize n,GvCxSize *pos,GvCxSize *a,GvCxSize *b) { return cx_lex_next(s,n,pos,a,b); }
int page(const char *s,GvCxSize n,GvCxSize pos,GvCxSize cap,GvCxSize *end,GvCxSize *count) { return cx_lex_page(s,n,pos,cap,end,count); }
int admit(const char *s,GvCxSize n,GvCxSize prev,int reset,GvCxSize cap,GvCxSize *added) { return cx_lex_admit(s,n,prev,reset,cap,added); }
""")
        sop=tmp/"lexer.so"
        if artifact is None:
            S.run([CC,*flags,"-I",str(HDR.parent),str(p),"-o",str(sop)],check=True,timeout=60)
        lib=C.CDLL(str(artifact or sop));lib.next.argtypes=[C.c_char_p,U,C.POINTER(U),C.POINTER(U),C.POINTER(U)]
        lib.page.argtypes=[C.c_char_p,U,U,U,C.POINTER(U),C.POINTER(U)]
        lib.admit.argtypes=[C.c_char_p,U,U,C.c_int,U,C.POINTER(U)]
        lib.next.restype=lib.page.restype=lib.admit.restype=C.c_int

        def spans(data):
            p,a,b=U(),U(),U();result=[]
            while lib.next(data,len(data),C.byref(p),C.byref(a),C.byref(b)):
                assert a.value<b.value and b.value==p.value
                result.append((a.value,b.value))
            assert p.value==len(data)
            return result

        def page(data,pos,room):
            end,count=U(),U()
            assert lib.page(data,len(data),pos,room,C.byref(end),C.byref(count))==1
            return end.value,count.value

        def admit(data,prev,reset,cap,success,expected=None):
            got=U(1234)
            rc=lib.admit(data,len(data) if data is not None else 0,prev,reset,cap,C.byref(got))
            assert bool(rc)==success,(len(data) if data is not None else 0,prev,reset,cap,rc,got.value)
            if success:
                assert got.value==expected
                counts["capacity_admits"]+=1
            else:
                assert got.value==0
                counts["capacity_refusals"]+=1

        fixtures=[b"",b"! ? .",b"a. I; x\ny\t z",b"2.25 7.0.1 -0.3 _ x-y x_y",
                  b"1..2 3. 4.5x .5 6.7. 8.00",b"\x00hi\x00x",b"a "*8000,
                  b"z"*8192+b"! a. b. c.",b"caf\xc3\xa9 \xe6\xbc\xa2 12.5",
                  b"short\nlong-word-123\tunder_score",b"1.2.3",b"abc- - __ 1._2"]
        alphabet=b"abZ019_- .?!;:\r\n\t\x00\xff"
        fixtures += [bytes(rng.choice(alphabet) for _ in range(rng.randrange(1000))) for _ in range(600)]
        for data in fixtures:
            expected=[m.span() for m in RX.finditer(data)]
            actual=spans(data)
            assert actual==expected,(data[:100],actual[:20],expected[:20])
            counts["lexical_span_cases"]+=1;counts["lexical_spans"]+=len(actual)
            # Independent pages: compare cumulative exact token boundaries,
            # and allow trailing punctuation in the last token-less segment.
            pos=idx=0
            room=rng.randrange(1,36)
            while pos<len(data):
                end,n=page(data,pos,room)
                assert end>pos and n==min(room,len(expected)-idx)
                if n==room: assert end==expected[idx+n-1][1]
                else: assert end==len(data)
                pos=end;idx+=n
                counts["page_boundary_cases"]+=1
            assert idx==len(expected)

        # A genuine two-million-token text, not an assumed byte ratio.
        # Independent regex validates every count and page boundary.
        fragment=b"a. xy; -3.25 item_1 atlas-7\nZ 9.0.1?"
        frag_count=sum(1 for _ in RX.finditer(fragment))
        reps,rem=divmod(LIMIT,frag_count)
        data=(fragment+b" ")*reps+b"q "*rem
        assert sum(1 for _ in RX.finditer(data))==LIMIT
        t0=time.perf_counter()
        admit(data,0,1,LIMIT,True,LIMIT)
        elapsed=time.perf_counter()-t0
        admit(data+b" q",0,1,LIMIT,False)
        admit(data,1,0,LIMIT,False)
        admit(b"q",LIMIT-1,0,LIMIT,True,1)
        admit(b"a b",LIMIT-1,0,LIMIT,False)
        admit(b"!?. ",LIMIT,0,LIMIT,True,0)
        admit(b"",LIMIT,0,LIMIT,True,0)
        admit(b"",LIMIT+1,0,LIMIT,False)
        admit(b"a b",2**64-2,0,2**64-1,False)
        admit(b"a",2**64-2,0,2**64-1,True,1)
        admit(b"x y",999,1,2,True,2)
        admit(b"?",0,1,0,True,0)
        admit(b"x",0,1,0,False)

        pos=total=page_count=0;it=RX.finditer(data);last=None
        while pos<len(data):
            end,n=page(data,pos,PAGE)
            for _ in range(n): last=next(it)
            if n==PAGE: assert last.end()==end
            else: assert end==len(data)
            assert end>pos and n<=PAGE
            total+=n;pos=end;page_count+=1
        assert next(it,None) is None and total==LIMIT and page_count==489
        counts["two_million_corpus_pages"]=page_count
        counts["two_million_exact_tokens"]=total
        counts["corpus_bytes"]=len(data)
    return {"component_artifact_sha256":hashlib.sha256(artifact.read_bytes()).hexdigest() if artifact else None,"scope":"Exact shared Genesis ASCII lexical scanner, capacity preflight and page planner; no Windows indexing/retrieval/persistence or BPE claim.",
            "status":"PASS","ubsan":ubsan,"compiler":S.check_output([CC,"--version"],text=True).splitlines()[0],
            "seed":20270102,"counts":counts,"admission_wall_seconds":round(elapsed,6),
            "header_sha256":hashlib.sha256(HDR.read_bytes()).hexdigest(),
            "integration_c_sha256":hashlib.sha256((HDR.parent/"gv3_context.c").read_bytes()).hexdigest(),
            "test_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--ubsan",action="store_true");ap.add_argument("--receipt",type=Path)
    ap.add_argument("--component-artifact",type=Path);args=ap.parse_args();r=run(args.ubsan,args.component_artifact.resolve() if args.component_artifact else None);print(json.dumps(r,indent=2))
    if args.receipt: args.receipt.write_text(json.dumps(r,indent=2)+"\n")
