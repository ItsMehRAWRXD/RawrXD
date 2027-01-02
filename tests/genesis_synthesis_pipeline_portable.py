"""Run the actual Genesis Python NL and typed-language pipeline under a hosted C compiler.

No Windows shim, fake interpreter, or mocked evaluator. Only the ABI-size probe
is test glue. Generated C/C++ is compiled and loaded; Python and JavaScript are
executed by CPython and Node respectively. The Python reference is independent
of both Genesis IR and emitted source. Windows CLI/MASM and other targets remain
separate acceptance gates.
"""
import argparse
import ctypes as C
import hashlib
import json
import math
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess as S
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src/asm/genesis/v3"
CC = os.environ.get("CC", "cc")
CXX = os.environ.get("CXX", "c++")
NODE = shutil.which("node")
I = C.c_longlong
U = C.c_ulonglong
MIN, MAX = -(1 << 63), (1 << 63) - 1


def trunc_div(a, b):
    return (-1 if (a < 0) != (b < 0) else 1) * (abs(a) // abs(b))


def rem(a, b):
    return a - trunc_div(a, b) * b


def fixture(name, signature, body, oracle, arity, *, array=False, cpp=True, bool_result=False):
    return dict(name=name, spec=f"fn {name}({signature}) -> {'bool' if bool_result else 'i64'} {{ {body} }}",
                oracle=oracle, arity=arity, array=array, cpp=cpp, boolean=bool_result, fn=0)


def run(ubsan, artifact=None):
    flags = ["-O2", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared", "-Wl,--no-undefined"]
    if ubsan:
        flags += ["-fsanitize=undefined", "-fno-sanitize-recover=undefined"]
    counts = {
        "native_nl_selftest_cases": 0, "native_nl_independent_checks": 0,
        "ir_independent_checks": 0, "python_generated_checks": 0,
        "c_generated_checks": 0, "cpp_generated_checks": 0,
        "javascript_generated_checks": 0, "f64_ir_checks": 0,
        "domain_refusals": 0, "python_domain_refusals": 0,
        "invalid_specs": 0, "short_buffers": 0, "nl_refusals": 0, "control_condition_shape": 0
    }
    if not NODE:
        raise RuntimeError("Node is required for the independent JavaScript checks")
    with tempfile.TemporaryDirectory(prefix="genesis-pipeline-") as tmp:
        tmp = Path(tmp)
        probe = tmp / "size.c"
        probe.write_text('#include "gv3_aixd_ir.h"\nu32 ir_size(void) { return (u32)sizeof(AixdIr); }\n')
        libpath = tmp / "native.so"
        files = ["gv3_aixd_ir.c", "gv3_lang_synth.c", "gv3_py_synth.c"]
        if artifact is None:
            S.run([CC, "-std=c11", *flags, "-I", str(SRC), *(str(SRC / f) for f in files),
                   str(probe), "-o", str(libpath)], check=True, timeout=60)
        lib = C.CDLL(str(artifact or libpath))
        lib.ir_size.restype = C.c_uint
        for name, args in {
            "gv3_lang_synth_parse": [C.c_char_p, C.c_void_p],
            "gv3_lang_synth": [C.c_char_p,C.c_char_p,C.c_void_p,C.c_uint],
            "gv3_lang_synth_eval": [C.c_void_p,C.c_uint,C.POINTER(I),C.c_uint,C.POINTER(I)],
            "gv3_lang_synth_eval_arr": [C.c_void_p,C.c_uint,C.POINTER(I),C.c_uint,C.POINTER(I)],
            "gv3_lang_synth_eval_f64": [C.c_void_p,C.c_uint,C.POINTER(U),C.c_uint,C.POINTER(U)],
            "gv3_py_synth_nl": [C.c_char_p,C.c_void_p,C.c_uint,C.c_void_p,C.c_uint],
            "gv3_py_synth_selftest": [C.c_void_p,C.c_uint],
        }.items():
            getattr(lib,name).argtypes = args
            getattr(lib,name).restype = C.c_int
        out = C.create_string_buffer(32768)
        why = C.create_string_buffer(512)
        assert lib.gv3_py_synth_selftest(out,len(out)) == 1, out.value
        assert b"PY_SYNTH_SELFTEST=1" in out.value
        counts["native_nl_selftest_cases"] = out.value.count(b"case ok:")
        assert counts["native_nl_selftest_cases"] >= 16

        def parse(spec):
            ir = C.create_string_buffer(lib.ir_size())
            rc = lib.gv3_lang_synth_parse(spec.encode(),ir)
            assert rc == 1, (rc, spec)
            return ir

        def emit(spec, lang, buffer=out):
            rc=lib.gv3_lang_synth(spec.encode(),lang.encode(),buffer,len(buffer))
            assert rc==1,(rc,lang,spec,buffer.value)
            return buffer.value.decode()

        def eval_ir(ir, args, f):
            vals=(I*len(args))(*args)
            result=I()
            cb=lib.gv3_lang_synth_eval_arr if f["array"] else lib.gv3_lang_synth_eval
            rc=cb(ir,f["fn"],vals,len(args),C.byref(result))
            return rc,result.value

        # Independently authored functions, not keyed by names in production.
        cases=[
            fixture("w2_quot","x:i64,y:i64","return x/y;",trunc_div,2),
            fixture("w2_rem","x:i64,y:i64","return x%y;",rem,2),
            fixture("w2_aff","p:i64,q:i64","return (p + -7)*3 + q*q;",lambda p,q:(p-7)*3+q*q,2),
            fixture("w2_clamp","x:i64","if x < -9 { return -9; } else { if x > 13 { return 13; } return x; }",lambda x:max(-9,min(13,x)),1),
            fixture("w2_truth","x:i64,y:i64","return x && y;",lambda x,y:bool(x and y),2,bool_result=True),
            fixture("w2_or","x:i64,y:i64","return x || y;",lambda x,y:bool(x or y),2,bool_result=True),
            fixture("w2_minlit","","return -9223372036854775808;",lambda:MIN,0),
            fixture("w2_nested","n:i64","let i:i64=0; let s:i64=0; while i<n { let j:i64=0; while j<i { s=s+i+j; j=j+1; } i=i+1; } return s;",lambda n:sum(i+j for i in range(n) for j in range(i)),1,cpp=False),
            fixture("w2_gcd","a:i64,b:i64","while b != 0 { let t:i64 = a%b; a=b; b=t; } if a<0 { return -a; } return a;",math.gcd,2,cpp=False),
            fixture("w2_fac","n:i64","let r:i64=1; let k:i64=1; while k<=n { r=r*k; k=k+1; } return r;",lambda n:math.prod(range(1,n+1)),1,cpp=False),
            fixture("w2_sum_sq","a:array","let i:i64=0; let t:i64=0; while i<len(a) { t=t+a[i]*a[i]; i=i+1; } return t;",lambda a:sum(x*x for x in a),1,array=True,cpp=False),
            fixture("w2_count","a:array","let i:i64=0; let t:i64=0; while i<len(a) { if a[i]>0 { t=t+1; } i=i+1; } return t;",lambda a:sum(x>0 for x in a),1,array=True,cpp=False),
            fixture("w2_mean","a:array","let i:i64=0; let t:i64=0; while i<len(a) { t=t+a[i]; i=i+1; } if len(a)==0 { return 0; } return t/len(a);",lambda a:trunc_div(sum(a),len(a)) if a else 0,1,array=True,cpp=False),
        ]
        composite=fixture("w2_composite","x:i64,y:i64","return w2_helper(y,x)+w2_helper(x,y)*2;",lambda x,y:(y*y-3*x)+2*(x*x-3*y),2)
        composite["spec"]+=" fn w2_helper(a:i64,b:i64)->i64 { return a*a-3*b; }"
        cases.append(composite)
        arr=fixture("w2_selected","a:array","let i:i64=0; let t:i64=0; while i<len(a) { t=t+a[i]*3; i=i+1; } return t;",lambda a:3*sum(a),1,array=True,cpp=False)
        arr["spec"]="fn w2_other(a:array)->i64 { return len(a); } "+arr["spec"]
        arr["fn"]=1
        cases.append(arr)

        rng=random.Random(20270102)
        js_cases=[]
        # Each generated C and C++ artifact is compiled separately (no shim).
        for idx,f in enumerate(cases):
            spec=f["spec"]; name=f["name"]; ir=parse(spec)
            penv={}
            psrc=emit(spec,"python")
            exec(compile(psrc,"<Genesis-emitted>","exec"),penv)
            generated={"python":penv[name]}
            for lang,compiler,ext in [("c",CC,"c"),("cpp",CXX,"cpp")]:
                if lang=="cpp" and not f["cpp"]:
                    continue
                source=emit(spec,lang)
                if lang=="cpp": source='extern "C" {\n'+source+'\n}\n'
                srcpath=tmp/f"{idx}.{ext}"
                srcpath.write_text(source)
                sopath=tmp/f"{idx}-{ext}.so"
                # Generated C intentionally can have unused parameters. No warning flags
                # suppressed for production; generated artifacts are still compiled.
                S.run([compiler, "-std=c11" if ext=="c" else "-std=c++17",
                       *flags, "-Wno-unused-parameter", str(srcpath), "-o",str(sopath)],check=True,timeout=30)
                clib=C.CDLL(str(sopath))
                cf=getattr(clib,name)
                cf.argtypes=[C.POINTER(I),I] if f["array"] else [I]*f["arity"]
                cf.restype=I
                generated[lang]=cf
            if f["array"]:
                vectors=[([],),([0],),([-9,3,-2],),(list(range(-32,32)),)]
                vectors += [( [rng.randint(-25,25) for _ in range(rng.randrange(65))], ) for _ in range(120)]
            elif f["arity"]==0: vectors=[()]
            elif name=="w2_fac": vectors=[(x,) for x in range(-2,21)]
            elif name=="w2_nested": vectors=[(x,) for x in range(42)]
            else:
                vectors=[tuple(rng.randint(-1000,1000) for _ in range(f["arity"])) for _ in range(180)]
                if f["arity"]==2: vectors += [(a,b) for a in [-11,-1,0,1,11] for b in [-7,-1,0,1,7]]
                if name in ("w2_quot","w2_rem"):
                    vectors=[(a,b) for a,b in vectors if b]
                    vectors += [(MIN,2),(MAX,-3),(MIN,MAX),(MAX,MIN)]
            js_vectors=[]
            for v in vectors:
                exp=f["oracle"](*v)
                args=v[0] if f["array"] else v
                rc,got=eval_ir(ir,args,f)
                assert (rc,got)==(1,int(exp)),(name,v,rc,got,exp)
                counts["ir_independent_checks"]+=1
                for lang,g in generated.items():
                    av=[(I*len(args))(*args),len(args)] if f["array"] and lang!="python" else v
                    actual=g(*av)
                    assert actual==exp,(lang,name,v,actual,exp)
                    if lang=="python" and f["boolean"]: assert type(actual) is bool
                    counts[{"c":"c_generated_checks","cpp":"cpp_generated_checks","python":"python_generated_checks"}[lang]]+=1
                if all(abs(x)<2**53 for x in (args if f["array"] else v)) and abs(exp)<2**53:
                    js_vectors.append([v,exp])
            if js_vectors:
                js_cases.append({"source":emit(spec,"javascript"),"name":name,"vectors":js_vectors})
        # Test actual emitted JS with Node, preserving the independently calculated oracle.
        jsinput=tmp/"js.json"
        jsinput.write_text(json.dumps(js_cases))
        node_script=tmp/"run.js"
        node_script.write_text("""
const cases = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
let n=0;
for(const c of cases){
 const f = new Function(c.source + '\\nreturn '+c.name+';')();
 for(const [args, expected] of c.vectors){
  const got=f(...args);
  if(got!==expected) throw Error(JSON.stringify({name:c.name,args,got,expected}));
  n++;
 }
}
console.log(n);
""")
        counts["javascript_generated_checks"]=int(S.check_output([NODE,str(node_script),str(jsinput)],text=True,timeout=30))

        # Separate portability controls: exact syntax and compiled behavior.
        # The frozen 15 original fixtures and their random stream stay unchanged.
        controls=[
            ("fn eq0(x:i64)->i64 { if x==0 { return 5; } return 7; }",
             "eq0", "if (x == 0)", lambda x:5 if x==0 else 7),
            ("fn truth(x:i64)->i64 { if x { return 2; } return 3; }",
             "truth", "if (x)", lambda x:2 if x else 3),
            ("fn notv(x:i64)->i64 { if !x { return 4; } return 6; }",
             "notv", "if (!x)", lambda x:4 if not x else 6),
            ("fn loop0(x:i64)->i64 { while x!=0 { x=x-1; } return x; }",
             "loop0", "while (x != 0)", lambda x:0),
            ("fn compound(x:i64)->i64 { if x==0 || x==3 { return 1; } return 0; }",
             "compound", "if ((x == 0) || (x == 3))", lambda x:int(x in (0,3))),
        ]
        for idx,(spec,name,fragment,oracle) in enumerate(controls):
            for language,compiler,ext in [("c",CC,"c"),("cpp",CXX,"cpp")]:
                if name=="loop0" and language=="cpp":
                    # The current C++ subset explicitly declines loops.
                    assert lib.gv3_lang_synth(spec.encode(),b"cpp",out,len(out))!=1 and not out.value
                    continue
                source=emit(spec,language)
                assert fragment in source, (name,language,fragment,source)
                # Reject an extra control-statement wrapper around the full
                # already-parenthesized expression, not nested operand groups.
                assert fragment.replace(" ("," ((",1)+")" not in source
                if ext=="cpp": source='extern "C" {\n'+source+'\n}\n'
                srcpath=tmp/f"control-{idx}.{ext}"; srcpath.write_text(source)
                sopath=tmp/f"control-{idx}-{ext}.so"
                S.run([compiler,"-std=c11" if ext=="c" else "-std=c++17",
                       *flags,str(srcpath),"-o",str(sopath)],check=True,timeout=30)
                clib=C.CDLL(str(sopath)); func=getattr(clib,name)
                func.argtypes=[I]; func.restype=I
                for x in (0,1,3,8):
                    assert func(x)==oracle(x),(language,name,x)
                    counts["control_condition_shape"]+=1

        # Negative-domain cases: no emitted C/JS undefined/out-of-range operations
        # are executed. Actual IR and Python checks report separate refusals.
        q=cases[0]; ir=parse(q["spec"])
        for av in [(5,0),(MIN,-1)]:
            assert eval_ir(ir,av,q)[0]!=1
            counts["domain_refusals"]+=1
        p={};exec(emit(q["spec"],"python"),p)
        try: p[q["name"]](5,0)
        except ZeroDivisionError: counts["python_domain_refusals"]+=1
        else: raise AssertionError("division by zero accepted")
        loop=fixture("w2_limit","n:i64","let i:i64=0; while i<n { i=i+1; } return i;",lambda n:n,1,cpp=False)
        ir=parse(loop["spec"]);p={};exec(emit(loop["spec"],"python"),p)
        assert eval_ir(ir,(4096,),loop)==(1,4096) and p["w2_limit"](4096)==4096
        assert eval_ir(ir,(4097,),loop)[0]!=1; counts["domain_refusals"]+=1
        try: p["w2_limit"](4097)
        except RuntimeError: counts["python_domain_refusals"]+=1
        else: raise AssertionError("loop limit ignored")
        index=fixture("w2_bad_index","a:array","return a[-1];",lambda a:0,1,array=True,cpp=False)
        ir=parse(index["spec"]);p={};exec(emit(index["spec"],"python"),p)
        assert eval_ir(ir,[5],index)[0]!=1; counts["domain_refusals"]+=1
        try: p["w2_bad_index"]([5])
        except IndexError: counts["python_domain_refusals"]+=1
        else: raise AssertionError("negative index accepted")
        assert eval_ir(ir,[0]*65,index)[0]!=1; counts["domain_refusals"]+=1
        invalid=[
            "fn bad()->i64{return 9223372036854775808;}",
            "fn bad()->i64{return -9223372036854775809;}",
            "fn bad()->i64{return 9999999999999999999999999999999;}",
            "fn bad(x:i64)->i64{return unknown+1;}",
            "fn bad(x:i64)->i64{return x+;}",
            "fn bad(x:i64)->i64{return x; ",
            "fn bad(a:array)->i64{a[0]=2;return a[0];}", # new Python array subset read-only
            "fn bad(__gv3_steps_9:i64)->i64{while __gv3_steps_9>0 {__gv3_steps_9=__gv3_steps_9-1;}return __gv3_steps_9;}",
            "fn class(x:i64)->i64{return x;}",
        ]
        for spec in invalid:
            out.value=b"old"
            rc=lib.gv3_lang_synth(spec.encode(),b"python",out,len(out))
            assert rc!=1 and not out.value,(spec,rc,out.value)
            counts["invalid_specs"]+=1
        for lang in [b"c",b"cpp",b"python",b"javascript"]:
            for cap in [1,7,8,12,20]:
                buf=C.create_string_buffer(cap)
                rc=lib.gv3_lang_synth(cases[0]["spec"].encode(),lang,buf,cap)
                assert rc!=1 and not buf.value,(lang,cap,rc)
                counts["short_buffers"]+=1

        # Float IR behavior, no unverified HLSL runtime claim.
        fspec="fn w2_float(a:f64,b:f64)->f64 {return (a-2.25)*b + 0.125;}"
        fir=parse(fspec)
        pack=lambda x:struct.unpack("<Q",struct.pack("<d",x))[0]
        unpack=lambda x:struct.unpack("<d",struct.pack("<Q",x))[0]
        for _ in range(128):
            a,b=rng.randrange(-100,101)/8,rng.randrange(-100,101)/8
            vals=(U*2)(pack(a),pack(b));v=U()
            assert lib.gv3_lang_synth_eval_f64(fir,0,vals,2,C.byref(v))==1
            assert unpack(v.value)==(a-2.25)*b+0.125
            counts["f64_ir_checks"]+=1

        # Actual top-level natural-language synthesis: exercise existing scalar
        # and sequence paths using independently generated values.
        nls=[
            ("Write a Python function w2_nl(x, y) that returns (x + 3)*y.",lambda x,y:(x+3)*y,2),
            ("Write a Python function w2_nl(x, y) that returns x // y.",lambda x,y:x//y,2),
            ("Write a Python function w2_nl(x, y) that returns x % y.",lambda x,y:x%y,2),
            ("Write a Python function w2_nl(x) that returns the negation of x.",lambda x:-x,1),
            ("Write a Python function w2_nl(x) that returns the maximum value in the non-empty list x.",max,"array"),
            ("Write a Python function w2_nl(x) that returns the sum of all elements in the list x.",sum,"array"),
            ("Write a Python function w2_nl(x) that returns x reversed.",lambda x:x[::-1],"array"),
            ("Write a Python function w2_nl(x) that returns the length of x.",len,"array"),
        ]
        for prompt,oracle,arity in nls:
            rc=lib.gv3_py_synth_nl(prompt.encode(),out,len(out),why,len(why))
            assert rc==1,(prompt,why.value)
            p={};exec(compile(out.value.decode(),"<native-nl>","exec"),p)
            for _ in range(120):
                v=([rng.randrange(-100,101) for _ in range(rng.randrange(1,33))],) if arity=="array" else tuple(rng.choice([i for i in range(-30,31) if i]) for _ in range(arity))
                assert p["w2_nl"](*v)==oracle(*v),(prompt,v)
                counts["native_nl_independent_checks"]+=1
        for prompt in [
            "Write a Python function bad(x,y) that returns x reversed.",
            "Write a Python function bad() that returns the maximum value in a list.",
            "Write a Python function bad(x,x) that returns x+1.",
        ]:
            assert lib.gv3_py_synth_nl(prompt.encode(),out,len(out),why,len(why))==0
            assert not out.value
            counts["nl_refusals"]+=1

    names=[*files,"gv3.h","gv3_aixd_ir.h","gv3_lang_synth.h","gv3_sem.h","gv3_py_synth.h","gv3_py_scalar.h"]
    return {"component_artifact_sha256":hashlib.sha256(artifact.read_bytes()).hexdigest() if artifact else None,"scope":"Production C synthesis APIs and independently executed generated C/C++/Python/JS on hosted Linux; not Windows CLI/MASM/GPU.",
            "status":"PASS","ubsan":ubsan,"fixtures":len(cases),"seed":20270102,
            "compiler":S.check_output([CC,"--version"],text=True).splitlines()[0],
            "cpp_compiler":S.check_output([CXX,"--version"],text=True).splitlines()[0],
            "node":S.check_output([NODE,"--version"],text=True).strip(),
            "counts":counts,"sources_sha256":{n:hashlib.sha256((SRC/n).read_bytes()).hexdigest() for n in names},
            "test_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--ubsan",action="store_true")
    ap.add_argument("--receipt",type=Path)
    ap.add_argument("--component-artifact",type=Path)
    args=ap.parse_args()
    report=run(args.ubsan,args.component_artifact.resolve() if args.component_artifact else None)
    print(json.dumps(report,indent=2))
    if args.receipt: args.receipt.write_text(json.dumps(report,indent=2)+"\n")
