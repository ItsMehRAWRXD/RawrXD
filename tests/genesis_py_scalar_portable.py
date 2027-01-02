#!/usr/bin/env python3
"""Independent executable oracle for the exact production scalar helper.
No Windows or Genesis runtime is mocked. This only tests the platform-free
header; the native integration still requires a real MSVC/Genesis run."""
import argparse, ast, ctypes as C, hashlib, json, operator, os, random, shutil, subprocess, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
HEADER=ROOT/"src/asm/genesis/v3/gv3_py_scalar.h"
LO,HI=-(1<<63),(1<<63)-1
WRAPPER=r"""
#include "gv3_py_scalar.h"
int check_eval(const char *s, const char *const *names, const long long *v,
               unsigned n, long long *out, int *boolean) {
    return gv3_py_scalar_eval(s,names,v,n,out,boolean);
}
int check_emit(const char *fn,const char *const *names,unsigned n,
               const char *s,char *out,unsigned cap) {
    return gv3_py_scalar_emit(fn,names,n,s,out,cap);
}
"""
BIN={ast.Add:operator.add,ast.Sub:operator.sub,ast.Mult:operator.mul,
     ast.FloorDiv:operator.floordiv,ast.Mod:operator.mod}
CMP={ast.Lt:operator.lt,ast.LtE:operator.le,ast.Gt:operator.gt,
     ast.GtE:operator.ge,ast.Eq:operator.eq,ast.NotEq:operator.ne}
def bounded(n):
    if not LO<=n<=HI: raise OverflowError(n)
    return n
def oracle(node,env):
    # Independent grammar and checked intermediates using Python's parser and
    # unbounded integers; comparison returns a bool to check emission type.
    if isinstance(node,ast.Expression):return oracle(node.body,env)
    if isinstance(node,ast.Constant):return bounded(node.value)
    if isinstance(node,ast.Name):return env[node.id]
    if isinstance(node,ast.UnaryOp):
        v=oracle(node.operand,env)
        return bounded(-v if isinstance(node.op,ast.USub) else v)
    if isinstance(node,ast.BinOp):
        return bounded(BIN[type(node.op)](oracle(node.left,env),oracle(node.right,env)))
    if isinstance(node,ast.Compare) and len(node.ops)==1:
        return CMP[type(node.ops[0])](oracle(node.left,env),oracle(node.comparators[0],env))
    raise ValueError(ast.dump(node))
def require(test,message):
    if not test:raise AssertionError(message)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--ubsan",action="store_true")
    ap.add_argument("--component-artifact",type=Path)
    args=ap.parse_args()
    artifact=args.component_artifact.resolve() if args.component_artifact else None
    cc=os.environ.get("CC") or shutil.which("cc")
    require(cc,"No C compiler found")
    flags=["-std=c11","-Wall","-Wextra","-Werror","-O2","-shared","-fPIC"]
    if args.ubsan:flags+=["-fsanitize=undefined","-fno-sanitize-recover=undefined"]
    with tempfile.TemporaryDirectory() as temp:
        tmp=Path(temp);(tmp/"wrapper.c").write_text(WRAPPER)
        so=tmp/"scalar.so"
        if artifact is None:
            subprocess.run([cc,*flags,"-I",str(HEADER.parent),str(tmp/"wrapper.c"),"-o",str(so)],check=True)
        lib=C.CDLL(str(artifact or so))
        lib.check_eval.argtypes=[C.c_char_p,C.POINTER(C.c_char_p),C.POINTER(C.c_longlong),C.c_uint,C.POINTER(C.c_longlong),C.POINTER(C.c_int)]
        lib.check_eval.restype=C.c_int
        lib.check_emit.argtypes=[C.c_char_p,C.POINTER(C.c_char_p),C.c_uint,C.c_char_p,C.c_void_p,C.c_uint]
        lib.check_emit.restype=C.c_int
        names=(C.c_char_p*3)(b"a",b"B",b"c")
        def evaluate(expr,values,ns=names):
            result=C.c_longlong(987654321);boolean=C.c_int(-999)
            status=lib.check_eval(expr.encode(),ns,(C.c_longlong*len(ns))(*values),len(ns),C.byref(result),C.byref(boolean))
            return status,result.value,boolean.value
        def emit(expr,cap=1024,fn=b"calc",ns=names):
            out=C.create_string_buffer(cap)
            rc=lib.check_emit(fn,ns,len(ns),expr.encode(),out,cap)
            return rc,out.value.decode()
        fixtures=["a","B","c","0","42","000","-a","+a","2*a","3 + a","(a+B)*c","-(a+B)",
                  "a+B*c","a-B-c","a*B*c","a//B","a%B","-a//B","a//-B","a%-B",
                  "(a+B)//c","(a-B)%c","a+B == c","a != B","a <= B","a >= B","a < B","a > B",
                  "(a*a) + 2","a * (B - c)","a + (B//c)","-(a % B)","a - -B",
                  "9223372036854775807","(-9223372036854775807 - 1)","a//(-1)","a%(-1)",
                  "0*a","(a+B)==(c+1)"]
        rng=random.Random(1701)
        edges=[LO,LO+1,-100,-3,-2,-1,0,1,2,3,100,HI-1,HI]
        triples=[(a,b,c) for a in edges for b in edges for c in (-3,0,5)]
        triples += [tuple(rng.randint(-10000,10000) for _ in range(3)) for _ in range(150)]
        semantic=domain=emitted=0
        for expr in fixtures:
            # Test the exact production emitter, not a separately written
            # Python rendering. Execute only the locally authored fixtures.
            rc,source=emit(expr);require(rc==1,f"could not emit {expr}")
            parsed=ast.parse(source)
            require(len(parsed.body)==1 and isinstance(parsed.body[0],ast.FunctionDef)
                    and len(parsed.body[0].body)==1 and isinstance(parsed.body[0].body[0],ast.Return),"unexpected emitted shape")
            reference=ast.parse(expr,mode="eval")
            require(ast.dump(parsed.body[0].body[0].value)==ast.dump(reference.body),f"expression altered: {expr}")
            ns={"__builtins__":{}};exec(compile(parsed,"<fixture>","exec"),ns)
            for values in triples:
                status,got,boolean=evaluate(expr,values)
                try:want=oracle(reference,dict(zip(("a","B","c"),values)))
                except (OverflowError,ZeroDivisionError):
                    require(status==-1 and got==987654321,f"expected domain refusal: {expr}, {values}, {status}")
                    domain+=1
                else:
                    require(status==1 and got==want and boolean==int(type(want) is bool),
                            f"wrong result {expr} {values}: {status} {got} != {want}")
                    actual=ns["calc"](*values)
                    require(actual==want and type(actual)==type(want),f"emission mismatch {expr} {values}")
                    semantic+=1;emitted+=1
        invalid=["","a +","A","a / B","a**B","a<B<c","a = B","a ! B","a+1 if c else B",
                 "a + (B","a)","(a<B)","a+z","01","2.5","max(a,B)","a B","a//","a\n+B",
                 "(" * 65 + "a" + ")" * 65,"-"*65+"a"]
        for expr in invalid:
            status,got,_=evaluate(expr,(7,2,1))
            require(status==0 and got==987654321,f"invalid accepted: {expr!r}")
            require(emit(expr)==(0,""),f"invalid emission: {expr!r}")
        for badnames in [(b"a",b"a"),(b"return",b"B"),(b"first-name",b"B")]:
            ns=(C.c_char_p*len(badnames))(*badnames)
            require(emit("a",ns=ns)==(0,""),"bad parameter accepted")
        require(emit("a",fn=b"return")== (0,""),"keyword name accepted")
        rc,full=emit("2*a + (B-c)");require(rc==1,"complete emission")
        for cap in range(1,len(full)+1):
            require(emit("2*a + (B-c)",cap=cap)==(0,""),f"truncated code published: {cap}")
        require(emit("2*a + (B-c)",cap=len(full)+1)==(1,full),"exact-fit emitter rejected")
    print(json.dumps({"component_artifact_sha256":hashlib.sha256(artifact.read_bytes()).hexdigest() if artifact else None,"scope":"Exact production scalar helper and emitted functions; not native integration.",
       "status":"PASS","compiler":subprocess.run([cc,"--version"],capture_output=True,text=True,check=True).stdout.splitlines()[0],
       "ubsan":args.ubsan,"expressions":len(fixtures),"vectors_per_expression":len(triples),
       "checked_successful_evaluations":semantic,"checked_domain_refusals":domain,
       "emitted_python_crosschecks":emitted,"invalid_expressions_rejected":len(invalid),
       "bad_identifiers_rejected":4,"truncation_cases_rejected":len(full),
       "header_sha256":hashlib.sha256(HEADER.read_bytes()).hexdigest()},indent=2))
if __name__=="__main__":main()
