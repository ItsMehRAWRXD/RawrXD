"""Independent lexical selection and in-memory discourse regression for the
exact shared production gv3_lang_senses.h. No Windows storage is simulated."""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess as S
import tempfile

ROOT=Path(__file__).resolve().parents[1]
HDR=ROOT/"src/asm/genesis/v3/gv3_lang_senses.h"
CC=os.environ.get("CC","cc")
WORD=32
class Syn(C.Structure):
    _fields_=[("a",C.c_char*WORD),("b",C.c_char*WORD)]
class Sense(C.Structure):
    _fields_=[("word",C.c_char*WORD),("sense",C.c_char*WORD),("cue",(C.c_char*WORD)*8),("ncue",C.c_uint)]
class Focus(C.Structure):
    _fields_=[("subject",C.c_char*WORD),("label",C.c_char*WORD)]
class Result(C.Structure):
    _fields_=[("index",C.c_int),("cues",C.c_uint),("changed",C.c_int)]

# Independent labels and cues. Each dictionary has exactly 48 senses, the
# real gv3_lang capacity. Extra novel terms tested in a distinct dictionary.
REAL=[
 ("thread",[("sewing","needle cloth stitch"),("execution","scheduler worker process"),("discussion","forum comment reply")]),
 ("graph",[("chart","plot bars sales"),("network","nodes edges adjacency"),("function","curve axes equation")]),
 ("scale",[("music","notes melody octave"),("map","distance ratio geographic"),("weighing","mass kilograms balance")]),
 ("field",[("meadow","grass pasture farmland"),("math","algebra scalar finite"),("database","column record schema")]),
 ("cell",[("biology","organism membrane nucleus"),("table","spreadsheet row column"),("battery","voltage energy electrode")]),
 ("kernel",[("seed","corn grain popcorn"),("math","nullspace matrix operator"),("compute","graphics parallel shader")]),
 ("pool",[("swim","water swim lifeguard"),("memory","allocation buffers reuse"),("billiard","cue balls table")]),
 ("root",[("botany","plant soil botanical"),("math","square polynomial zero"),("path","directory filesystem folder")]),
 ("ring",[("jewelry","finger gemstone silver"),("math","algebra integers abstract"),("sound","bell chime tone")]),
 ("beam",[("structure","wood support building"),("light","photon laser sunlight"),("smile","grin joy expression")]),
 ("channel",[("water","river waterway banks"),("communication","messages medium exchange"),("tv","television broadcast station")]),
 ("frame",[("picture","photo border mounting"),("video","image footage motion"),("structure","building supports skeleton")]),
 ("current",[("water","ocean tide flow"),("electric","amps voltage circuit"),("present","now today present")]),
 ("branch",[("tree","limb bark leaves"),("version","repository commit merge"),("organization","office division location")]),
 ("leaf",[("plant","photosynthesis stem green"),("book","page paper volume"),("tree","child terminal nodes")]),
 ("charge",[("price","cost billing fee"),("electric","electron coulomb positive"),("duty","responsibility care management")]),
]
NOVEL=[(f"novel{i}",[(f"meaning{j}",f"cue{i}x{j} cue{i}y{j} cue{i}z{j}") for j in range(3)]) for i in range(16)]

def dictionary(rows):
    items=[(word,label,cues.split()) for word,senses in rows for label,cues in senses]
    ar=(Sense*len(items))()
    for i,(w,label,cues) in enumerate(items):
        ar[i].word=w.encode();ar[i].sense=label.encode();ar[i].ncue=len(cues)
        for j,cue in enumerate(cues): ar[i].cue[j].value=cue.encode()
    return items,ar

def synonyms(pairs):
    ar=(Syn*len(pairs))()
    for i,(a,b) in enumerate(pairs): ar[i].a=a.encode();ar[i].b=b.encode()
    return ar

def run(ubsan, artifact=None):
    c={"explicit_subject":0,"implicit_domain_switch":0,"explanatory_followup":0,
       "correction_abstention":0,"post_correction":0,"focus_restore_in_memory":0,
       "fresh_subject_switch":0,"independent_random_rank":0,"alias_transitive":0,
       "duplicate_cue_rejection":0,"unknown_ambiguous":0,"capacity_refusals":0,
       "invalid_restore":0,"continuous_context_turns":0,"explanation_cue_collision":0,"explicit_correction_subject":0,"max_synonym_chain":0,"pronoun_focus":0,"short_explanation":0,"no_antecedent":0,"prefixed_explicit_switch":0}
    rng=random.Random(20270102)
    flags=["-std=c11","-O2","-Wall","-Wextra","-Werror","-shared","-fPIC","-Wl,--no-undefined"]
    if ubsan: flags+=["-fsanitize=undefined","-fno-sanitize-recover=undefined"]
    with tempfile.TemporaryDirectory(prefix="genesis-senses-") as tmp:
        tmp=Path(tmp); bridge=tmp/"bridge.c"
        # Compile the actual integrated production C translation unit too.
        # No link is claimed: gv3_lang still requires the real native store,
        # compose engine and host functions for complete execution.
        compile_flags=["-std=c11","-O2","-Wall","-Wextra","-Werror"]
        if ubsan: compile_flags+=["-fsanitize=undefined","-fno-sanitize-recover=undefined"]
        S.run([CC,*compile_flags,"-c",str(HDR.parent/"gv3_lang.c"),"-o",str(tmp/"gv3_lang.o")],check=True,timeout=60)
        bridge.write_text("""#include "gv3_lang_senses.h"
int choose(const GlSyn *syn,unsigned nsy,const GlSense *s,unsigned ns,const char *text,GlFocus *f,GlResult *r) {
    return gl_select(syn,nsy,s,ns,text,f,r);
}
int restore(GlFocus *f,const GlSense *s,unsigned ns,const char *word,const char *label) {
    return gl_focus_restore(f,s,ns,word,label);
}
""")
        so=tmp/"senses.so"
        if artifact is None:
            S.run([CC,*flags,"-I",str(HDR.parent),str(bridge),"-o",str(so)],check=True,timeout=60)
        lib=C.CDLL(str(artifact or so))
        lib.choose.argtypes=[C.POINTER(Syn),C.c_uint,C.POINTER(Sense),C.c_uint,C.c_char_p,C.POINTER(Focus),C.POINTER(Result)]
        lib.restore.argtypes=[C.POINTER(Focus),C.POINTER(Sense),C.c_uint,C.c_char_p,C.c_char_p]
        lib.choose.restype=lib.restore.restype=C.c_int

        def choose(ar,sy,focus,utterance,expected=None):
            out=Result()
            rc=lib.choose(sy,len(sy),ar,len(ar),utterance.encode(),C.byref(focus),C.byref(out))
            got=(ar[out.index].word.decode(),ar[out.index].sense.decode()) if rc==1 else None
            if expected is not None: assert rc==1 and got==expected,(utterance,expected,rc,got,focus.subject,focus.label)
            return rc,got,out

        def restore(ar,focus,word,label):
            return lib.restore(C.byref(focus),ar,len(ar),word,label)

        for rows in (REAL,NOVEL):
            items,ar=dictionary(rows);sy=synonyms([])
            # 1,500+ actual calls per dictionary, mixed explicit and implicit
            # discourse, with a separately instantiated focus recovery check.
            focus=Focus()
            for cycle in range(250):
                wi=rng.randrange(len(rows));word,senses=rows[wi]
                order=list(range(3));rng.shuffle(order)
                first,second,third=[senses[j] for j in order]
                # Cue unique within each lemma, plus a different registered lemma as
                # distractor: the named subject must still win.
                distractor=rows[(wi+1)%len(rows)][0]
                # Avoid accidentally making a distractor an opposing cue for this word.
                competing=set(x for _,cues in senses for x in cues.split())
                if distractor in competing: distractor="unrelated"
                prompt=f"What does {word} mean with {first[1].split()[0]} {distractor}?"
                choose(ar,sy,focus,prompt,(word,first[0]));c["explicit_subject"]+=1
                choose(ar,sy,focus,f"What about with {second[1].split()[0]} {distractor}?",(word,second[0]));c["implicit_domain_switch"]+=1
                choose(ar,sy,focus,"Explain that meaning more",(word,second[0]));c["explanatory_followup"]+=1
                rc,_,_=choose(ar,sy,focus,"No, I meant nonsense unrelated")
                assert rc!=1 and focus.subject.decode()==word and not focus.label
                c["correction_abstention"]+=1
                choose(ar,sy,focus,f"And in {third[1].split()[0]}?",(word,third[0]));c["post_correction"]+=1
                fresh=Focus()
                assert restore(ar,fresh,focus.subject,focus.label)==1
                choose(ar,sy,fresh,"Tell me more",(word,third[0]));c["focus_restore_in_memory"]+=1
                focus=fresh
                other,os=rows[(wi+7)%len(rows)]
                choose(ar,sy,focus,f"Tell me what {other} means for {os[0][1].split()[0]}",(other,os[0][0]));c["fresh_subject_switch"]+=1

            # Test every learned sense, with another sense's cue and an unrelated
            # registered lemma as deliberately misleading secondary context.
            for wi,(word,ss) in enumerate(rows):
                other=rows[(wi+1)%len(rows)][0]
                for si,(label,cues) in enumerate(ss):
                    conflicting=ss[(si+1)%len(ss)][1].split()[0]
                    f=Focus()
                    choose(ar,sy,f,f"Explain {word} in {cues.split()[0]}",(word,label))
                    for q in ("What is it made of?",f"How does it relate to {conflicting} {other}?",
                              f"How is it used in {conflicting}?",f"Why is it useful for {other}?",
                              f"What does that do with {conflicting}?",f"How can this help {other}?"):
                        choose(ar,sy,f,q,(word,label)); c["pronoun_focus"]+=1
                    for q in ("why?","how?","how so?","go on","explain more","elaborate"):
                        choose(ar,sy,f,q,(word,label)); c["short_explanation"]+=1
                    for q in (f"How does it relate to {conflicting} {other}?","Why?"):
                        assert choose(ar,sy,Focus(),q)[0]!=1
                        unresolved=Focus()
                        assert restore(ar,unresolved,word.encode(),b"")==1
                        assert choose(ar,sy,unresolved,q)[0]!=1
                        c["no_antecedent"]+=2
                    # A genuine explicit topic change must still override the old subject.
                    ow,oss=rows[(wi+1)%len(rows)];ol,oc=oss[0]
                    for form in ("Now what about {w} in {c}?","And what about a {w} with {c}?",
                                 "Now explain {w} in {c}"):
                        choose(ar,sy,f,form.format(w=ow,c=oc.split()[0]),(ow,ol))
                        c["prefixed_explicit_switch"]+=1
            # Independent scoring on randomly combined lexical cues. Generate
            # the expected result using set intersections, not C scoring.
            for _ in range(300):
                word,ss=rng.choice(rows)
                q=set()
                for _,cues in ss:
                    q.update(x for x in cues.split() if rng.randrange(2))
                q.discard(word)
                independent=[(len(q & (set(cues.split())|{lab})),lab) for lab,cues in ss]
                independent.sort(reverse=True)
                expected=independent[0]
                focus=Focus()
                rc,got,out=choose(ar,sy,focus,f"What does {word} mean with "+" ".join(sorted(q)))
                if expected[0] and expected[0]>independent[1][0]:
                    assert rc==1 and got==(word,expected[1]) and out.cues==expected[0],(word,q,independent,rc,got)
                else: assert rc!=1,(word,q,independent,rc,got)
                c["independent_random_rank"]+=1

            for utterance in ("what about with unrelated","define unknownword","what does mystery mean","a sentence without known terms"):
                f=Focus()
                assert choose(ar,sy,f,utterance)[0]!=1
                c["unknown_ambiguous"]+=1
            for utterance in ["define "+("x"*32)," ".join(["x"]*97)]:
                assert choose(ar,sy,Focus(),utterance)[0]==-2
                c["capacity_refusals"]+=1
            assert restore(ar,Focus(),b"not_present",b"missing")==0
            assert restore(ar,Focus(),rows[0][0].encode(),b"missing")==0
            c["invalid_restore"]+=2

        # One uninterrupted focus object across 1,500 turns. No restore or
        # teacher between calls; each alternating domain is independently labelled.
        _,ar=dictionary(REAL);sy=synonyms([]);f=Focus()
        choose(ar,sy,f,"What does graph mean as a chart?",("graph","chart"))
        for i in range(1500):
            label,utterance=(("network","What about with nodes and edges?") if i%3==0
                             else ("function","And in curve axes?") if i%3==1
                             else ("chart","What about as a chart?"))
            choose(ar,sy,f,utterance,("graph",label))
            c["continuous_context_turns"]+=1

        # Test case-insensitive transitive synonym closure, independent of
        # registration order, and ensure duplicate aliases do not inflate score.
        _,ar=dictionary([("term",[("first","alpha gamma gamma"),("second","beta delta epsilon")])])
        pairs=[("alpha","alias_a"),("alias_a","alias_b"),("alias_b","alias_c"),("gamma","gamma_alias")]
        for _ in range(100):
            rng.shuffle(pairs);sy=synonyms(pairs)
            f=Focus()
            rc,_,out=choose(ar,sy,f,"Define TERM with ALIAS_C",("term","first"))
            assert rc==1 and out.cues==1
            c["alias_transitive"]+=1
            # First has two unique cue classes, second also two; old duplicate
            # count would wrongly select first. Exact tie must abstain.
            rc,_,_=choose(ar,sy,Focus(),"Define term with alias_c gamma_alias beta delta")
            assert rc!=1
            c["duplicate_cue_rejection"]+=1

        # Stronger graph test: all 128 synonym edges, shuffled to break
        # one-pass/first-hit canonicalization.
        _,ar=dictionary([("term",[("first","n0 beta"),("second","other")])])
        chain=[(f"n{i}",f"n{i+1}") for i in range(128)]
        rng.shuffle(chain);sy=synonyms(chain)
        choose(ar,sy,Focus(),"Define term with n128",("term","first"))
        c["max_synonym_chain"]+=1
        _,ar=dictionary([("term",[("first","alpha"),("second","meaning more detail")]),
                         ("other",[("first","green"),("second","red")])])
        sy=synonyms([]);f=Focus()
        choose(ar,sy,f,"Define term with alpha",("term","first"))
        choose(ar,sy,f,"Explain that meaning more",("term","first"))
        c["explanation_cue_collision"]+=1
        choose(ar,sy,f,"No, I meant other in green",("other","first"))
        c["explicit_correction_subject"]+=1

        # Real prompt shapes from the conversation, with nonmatching corrections
        # and competing known nouns (chart, field) treated as cues, not topics.
        _,ar=dictionary(REAL);sy=synonyms([]);f=Focus()
        choose(ar,sy,f,"What does thread mean in sewing needle?",("thread","sewing"))
        choose(ar,sy,f,"What about with code execution scheduler?",("thread","execution"))
        choose(ar,sy,f,"Explain that meaning more",("thread","execution"))
        choose(ar,sy,f,"What is a graph as a chart?",("graph","chart"))
        choose(ar,sy,f,"What about with nodes and edges?",("graph","network"))
        assert choose(ar,sy,f,"No, I meant sewing fabric")[0]!=1
    return {"component_artifact_sha256":hashlib.sha256(artifact.read_bytes()).hexdigest() if artifact else None,"scope":"Exact native lexical helper plus actual gv3_lang.c object compile; in-memory focus restoration only, not Windows file persistence, Genesis_Digest or large-dictionary DLG gates.", "integration_object_compiles":True,
            "status":"PASS","ubsan":ubsan,"compiler":S.check_output([CC,"--version"],text=True).splitlines()[0],
            "dictionary_sets":2,"learned_senses_per_set":48,"seed":20270102,"counts":c,
            "header_sha256":hashlib.sha256(HDR.read_bytes()).hexdigest(),
            "integration_c_sha256":hashlib.sha256((HDR.parent/"gv3_lang.c").read_bytes()).hexdigest(),
            "test_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
if __name__=="__main__":
    a=argparse.ArgumentParser();a.add_argument("--ubsan",action="store_true");a.add_argument("--receipt",type=Path)
    a.add_argument("--component-artifact",type=Path);args=a.parse_args();r=run(args.ubsan,args.component_artifact.resolve() if args.component_artifact else None);print(json.dumps(r,indent=2))
    if args.receipt: args.receipt.write_text(json.dumps(r,indent=2)+"\n")
