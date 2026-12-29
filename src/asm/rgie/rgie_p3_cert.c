/* rgie_p3_cert.c - Phase 3 behavioral certification harness (RGIE-01..15, SELF-01..06)
 * Written 2026-12-07 by Grok Bot verification run.
 * NOTE: no definition of RGIE-01..15 / SELF-01..06 exists anywhere in F:\rawrxd
 * (only gate names in execute_phase2_to_phase3.ps1). The assertions below are
 * defined here from each module's own header comment contract, and are recorded
 * verbatim in the receipt so they can be reviewed.
 * Every module call goes through AbiProbeCall (rgie_abi_probe.asm), which checks
 * RBX,RBP,RSI,RDI,R12-R15 and XMM6-XMM15 preservation. Each test runs in its own
 * child process so a crash in one module is recorded (exit code) without hiding
 * the others. Exit: 0 = pass, 1 = assertion failure, 2 = ABI violation only,
 * other = crash/NTSTATUS. */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef uint64_t u64; typedef int64_t i64; typedef uint32_t u32; typedef int32_t i32;
extern u64 AbiProbeCall(void* fn, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6);
extern u64 AbiProbeLastMask(void);
extern u64 AbiProbeLastXmm0(void);

#define X(n) extern void n(void);
X(RgieCore_Size) X(RgieCore_Init) X(RgieCore_Intern) X(RgieCore_Learn) X(RgieCore_EspScore)
X(RgieCore_Aim) X(RgieCore_Generate) X(RgieCore_Arithmetic) X(RgieCore_Ping) X(RgieCore_SetTscPerMs)
X(RgieCore_Plan) X(RgieCore_Verify) X(RgieCore_Tick) X(RgieCore_Execute) X(RgieCore_LastError)
X(rgie_utf8_validate) X(rgie_utf8_decode_one) X(rgie_tokenize_buffer) X(rgie_morph_stem_len)
X(rgie_syntax_check_balanced) X(rgie_semantic_score) X(rgie_classify_intent) X(rgie_extract_entities)
X(rgie_encode_relation_triple) X(rgie_context_push_token) X(rgie_context_peek_token)
X(rgie_graph_upsert_edge) X(rgie_retrieve_term_freq) X(rgie_hebbian_associate) X(rgie_vec_dot_f32_avx2)
X(rgie_logic_modus_ponens) X(rgie_infer_step) X(rgie_deduce_closure) X(rgie_induce_invariant_mask)
X(rgie_abduce_best_hypothesis) X(rgie_math_eval) X(rgie_check_constraints) X(rgie_plan_path)
X(rgie_search_esp_aim) X(rgie_prob_basis_points) X(rgie_select_top_candidate) X(rgie_rank_candidates_desc)
X(rgie_detect_contradiction) X(rgie_fold_evidence_chain) X(rgie_verify_state) X(rgie_self_correct_mask)
X(rgie_grammar_verify_output) X(rgie_generate_next) X(rgie_stream_tokens) X(rgie_calibrate_confidence)
X(rgie_verify_x64_abi)
#undef X

static int g_fail = 0; static u64 g_abi = 0; static const char* g_abi_fn = 0;
#define C0(f)                 call_(#f,(void*)f,0,0,0,0,0,0)
#define C1(f,a)               call_(#f,(void*)f,(u64)(a),0,0,0,0,0)
#define C2(f,a,b)             call_(#f,(void*)f,(u64)(a),(u64)(b),0,0,0,0)
#define C3(f,a,b,c)           call_(#f,(void*)f,(u64)(a),(u64)(b),(u64)(c),0,0,0)
#define C4(f,a,b,c,d)         call_(#f,(void*)f,(u64)(a),(u64)(b),(u64)(c),(u64)(d),0,0)
#define C5(f,a,b,c,d,e)       call_(#f,(void*)f,(u64)(a),(u64)(b),(u64)(c),(u64)(d),(u64)(e),0)
static u64 call_(const char* name, void* fn, u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) {
    printf("  call %s\n", name); fflush(stdout);
    u64 r = AbiProbeCall(fn, a, b, c, d, e, f);
    u64 m = AbiProbeLastMask();
    if (m) { printf("  ABI VIOLATION in %s: mask=0x%llX\n", name, (unsigned long long)m); fflush(stdout); g_abi |= m; g_abi_fn = name; }
    return r;
}
#define EXPECT(cond, ...) do { int ok_=!!(cond); printf("  [%s] ", ok_?"ok":"FAIL"); printf(__VA_ARGS__); printf("   (%s)\n", #cond); fflush(stdout); if(!ok_) g_fail++; } while(0)

static uint8_t* new_state(void) {
    u64 sz = C0(RgieCore_Size);
    uint8_t* s = (uint8_t*)VirtualAlloc(NULL, sz + 4096, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
    if (!s) { printf("VirtualAlloc failed\n"); ExitProcess(3); }
    EXPECT(C1(RgieCore_Init, s) == 0, "RgieCore_Init rc==0 (size=%llu)", (unsigned long long)sz);
    return s;
}
static i64 intern(uint8_t* s, const char* w) { return (i64)C3(RgieCore_Intern, s, w, strlen(w)); }

/* ---------------- RGIE-01..15 ---------------- */
static void RGIE_01(void){ /* perceive: UTF-8 */
    const char* t = "h\xC3\xA9llo \xE2\x9C\x93"; /* h é l l o space ✓ = 7 codepoints */
    i64 n=(i64)C2(rgie_utf8_validate,t,strlen(t)); EXPECT(n==7,"validate mixed text -> %lld codepoints",n);
    uint8_t ovl[2]={0xC0,0xAF}; n=(i64)C2(rgie_utf8_validate,ovl,2); EXPECT(n==-1,"overlong C0 AF rejected -> %lld",n);
    uint8_t tr[2]={0xE2,0x82}; n=(i64)C2(rgie_utf8_validate,tr,2); EXPECT(n==-1,"truncated E2 82 rejected -> %lld",n);
    uint8_t sur[3]={0xED,0xA0,0x80}; n=(i64)C2(rgie_utf8_validate,sur,3); EXPECT(n==-1,"UTF-16 surrogate ED A0 80 rejected -> %lld",n);
    u32 cp=0; i64 k=(i64)C2(rgie_utf8_decode_one,"\xE2\x9C\x93",&cp); EXPECT(k==3&&cp==0x2713,"decode U+2713 -> len %lld cp 0x%X",k,cp);
}
static void RGIE_02(void){ /* tokenize + intern dedup */
    uint8_t* s=new_state(); u32 ids[256]; memset(ids,0xEE,sizeof ids);
    const char* t="the cat sat the cat"; i64 n=(i64)C4(rgie_tokenize_buffer,s,t,strlen(t),ids);
    EXPECT(n==5,"token count %lld",n);
    EXPECT(ids[0]==ids[3]&&ids[1]==ids[4]&&ids[0]!=ids[1]&&ids[2]!=ids[0],"ids %u %u %u %u %u dedup",ids[0],ids[1],ids[2],ids[3],ids[4]);
    EXPECT((i64)ids[0]==intern(s,"the")&&(i64)ids[1]==intern(s,"cat"),"tokenizer ids match RgieCore_Intern");
}
static void RGIE_03(void){ /* morphology */
    i64 a=(i64)C2(rgie_morph_stem_len,"jumping",7), b=(i64)C2(rgie_morph_stem_len,"played",6), c=(i64)C2(rgie_morph_stem_len,"cats",4), d=(i64)C2(rgie_morph_stem_len,"go",2);
    EXPECT(a==4&&b==4&&c==3&&d==2,"stems jumping=%lld played=%lld cats=%lld go=%lld",a,b,c,d);
}
static void RGIE_04(void){ /* syntax balance */
    char buf[64]; strcpy(buf,"f(a[1]{x})");
    i64 a=(i64)C2(rgie_syntax_check_balanced,buf,strlen(buf)); EXPECT(a==1,"'f(a[1]{x})' balanced -> %lld",a);
    strcpy(buf,"({[})"); a=(i64)C2(rgie_syntax_check_balanced,buf,5); EXPECT(a==0,"'({[})' rejected -> %lld",a);
    strcpy(buf,")("); a=(i64)C2(rgie_syntax_check_balanced,buf,2); EXPECT(a==0,"')(' rejected -> %lld",a);
    a=(i64)C2(rgie_syntax_check_balanced,buf,0); EXPECT(a==1,"empty input balanced -> %lld",a);
}
static void RGIE_05(void){ /* semantics, intent, entities */
    u32 x[3]={1,2,3}, y[3]={3,2,1};
    u32 s1=(u32)C3(rgie_semantic_score,x,3,0x1234), s2=(u32)C3(rgie_semantic_score,x,3,0x1234), s3=(u32)C3(rgie_semantic_score,y,3,0x1234);
    EXPECT(s1==s2&&s1!=s3,"semantic score deterministic & order-sensitive %u %u %u",s1,s2,s3);
    i32 i1=(i32)C2(rgie_classify_intent,"fix the bug",11), i2=(i32)C2(rgie_classify_intent,"verify output",13), i3=(i32)C2(rgie_classify_intent,"generate docs",13), i4=(i32)C2(rgie_classify_intent,"what is this",12), i5=(i32)C2(rgie_classify_intent,"can you verify this",19);
    EXPECT(i1==2&&i2==3&&i3==4&&i4==1,"leading verbs fix=%d verify=%d generate=%d query=%d",i1,i2,i3,i4);
    EXPECT(i5==3,"embedded verb 'can you verify this' -> %d (header says leading/embedded)",i5);
    u64 h[64]={0}; const char* t="Alice met Bob in Paris"; i64 n=(i64)C3(rgie_extract_entities,t,strlen(t),h);
    EXPECT(n==3&&h[0]!=h[1]&&h[1]!=h[2],"entities %lld",n);
}
static void RGIE_06(void){ /* relations + context ring */
    u64 a=C3(rgie_encode_relation_triple,111,7,222), b=C3(rgie_encode_relation_triple,111,7,222), c=C3(rgie_encode_relation_triple,222,7,111), d=C3(rgie_encode_relation_triple,111,8,222);
    EXPECT(a==b&&a!=c&&a!=d,"triple key deterministic and directional");
    C1(rgie_context_push_token,10); C1(rgie_context_push_token,20); C1(rgie_context_push_token,30);
    u32 p0=(u32)C1(rgie_context_peek_token,0), p2=(u32)C1(rgie_context_peek_token,2);
    EXPECT(p0==30&&p2==10,"context peek0=%u peek2=%u",p0,p2);
}
static void RGIE_07(void){ /* graph upsert must be observable through the engine */
    uint8_t* s=new_state(); i64 a=intern(s,"alpha"), b=intern(s,"beta");
    u64 before=C3(RgieCore_EspScore,s,a,b);
    i64 r=(i64)C4(rgie_graph_upsert_edge,s,(u32)a,(u32)b,5);
    u64 after=C3(RgieCore_EspScore,s,a,b);
    EXPECT(r>=0 && after>before,"graph_upsert_edge rc=%lld esp before=%llu after=%llu",r,(unsigned long long)before,(unsigned long long)after);
}
static void RGIE_08(void){ /* retrieval, hebbian, vector */
    u32 corp[6]={4,9,4,1,4,7}; i64 tf=(i64)C3(rgie_retrieve_term_freq,corp,6,4); EXPECT(tf==3,"tf=%lld",tf);
    i32 w1=(i32)C3(rgie_hebbian_associate,256,256,10), w2=(i32)C3(rgie_hebbian_associate,30000,30000,0), w3=(i32)C3(rgie_hebbian_associate,-30000,30000,0);
    EXPECT(w1==266&&w2==32767&&w3==-32768,"hebbian %d %d %d",w1,w2,w3);
    __declspec(align(32)) float va[16], vb[16]; double ref=0; for(int i=0;i<16;i++){va[i]=(float)(i+1);vb[i]=(float)(16-i)*0.5f;ref+=(double)va[i]*vb[i];}
    C3(rgie_vec_dot_f32_avx2,va,vb,16); u64 x0=AbiProbeLastXmm0(); float got; memcpy(&got,&x0,4);
    EXPECT(got==(float)ref,"avx2 dot = %f (ref %f)",got,ref);
}
static void RGIE_09(void){ /* logic family */
    u32 mp=(u32)C3(rgie_logic_modus_ponens,0x3,0x3,0x10), mn=(u32)C3(rgie_logic_modus_ponens,0x1,0x3,0x10);
    EXPECT(mp==0x10&&mn==0,"modus ponens fire=0x%X nofire=0x%X",mp,mn);
    u32 rules[6]={0x1,0x2, 0x2,0x4, 0x8,0x10}; u32 cl=(u32)C3(rgie_deduce_closure,rules,3,0x1);
    EXPECT(cl==0x7,"deductive closure 0x%X (expect 0x7)",cl);
    u32 obs[3]={0xF3,0x73,0x31}; u32 inv=(u32)C2(rgie_induce_invariant_mask,obs,3); EXPECT(inv==0x31,"induced invariant 0x%X",inv);
    u32 hyp[3]={0x1,0x6,0x3}; i64 best=(i64)C3(rgie_abduce_best_hypothesis,0x7,hyp,3); EXPECT(best==1,"abduction best=%lld",best);
}
static void RGIE_10(void){ /* math */
    uint8_t* s=new_state(); i64 out[2]={0,0};
    i64 rc=(i64)C5(rgie_math_eval,s,0,40,2,out); EXPECT(rc==0&&out[0]==42,"ADD 40+2 rc=%lld out=%lld",rc,out[0]);
    rc=(i64)C5(rgie_math_eval,s,2,(u64)1<<32,(u64)1<<32,out); EXPECT(rc==1&&out[0]==0&&out[1]==1,"MUL 2^32*2^32 overflow flag rc=%lld hi=%lld",rc,out[1]);
    rc=(i64)C5(rgie_math_eval,s,3,1,0,out); EXPECT(rc==3&&(i64)C1(RgieCore_LastError,s)==3,"DIV/0 rc=%lld lastErr=%lld",rc,(i64)C1(RgieCore_LastError,s));
    rc=(i64)C5(rgie_math_eval,s,4,17,5,out); EXPECT(rc==0&&out[0]==2,"MOD 17%%5 -> %lld",out[0]);
}
static void RGIE_11(void){ /* constraints, planner, search */
    EXPECT(C3(rgie_check_constraints,0x7,0x3,0x8)==1 && C3(rgie_check_constraints,0x7,0x3,0x4)==0 && C3(rgie_check_constraints,0x1,0x3,0)==0,"constraints");
    uint8_t* s=new_state(); C3(RgieCore_Learn,s,"a b c a b c a b c",17); i64 a=intern(s,"a"), c=intern(s,"c");
    u32 path[64]; memset(path,0xEE,sizeof path);
    i64 n=(i64)C4(rgie_plan_path,s,(u32)a,(u32)c,path);
    EXPECT(n>0&&n<=64&&path[0]==(u32)a,"plan_path a->c len=%lld path0=%u",n,path[0]);
    i64 nx=(i64)C3(rgie_search_esp_aim,s,(u32)a,0); i64 b=intern(s,"b");
    EXPECT(nx==b,"search_esp_aim from 'a' -> %lld (expect id(b)=%lld)",nx,b);
}
static void RGIE_12(void){ /* probability, candidates, rank */
    EXPECT(C2(rgie_prob_basis_points,1,4)==2500&&C2(rgie_prob_basis_points,5,0)==0&&C2(rgie_prob_basis_points,3,3)==10000,"basis points");
    u32 ids[5]={10,11,12,13,14}; i32 sc[5]={5,-2,9,9,1};
    i64 top=(i64)C3(rgie_select_top_candidate,ids,sc,5); EXPECT(top==2,"top index %lld",top);
    C3(rgie_rank_candidates_desc,ids,sc,5); int okk=1; for(int i=1;i<5;i++) if(sc[i]>sc[i-1]) okk=0;
    int pair=1; for(int i=0;i<5;i++){ i32 e = ids[i]==10?5:ids[i]==11?-2:ids[i]==12?9:ids[i]==13?9:1; if(sc[i]!=e) pair=0; }
    EXPECT(okk&&pair,"rank desc sorted=%d id/score pairing kept=%d",okk,pair);
}
static void RGIE_13(void){ /* contradiction, evidence, verify, correct */
    EXPECT(C2(rgie_detect_contradiction,0xF,0x4)==0x4&&C2(rgie_detect_contradiction,0x3,0xC)==0,"contradiction mask");
    u64 e1[3]={1,2,3}, e2[3]={3,2,1}; EXPECT(C2(rgie_fold_evidence_chain,e1,3)!=C2(rgie_fold_evidence_chain,e2,3),"evidence chain order-sensitive");
    EXPECT(C3(rgie_self_correct_mask,0xF,0x4,0x10)==0x1B,"self-correct 0x%llX",(unsigned long long)C3(rgie_self_correct_mask,0xF,0x4,0x10));
    uint8_t* s=new_state(); C3(RgieCore_Learn,s,"a b c a b c",11);
    i64 v=(i64)C1(rgie_verify_state,s); EXPECT(v==0,"rgie_verify_state(state) -> %lld  (WEAK: bridge forwards no plan; probe passes count=0 so verify is vacuous)",v);
}
static i64 g_seen=0; static i64 cb_stop2(u32 id, void* ctx){ (void)id; i64* c=(i64*)ctx; (*c)++; return (*c)<2; }
static void RGIE_14(void){ /* generate, grammar, stream */
    uint8_t* s=new_state(); C3(RgieCore_Learn,s,"a b c a b c a b c a b c",23);
    i64 a=intern(s,"a"), b=intern(s,"b"), c=intern(s,"c"); u32 seed[1]={(u32)a}, out[16]; memset(out,0xEE,sizeof out);
    i64 n=(i64)C5(RgieCore_Generate,s,seed,1,out,6);
    EXPECT(n>=2 && out[0]==(u32)b && out[1]==(u32)c,"RgieCore_Generate from a -> len %lld [%u %u] expect [%lld %lld]",n,out[0],out[1],b,c);
    i64 g=(i64)C3(rgie_generate_next,s,(u32)a,0); EXPECT(g==b,"rgie_generate_next(seed=a) -> %lld (expect %lld)",g,b);
    EXPECT(C2(rgie_grammar_verify_output,"valid output",12)==1&&C2(rgie_grammar_verify_output,"",0)==0&&C2(rgie_grammar_verify_output,"bad\0nul",7)==0,"grammar check");
    u32 ids[3]={100,200,300}; i64 cnt=0; i64 st=(i64)C4(rgie_stream_tokens,ids,3,cb_stop2,&cnt);
    EXPECT(cnt==2&&st==1,"stream stops when callback returns 0: callbacks=%lld accepted=%lld",cnt,st);
}
static void RGIE_15(void){ /* confidence + self-reported ABI */
    i32 c1=(i32)C3(rgie_calibrate_confidence,8500,0,1), c2=(i32)C3(rgie_calibrate_confidence,8500,1,1), c3=(i32)C3(rgie_calibrate_confidence,20000,0,1);
    EXPECT(c1==8500&&c2==0,"confidence pass=%d contradiction=%d",c1,c2);
    EXPECT(c3==10000,"confidence clamps 20000 -> %d (header: 0..10000)",c3);
    EXPECT(C0(rgie_verify_x64_abi)==1,"rgie_verify_x64_abi()==1 (TRIVIAL: only checks RSP alignment)");
}
/* ---------------- SELF-01..06 ---------------- */
static void run_gen(u32* out, i64* n){ uint8_t* s=new_state(); C3(RgieCore_Learn,s,"red green blue red green blue red green",39); u32 seed[1]={(u32)intern(s,"red")}; memset(out,0,64); *n=(i64)C5(RgieCore_Generate,s,seed,1,out,8); }
static void SELF_01(void){ u32 o1[16],o2[16]; i64 n1,n2; run_gen(o1,&n1); run_gen(o2,&n2);
    EXPECT(n1>0&&n1==n2&&memcmp(o1,o2,sizeof(u32)*(size_t)(n1>0?n1:0))==0,"deterministic generation len %lld/%lld",n1,n2); }
static void SELF_02(void){ /* ABI sweep over every export with safe arguments */
    uint8_t* s=new_state(); i64 out[2]; u32 ids[256]; u64 sc[256]; u32 plan[64];
    C3(RgieCore_Learn,s,"one two three one two three",27); intern(s,"one"); C3(RgieCore_EspScore,s,0,0);
    u32 ctx[2]={0,1}; C5(RgieCore_Arithmetic,s,0,1,2,out);
    C2(RgieCore_Ping,s,5); C2(RgieCore_SetTscPerMs,s,3000000); i64 pn=(i64)C4(RgieCore_Plan,s,ctx,1,plan); C3(RgieCore_Verify,s,plan,(u32)(pn>0?pn:0));
    C1(RgieCore_Tick,s); C1(RgieCore_LastError,s);
    (void)sc;
    printf("  (excluded because they crash in the first run, reported separately: RgieCore_Aim/Generate/Execute [gEspScore index bug], rgie_math_eval [5th arg not forwarded])\n");
    C2(rgie_utf8_validate,"abc",3); u32 cp; C2(rgie_utf8_decode_one,"a",&cp); C4(rgie_tokenize_buffer,s,"one two",7,ids);
    C2(rgie_morph_stem_len,"walked",6); C2(rgie_syntax_check_balanced,"()",2); C3(rgie_semantic_score,ctx,2,1); C2(rgie_classify_intent,"fix",3);
    u64 h[64]; C3(rgie_extract_entities,"Bob",3,h); C3(rgie_encode_relation_triple,1,2,3); C1(rgie_context_push_token,1); C1(rgie_context_peek_token,0);
    C3(rgie_retrieve_term_freq,ctx,2,1); C3(rgie_hebbian_associate,1,1,1); __declspec(align(32)) float v[8]={1,1,1,1,1,1,1,1}; C3(rgie_vec_dot_f32_avx2,v,v,8);
    C3(rgie_logic_modus_ponens,1,1,2); u32 r[2]={1,2}; C3(rgie_deduce_closure,r,1,1); C2(rgie_induce_invariant_mask,ctx,2); C3(rgie_abduce_best_hypothesis,1,ctx,2);
    C3(rgie_check_constraints,1,1,0); C2(rgie_prob_basis_points,1,2); i32 si[2]={1,2}; C3(rgie_select_top_candidate,ctx,si,2);
    C3(rgie_rank_candidates_desc,ctx,si,2); C2(rgie_detect_contradiction,1,1); u64 e[1]={1}; C2(rgie_fold_evidence_chain,e,1); C3(rgie_self_correct_mask,1,1,0);
    C2(rgie_grammar_verify_output,"x",1); i64 cnt=0; C4(rgie_stream_tokens,ctx,2,cb_stop2,&cnt); C3(rgie_calibrate_confidence,1,0,1); C0(rgie_verify_x64_abi);
    printf("  (bridge modules graph/infer/plan/search/verify/generate excluded here; covered by RGIE-07/11/13/14)\n");
    EXPECT(g_abi==0,"no non-volatile register clobbered across %s","all safe-argument exports");
}
static void SELF_03(void){ uint8_t* s=new_state(); i64 out[2];
    i64 r=(i64)C3(RgieCore_Intern,s,"x",0); EXPECT(r==-1&&(i64)C1(RgieCore_LastError,s)==2,"empty token -> -1, LastError=2");
    r=(i64)C5(RgieCore_Arithmetic,s,9,1,1,out); EXPECT(r==4&&(i64)C1(RgieCore_LastError,s)==4,"bad opcode -> 4, LastError=4 (got %lld)",r);
    r=(i64)C5(RgieCore_Arithmetic,s,0,1,1,0); EXPECT(r==5,"null out pointer -> ERR_NULLPTR(5) (got %lld)",r);
    r=(i64)C1(RgieCore_Init,0); EXPECT(r==5,"Init(NULL) -> 5 (got %lld)",r); }
static void SELF_04(void){ u32 asserted=0x0F, negated=0x05; u32 c=(u32)C2(rgie_detect_contradiction,asserted,negated);
    u32 fixed=(u32)C3(rgie_self_correct_mask,asserted,c,0x20); u32 c2=(u32)C2(rgie_detect_contradiction,fixed,negated);
    i32 before=(i32)C3(rgie_calibrate_confidence,9000,c,1), after=(i32)C3(rgie_calibrate_confidence,9000,c2,1);
    EXPECT(c==0x5&&c2==0&&before==0&&after==9000,"contradiction 0x%X -> corrected 0x%X -> residual 0x%X, confidence %d -> %d",c,fixed,c2,before,after); }
static void SELF_05(void){ uint8_t* s=new_state(); C3(RgieCore_Learn,s,"open file read data close file open file read data close file",61);
    u32 goal[1]={(u32)intern(s,"open")}, plan[64]; i64 n=(i64)C4(RgieCore_Plan,s,goal,1,plan);
    i64 v=(i64)C3(RgieCore_Verify,s,plan,(u32)(n>0?n:0)); i64 x=(i64)C2(RgieCore_Execute,s,64); i64 le=(i64)C1(RgieCore_LastError,s);
    printf("  plan len=%lld verify=%lld execute=%lld lastErr=%lld\n",n,v,x,le);
    EXPECT(n>0&&v==0&&x==1&&le==0,"plan -> verify(0) -> execute reaches 'plan complete'(1) with LastError 0"); }
static void SELF_06(void){ uint8_t* s=new_state(); char w[16]; int okc=1;
    for(int i=0;i<256;i++){ sprintf(w,"w%03d",i); if(intern(s,w)!=i) okc=0; }
    i64 over=intern(s,"overflow"); i64 le=(i64)C1(RgieCore_LastError,s); i64 again=intern(s,"w000");
    EXPECT(okc&&over==-1&&le==1&&again==0,"256 unique ids sequential=%d, 257th=%lld lastErr=%lld, re-intern w000=%lld",okc,over,le,again); }

typedef void (*tfn)(void); struct T { const char* id; const char* what; tfn f; };
static struct T TESTS[] = {
 {"RGIE-01","Perceive: UTF-8 validate/decode (rgie_utf8)",RGIE_01},
 {"RGIE-02","Tokenize + intern dedup (rgie_tokenizer -> RgieCore_Intern)",RGIE_02},
 {"RGIE-03","Morphology stems (rgie_morphology)",RGIE_03},
 {"RGIE-04","Syntax delimiter balance (rgie_syntax)",RGIE_04},
 {"RGIE-05","Semantics/intent/entities",RGIE_05},
 {"RGIE-06","Relations key + context ring",RGIE_06},
 {"RGIE-07","Graph upsert visible in engine (rgie_graph bridge)",RGIE_07},
 {"RGIE-08","Retrieval/Hebbian/AVX2 dot",RGIE_08},
 {"RGIE-09","Logic/deduction/induction/abduction",RGIE_09},
 {"RGIE-10","Exact arithmetic via rgie_math -> RgieCore_Arithmetic",RGIE_10},
 {"RGIE-11","Constraints + planner/search bridges",RGIE_11},
 {"RGIE-12","Probability/candidates/rank",RGIE_12},
 {"RGIE-13","Contradiction/evidence/correct/verify bridge",RGIE_13},
 {"RGIE-14","Generate (core + bridge)/grammar/stream",RGIE_14},
 {"RGIE-15","Confidence calibration + rgie_verify_x64_abi",RGIE_15},
 {"SELF-01","Deterministic generation",SELF_01},
 {"SELF-02","ABI sweep: non-volatile GPR + XMM6-15 preserved",SELF_02},
 {"SELF-03","Error paths set documented codes",SELF_03},
 {"SELF-04","Contradiction -> self-correction -> confidence",SELF_04},
 {"SELF-05","Plan -> verify -> execute to completion",SELF_05},
 {"SELF-06","Vocabulary capacity + full handling",SELF_06},
};
#define NT (int)(sizeof TESTS/sizeof TESTS[0])

int main(int argc, char** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 3 && !strcmp(argv[1], "--one")) {
        for (int i=0;i<NT;i++) if(!strcmp(argv[2],TESTS[i].id)) {
            printf("== %s: %s\n", TESTS[i].id, TESTS[i].what);
            TESTS[i].f();
            if (g_fail) return 1; if (g_abi) return 2; return 0; }
        return 99;
    }
    const char* jpath = argc==2 ? argv[1] : "rgie_p3_cert_results.json";
    char self[MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
    FILE* j = fopen(jpath, "w"); int pass=0;
    fprintf(j, "{\n  \"harness\": \"rgie_p3_cert\",\n  \"tests\": [\n");
    for (int i=0;i<NT;i++) {
        char cmd[MAX_PATH+64]; sprintf(cmd, "\"%s\" --one %s", self, TESTS[i].id);
        STARTUPINFOA si; PROCESS_INFORMATION pi; memset(&si,0,sizeof si); si.cb=sizeof si; memset(&pi,0,sizeof pi);
        DWORD code=0xFFFFFFFF;
        if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
            if (WaitForSingleObject(pi.hProcess, 30000) == WAIT_TIMEOUT) { TerminateProcess(pi.hProcess, 0xDEAD); }
            GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        const char* verdict = code==0?"PASS":code==1?"FAIL":code==2?"FAIL_ABI":code==0xDEAD?"TIMEOUT":"CRASH";
        if (code==0) pass++;
        printf(">> %s %s exit=0x%08lX  %s\n", TESTS[i].id, verdict, code, TESTS[i].what);
        fprintf(j, "    {\"id\": \"%s\", \"what\": \"%s\", \"verdict\": \"%s\", \"exit_code\": \"0x%08lX\"}%s\n",
            TESTS[i].id, TESTS[i].what, verdict, code, i+1<NT?",":"");
    }
    fprintf(j, "  ],\n  \"passed\": %d,\n  \"total\": %d\n}\n", pass, NT); fclose(j);
    printf("\n=== rgie_p3_cert: %d/%d passed ===\n", pass, NT);
    return NT - pass;
}
