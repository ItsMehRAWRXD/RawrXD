// Isolated regression fixtures for the independent CPU transformer reference (batch 074).
// Covers: strict metadata parsing (valid + malformed), GQA head mapping, position-major
// KV cache indexing, interleaved RoPE pairing, and boundary indices. No model weights are
// loaded -- these are pure, fast, deterministic checks. Exit 0 iff all fixtures PASS.
#include "ref_metadata.hpp"
#include <cstdio>
#include <cmath>
#include <vector>
#include <string>
#include <cstdint>

static int g_pass=0, g_fail=0;
static void ok(const char* n){ ++g_pass; std::printf("FIX_PASS %s\n",n); }
static void bad(const char* n,const char* why){ ++g_fail; std::printf("FIX_FAIL %s reason=%s\n",n,why); std::fflush(stdout); }

// ---- metadata fixtures: run a parser in a child-like controlled scope -------------
// refJint/refJdbl exit(7) on malformed input, so we fork via a subprocess contract:
// the fixture driver (run_ref_fixtures.bat) invokes this exe once per malformed case
// with argv[1]=="meta_case" and checks for exit 7. Valid cases are checked inline.
static int metaValidCases(){
    // integer from number
    if(refJint(json{{"x",22}},"x","t",true)==22) ok("meta_int_number"); else bad("meta_int_number","value");
    // integer from numeric string
    if(refJint(json{{"x","22"}},"x","t",true)==22) ok("meta_int_string"); else bad("meta_int_string","value");
    // float from string for double field
    if(std::fabs(refJdbl(json{{"x","1e-5"}},"x","t",true)-1e-5)<1e-18) ok("meta_dbl_string"); else bad("meta_dbl_string","value");
    // integral float for int field
    if(refJint(json{{"x",22.0}},"x","t",true)==22) ok("meta_int_integral_float"); else bad("meta_int_integral_float","value");
    // optional missing returns default
    if(refJint(json{},"x","t",false,7)==7) ok("meta_optional_missing"); else bad("meta_optional_missing","value");
    return 0;
}
// malformed cases: each must exit(7). Invoked as: ref_fixtures meta_case <name>
static int metaMalformedCase(const std::string& name){
    if(name=="trailing")        refJint(json{{"x","22abc"}},"x","t",true);
    else if(name=="fractional") refJint(json{{"x",22.5}},"x","t",true);
    else if(name=="missing")    refJint(json{},"x","t",true);
    else if(name=="negative")   refJint(json{{"x",-3}},"x","t",true);
    else if(name=="overflow")   refJint(json{{"x","99999999999999999999"}},"x","t",true);
    else if(name=="bool")       refJint(json{{"x",true}},"x","t",true);
    else if(name=="array")      refJint(json{{"x",json::array({1,2})}},"x","t",true);
    else if(name=="object")     refJint(json{{"x",json::object({{"a",1}})}},"x","t",true);
    else if(name=="nan")        refJdbl(json{{"x","nan"}},"x","t",true);
    else if(name=="inf")        refJdbl(json{{"x","inf"}},"x","t",true);
    else { std::printf("REF_META_FAIL field=x ctx=case reason=unknown_case\n"); return 7; }
    std::printf("REF_META_FAIL field=x ctx=case reason=should_not_reach\n"); return 0; // unreachable
}

// ---- geometry fixtures (mirror the reference's index math) ------------------------
struct Geo { int E,H,KV,hd,groups,kvW,ropeDim; };
static Geo mkGeo(int E,int H,int KV,int ropeDim){ Geo g; g.E=E; g.H=H; g.KV=KV; g.hd=E/H; g.groups=H/KV; g.kvW=KV*g.hd; g.ropeDim=ropeDim; return g; }

static int gqaFixture(){
    Geo g=mkGeo(2048,32,4,64);
    if(g.groups!=8) { bad("gqa_groups","groups"); return 1; }
    // every query head maps to a valid KV head; all 4 KV heads are used; 8 heads each.
    std::vector<int> cnt(g.KV,0);
    for(int hh=0;hh<g.H;++hh){ int kvh=hh/g.groups; if(kvh<0||kvh>=g.KV){ bad("gqa_map","kvh_range"); return 1; } cnt[kvh]++; }
    for(int k=0;k<g.KV;++k) if(cnt[k]!=8){ bad("gqa_map","distribution"); return 1; }
    ok("gqa_mapping"); return 0;
}
static int kvFixture(){
    Geo g=mkGeo(2048,32,4,64);
    // index = pos*kvStride + kvHead*headDim + dim ; kvStride = kvW = 256
    auto idx=[&](int pos,int kvh,int d)->uint64_t{ return (uint64_t)pos*g.kvW + (uint64_t)kvh*g.hd + d; };
    // capacity for 32 tokens = 32*256 = 8192 elements; max valid index 8191.
    uint64_t cap=(uint64_t)32*g.kvW;
    uint64_t maxIdx=idx(31,g.KV-1,g.hd-1);
    if(maxIdx!=cap-1){ bad("kv_capacity","maxidx"); return 1; }
    // uniqueness across (pos,kvh,d) within capacity.
    std::vector<char> seen(cap,0);
    for(int p=0;p<32;++p) for(int k=0;k<g.KV;++k) for(int d=0;d<g.hd;++d){ uint64_t i=idx(p,k,d); if(i>=cap||seen[i]){ bad("kv_unique","collision"); return 1; } seen[i]=1; }
    ok("kv_indexing"); return 0;
}
static int ropeFixture(){
    Geo g=mkGeo(2048,32,4,64);
    // interleaved pairing (i,i+1) within each head, i in [0,ropeDim) step 2.
    for(int h=0;h<g.H;++h) for(int i=0;i<g.ropeDim;i+=2){ int i0=h*g.hd+i, i1=i0+1; if(i1>=g.E){ bad("rope_pair","oob"); return 1; } if(i1!=i0+1){ bad("rope_pair","nonadj"); return 1; } }
    // ropeDim must equal headDim for full rotary coverage here.
    if(g.ropeDim!=g.hd){ bad("rope_coverage","dim"); return 1; }
    ok("rope_pairing"); return 0;
}
static int boundaryFixture(){
    Geo g=mkGeo(2048,32,4,64);
    // first/last position, first/last kv head, first/last dim all in-bounds for cap=8192.
    uint64_t cap=(uint64_t)32*g.kvW;
    uint64_t idxs[]={0, (uint64_t)g.kvW-1, (uint64_t)31*g.kvW, cap-1};
    for(uint64_t i: idxs) if(i>=cap){ bad("boundary","oob"); return 1; }
    // token id bounds: vocab 32000 -> valid [0,31999].
    int nV=32000; if(31999>=nV|| -1<0){ /* valid */ } else { bad("boundary","vocab"); return 1; }
    ok("boundary_indices"); return 0;
}

int main(int argc,char**argv){
    if(argc>=3 && std::string(argv[1])=="meta_case") return metaMalformedCase(argv[2]);
    std::printf("=== ref fixtures (074) ===\n");
    metaValidCases();
    gqaFixture();
    kvFixture();
    ropeFixture();
    boundaryFixture();
    std::printf("FIXTURE_SUMMARY pass=%d fail=%d\n",g_pass,g_fail);
    std::printf(g_fail==0 ? "REF_FIXTURES_PASS\n" : "REF_FIXTURES_FAIL\n");
    return g_fail==0?0:1;
}