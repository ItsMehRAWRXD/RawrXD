// A05 — Per-tensor writer override fixture (T01..T16).
// Builds synthetic GGUFs and exercises TransformOptions::typeOverrides through the
// REAL transactional writer, independently parsing outputs and verifying policy.
#include "deep2/ReapTransformedWriter.hpp"
#include <cstdio>
#include <cmath>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <filesystem>

using namespace Deep2::ReapTransform;
using namespace Deep2::ReapQuant;
namespace fs = std::filesystem;

static int g_pass=0, g_fail=0;
static void check(bool ok,const std::string& n,const std::string& d={}){
    if(ok){++g_pass;std::printf("PASS %s %s\n",n.c_str(),d.c_str());}
    else{++g_fail;std::printf("FAIL %s %s\n",n.c_str(),d.c_str());}
}
static void putU32(std::vector<uint8_t>&b,uint32_t v){uint8_t t[4];wrU32(t,v);b.insert(b.end(),t,t+4);}
static void putU64(std::vector<uint8_t>&b,uint64_t v){uint8_t t[8];wrU64(t,v);b.insert(b.end(),t,t+8);}
static void putStr(std::vector<uint8_t>&b,const std::string&s){putU64(b,s.size());b.insert(b.end(),s.begin(),s.end());}

struct SynT{std::string name;uint32_t type;std::vector<int64_t> shape;std::vector<uint8_t> data;};

// Build a GGUF from explicit tensors (data laid out in order, 32-aligned).
static std::vector<uint8_t> buildGGUF(const std::vector<SynT>& ts, uint64_t& dataStartOut){
    std::vector<uint8_t> b;
    putU32(b,0x46554747u); putU32(b,3); putU64(b,ts.size()); putU64(b,1);
    putStr(b,"general.alignment"); putU32(b,4); putU32(b,32);
    uint64_t rel=0;
    std::vector<uint64_t> rels;
    for(auto& t:ts){ rels.push_back(rel); rel+=t.data.size(); }
    for(size_t i=0;i<ts.size();++i){
        putStr(b,ts[i].name); putU32(b,(uint32_t)ts[i].shape.size());
        for(int64_t d:ts[i].shape) putU64(b,(uint64_t)d);
        putU32(b,ts[i].type); putU64(b,rels[i]);
    }
    uint64_t tableEnd=b.size();
    uint64_t dataStart=alignUp(tableEnd,32);
    b.resize((size_t)dataStart,0);
    for(auto& t:ts) b.insert(b.end(),t.data.begin(),t.data.end());
    dataStartOut=dataStart;
    return b;
}

static std::vector<uint8_t> bf16Tensor(const std::string& name,uint64_t n){
    SynT t; t.name=name; t.type=30; t.shape={(int64_t)n};
    t.data.resize((size_t)n*2);
    for(uint64_t i=0;i<n;++i){ float v=(float)((int)(i%9)-4)*0.5f; uint32_t u; std::memcpy(&u,&v,4); uint16_t h=(uint16_t)(u>>16);
        t.data[i*2]=(uint8_t)(h&0xFF); t.data[i*2+1]=(uint8_t)(h>>8); }
    return t.data; // (data stored in t; caller keeps t)
}

static void writeFile(const std::string& p,const std::vector<uint8_t>& b){ std::ofstream o(p,std::ios::binary); o.write((char*)b.data(),(std::streamsize)b.size()); }
static std::vector<uint8_t> readFile(const std::string& p){ std::ifstream s(p,std::ios::binary); return std::vector<uint8_t>((std::istreambuf_iterator<char>(s)),{}); }

// Parse output, return per-tensor (name,type,offset) in file order.
struct OutT{std::string name;uint32_t type;uint64_t off;std::vector<int64_t> shape;};
static std::vector<OutT> parseOut(const std::vector<uint8_t>& buf){
    const uint8_t* p=buf.data(); p+=4; p+=4; uint64_t tc=rdU64(p);p+=8; uint64_t mc=rdU64(p);p+=8;
    for(uint64_t i=0;i<mc;++i){ uint64_t kl=rdU64(p);p+=8; p+=(size_t)kl; uint32_t ty=rdU32(p);p+=4;
        // skip value (alignment UINT32 only in our synthetic)
        p+=4; }
    std::vector<OutT> outs;
    for(uint64_t i=0;i<tc;++i){ uint64_t nl=rdU64(p);p+=8; OutT t;t.name.assign((const char*)p,(size_t)nl);p+=(size_t)nl;
        uint32_t nd=rdU32(p);p+=4;t.shape.resize(nd); for(uint32_t d=0;d<nd;++d){t.shape[d]=(int64_t)rdU64(p);p+=8;}
        t.type=rdU32(p);p+=4;t.off=rdU64(p);p+=8; outs.push_back(std::move(t)); }
    return outs;
}

int main(){
    std::printf("== A05 writer override fixture ==\n");
    // Main synthetic: A=BF16 ffn_up, B=Q4_K ffn_down, C=F32 attn_norm, E=BF16 ffn_up2
    std::vector<SynT> ts;
    { SynT t; t.name="blk.0.ffn_up.weight"; t.type=30; t.shape={512,1}; bf16Tensor(t.name,512); t.data=bf16Tensor(t.name,512); ts.push_back(t); }
    { SynT t; t.name="blk.0.ffn_down.weight"; t.type=12; t.shape={512,1}; t.data.resize(288); for(int i=0;i<288;++i)t.data[i]=(uint8_t)(i*3+1); ts.push_back(t); }
    { SynT t; t.name="blk.0.attn_norm.weight"; t.type=0; t.shape={512}; t.data.resize(2048); for(int i=0;i<2048;++i)t.data[i]=(uint8_t)(i*5+2); ts.push_back(t); }
    { SynT t; t.name="blk.1.ffn_up.weight"; t.type=30; t.shape={512,1}; t.data=bf16Tensor(t.name,512); ts.push_back(t); }
    uint64_t ds=0; auto bytes=buildGGUF(ts,ds);
    const std::string src="a05_src.gguf"; writeFile(src,bytes); const uint64_t srcSize=bytes.size();

    auto run=[&](const std::string& dst,QuantProfile prof,TransformOptions o)->TransformResult{
        o.overwrite=true; return writeTransformed(src,dst,prof,o);
    };

    // T01: BF16 -> Q2_K override (first-generation).
    { TransformOptions o; o.typeOverrides["blk.0.ffn_up.weight"]=kTypeQ2_K;
      auto R=run("a05_t01.gguf",QuantProfile::PRESERVE,o);
      bool ok=R.success; auto outs=ok?parseOut(readFile("a05_t01.gguf")):std::vector<OutT>{};
      uint32_t at=0; for(auto&t:outs) if(t.name=="blk.0.ffn_up.weight") at=t.type;
      check(ok&&at==kTypeQ2_K,"T01_bf16_to_q2k",R.success?std::to_string(at):R.error); }

    // T02: BF16 -> Q8_0 override.
    { TransformOptions o; o.typeOverrides["blk.0.ffn_up.weight"]=kTypeQ8_0;
      auto R=run("a05_t02.gguf",QuantProfile::PRESERVE,o);
      bool ok=R.success; auto outs=ok?parseOut(readFile("a05_t02.gguf")):std::vector<OutT>{};
      uint32_t at=0; for(auto&t:outs) if(t.name=="blk.0.ffn_up.weight") at=t.type;
      check(ok&&at==kTypeQ8_0,"T02_bf16_to_q8_0",R.success?std::to_string(at):R.error); }

    // T03: COPY_EXACT override (BF16 -> BF16), op is COPY_EXACT.
    { TransformOptions o; o.typeOverrides["blk.0.ffn_up.weight"]=kTypeBF16;
      auto R=run("a05_t03.gguf",QuantProfile::PRESERVE,o);
      bool ok=R.success; auto outs=ok?parseOut(readFile("a05_t03.gguf")):std::vector<OutT>{};
      uint32_t at=0; for(auto&t:outs) if(t.name=="blk.0.ffn_up.weight") at=t.type;
      check(ok&&at==kTypeBF16,"T03_copy_exact_type",R.success?std::to_string(at):R.error);
      bool found=false; for(auto&rec:R.records) if(rec.name=="blk.0.ffn_up.weight") found=(rec.op=="COPY_EXACT");
      check(found,"T03_copy_exact_op"); }

    // T04: multiple different precision overrides (A->Q2_K, E->Q8_0).
    { TransformOptions o; o.typeOverrides["blk.0.ffn_up.weight"]=kTypeQ2_K; o.typeOverrides["blk.1.ffn_up.weight"]=kTypeQ8_0;
      auto R=run("a05_t04.gguf",QuantProfile::PRESERVE,o);
      bool ok=R.success; auto outs=ok?parseOut(readFile("a05_t04.gguf")):std::vector<OutT>{};
      uint32_t a=0,e=0; for(auto&t:outs){ if(t.name=="blk.0.ffn_up.weight")a=t.type; if(t.name=="blk.1.ffn_up.weight")e=t.type; }
      check(ok&&a==kTypeQ2_K&&e==kTypeQ8_0,"T04_multi_override",R.success?(std::to_string(a)+"/"+std::to_string(e)):R.error); }

    // T05: unspecified tensor uses normal profile policy (BALANCED reduces Q4_K ffn_down).
    { TransformOptions o; // no overrides
      auto R=run("a05_t05.gguf",QuantProfile::BALANCED,o);
      bool ok=R.success; auto outs=ok?parseOut(readFile("a05_t05.gguf")):std::vector<OutT>{};
      uint32_t b=0,c=0; for(auto&t:outs){ if(t.name=="blk.0.ffn_down.weight")b=t.type; if(t.name=="blk.0.attn_norm.weight")c=t.type; }
      check(ok&&b==kTypeQ2_K&&c==kTypeF32,"T05_profile_policy",R.success?(std::to_string(b)+"/"+std::to_string(c)):R.error); }

    // T06: unknown tensor name rejected.
    { TransformOptions o; o.typeOverrides["does.not.exist"]=kTypeQ2_K;
      auto R=run("a05_t06.gguf",QuantProfile::PRESERVE,o);
      check(!R.success,"T06_unknown_tensor_rejected",R.error); }

    // T07: unsupported target type rejected.
    { TransformOptions o; o.typeOverrides["blk.0.ffn_up.weight"]=99;
      auto R=run("a05_t07.gguf",QuantProfile::PRESERVE,o);
      check(!R.success,"T07_unsupported_type_rejected",R.error); }

    // T08: invalid block geometry rejected (BF16 [100] -> Q2_K).
    { std::vector<SynT> g; { SynT t; t.name="blk.0.ffn_up.weight"; t.type=30; t.shape={100}; t.data=bf16Tensor(t.name,100); g.push_back(t);} 
      uint64_t gds=0; auto gb=buildGGUF(g,gds); writeFile("a05_geo_src.gguf",gb);
      TransformOptions o; o.typeOverrides["blk.0.ffn_up.weight"]=kTypeQ2_K; o.overwrite=true;
      auto R=writeTransformed("a05_geo_src.gguf","a05_t08.gguf",QuantProfile::PRESERVE,o);
      check(!R.success,"T08_invalid_geometry_rejected",R.error); }

    // T09: lossy requant without authorization rejected; with authorization accepted.
    { TransformOptions o; o.typeOverrides["blk.0.ffn_down.weight"]=kTypeQ2_K; // Q4_K->Q2_K LOSSY_REQUANT
      auto R=run("a05_t09a.gguf",QuantProfile::PRESERVE,o);
      check(!R.success,"T09_lossy_requant_needs_auth",R.error);
      TransformOptions o2; o2.typeOverrides["blk.0.ffn_down.weight"]=kTypeQ2_K; o2.authorizeRequant=true;
      auto R2=run("a05_t09b.gguf",QuantProfile::PRESERVE,o2);
      check(R2.success,"T09_lossy_requant_authorized",R2.success?"ok":R2.error); }

    // T10: unauthorized precision expansion rejected; authorized accepted.
    { TransformOptions o; o.typeOverrides["blk.0.ffn_down.weight"]=kTypeQ6_K; // Q4_K->Q6_K EXPANSION
      auto R=run("a05_t10a.gguf",QuantProfile::PRESERVE,o);
      check(!R.success,"T10_expansion_needs_auth",R.error);
      TransformOptions o2; o2.typeOverrides["blk.0.ffn_down.weight"]=kTypeQ6_K; o2.authorizeRequant=true;
      auto R2=run("a05_t10b.gguf",QuantProfile::PRESERVE,o2);
      check(R2.success,"T10_expansion_authorized",R2.success?"ok":R2.error); }

    // T11: protected precision floor enforced (F32 norm -> Q2_K rejected).
    { TransformOptions o; o.typeOverrides["blk.0.attn_norm.weight"]=kTypeQ2_K;
      auto R=run("a05_t11.gguf",QuantProfile::PRESERVE,o);
      check(!R.success,"T11_protected_floor_enforced",R.error); }

    // T12: source identity mismatch -> covered at CLI; here verify alias/absent source fails.
    { TransformOptions o; o.overwrite=true;
      auto R=writeTransformed("a05_missing_src.gguf","a05_t12.gguf",QuantProfile::PRESERVE,o);
      check(!R.success,"T12_source_identity_absent_rejected",R.error); }

    // T13: independent decoded payload verification (Q2_K output finite).
    { TransformOptions o; o.typeOverrides["blk.0.ffn_up.weight"]=kTypeQ2_K;
      auto R=run("a05_t13.gguf",QuantProfile::PRESERVE,o);
      bool ok=R.success; auto outs=ok?parseOut(readFile("a05_t13.gguf")):std::vector<OutT>{};
      uint64_t ao=0; for(auto&t:outs) if(t.name=="blk.0.ffn_up.weight")ao=t.off;
      // data start = alignUp(header+meta+dir,32); recompute via parseSource.
      std::vector<SrcTensor> st; uint64_t vds=0,va=0,vp=0; std::string ve;
      bool pv=parseSource("a05_t13.gguf",st,vds,va,ve,vp);
      auto ob=readFile("a05_t13.gguf");
      bool finite=true; if(ok&&pv){ const uint8_t* q=ob.data()+vds+ao; for(int b=0;b<2;++b){ Q2Block blk; std::memcpy(blk.data(),q+b*84,84);
            float d=Half(LoadHalf(blk.data()+80)),m=Half(LoadHalf(blk.data()+82)); if(!std::isfinite(d)||!std::isfinite(m))finite=false; } }
      check(ok&&pv&&finite,"T13_independent_payload_finite"); }

    // T14: transactional failure preserves existing destination.
    { std::vector<uint8_t> keep={'K','E','E','P'}; writeFile("a05_t14.gguf",keep);
      TransformOptions o; o.typeOverrides["blk.0.ffn_up.weight"]=99; o.overwrite=false;
      auto R=writeTransformed(src,"a05_t14.gguf",QuantProfile::PRESERVE,o);
      check(!R.success&&readFile("a05_t14.gguf")==keep,"T14_failure_preserves_dst",R.error); }

    // T15: original source unchanged.
    { check(readFile(src).size()==srcSize&&std::memcmp(readFile(src).data(),bytes.data(),srcSize)==0,"T15_source_unchanged"); }

    // T16: deterministic output independent of unordered_map insertion order.
    { TransformOptions o1; o1.typeOverrides["blk.0.ffn_up.weight"]=kTypeQ2_K; o1.typeOverrides["blk.1.ffn_up.weight"]=kTypeQ8_0;
      auto R1=run("a05_t16a.gguf",QuantProfile::PRESERVE,o1);
      TransformOptions o2; o2.typeOverrides["blk.1.ffn_up.weight"]=kTypeQ8_0; o2.typeOverrides["blk.0.ffn_up.weight"]=kTypeQ2_K;
      auto R2=run("a05_t16b.gguf",QuantProfile::PRESERVE,o2);
      check(R1.success&&R2.success&&readFile("a05_t16a.gguf")==readFile("a05_t16b.gguf"),"T16_deterministic_order"); }

    std::printf("== A05 RESULT pass=%d fail=%d ==\n",g_pass,g_fail);
    std::printf(g_fail==0?"A05_OVERRIDE_FIXTURE_PASS\n":"A05_OVERRIDE_FIXTURE_FAIL\n");
    return g_fail==0?0:1;
}