// A04-01 — Canonical physical-size parity fixture.
// Verifies planLayout().totalPhysicalBytes == actual written file size across
// BALANCED, ULTRA, mixed-precision overrides, metadata-heavy, and alignment cases.
#include "deep2/ReapTransformedWriter.hpp"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <filesystem>
using namespace Deep2::ReapTransform;
using namespace Deep2::ReapQuant;
namespace fs = std::filesystem;

static int g_pass=0,g_fail=0;
static void check(bool ok,const std::string&n,const std::string&d={}){ if(ok){++g_pass;std::printf("PASS %s %s\n",n.c_str(),d.c_str());} else{++g_fail;std::printf("FAIL %s %s\n",n.c_str(),d.c_str());} }
static void putU32(std::vector<uint8_t>&b,uint32_t v){uint8_t t[4];wrU32(t,v);b.insert(b.end(),t,t+4);}
static void putU64(std::vector<uint8_t>&b,uint64_t v){uint8_t t[8];wrU64(t,v);b.insert(b.end(),t,t+8);}
static void putStr(std::vector<uint8_t>&b,const std::string&s){putU64(b,s.size());b.insert(b.end(),s.begin(),s.end());}
struct SynT{std::string name;uint32_t type;std::vector<int64_t> shape;std::vector<uint8_t> data;};

static std::vector<uint8_t> buildGGUF(const std::vector<SynT>& ts, uint64_t alignment, int extraMeta, uint64_t& dataStartOut){
    std::vector<uint8_t> b;
    putU32(b,0x46554747u); putU32(b,3); putU64(b,ts.size()); putU64(b,1+extraMeta);
    putStr(b,"general.alignment"); putU32(b,4); putU32(b,(uint32_t)alignment);
    for(int i=0;i<extraMeta;++i){ putStr(b,"extra.key"+std::to_string(i)); putU32(b,4); putU32(b,(uint32_t)i); }
    uint64_t rel=0; std::vector<uint64_t> rels; for(auto&t:ts){ rels.push_back(rel); rel+=t.data.size(); }
    for(size_t i=0;i<ts.size();++i){ putStr(b,ts[i].name); putU32(b,(uint32_t)ts[i].shape.size()); for(int64_t d:ts[i].shape)putU64(b,(uint64_t)d); putU32(b,ts[i].type); putU64(b,rels[i]); }
    uint64_t tableEnd=b.size(); uint64_t dataStart=alignUp(tableEnd,alignment); b.resize((size_t)dataStart,0);
    for(auto&t:ts)b.insert(b.end(),t.data.begin(),t.data.end());
    dataStartOut=dataStart; return b;
}
static std::vector<uint8_t> mkBF16(uint64_t n){ std::vector<uint8_t> d(n*2); for(uint64_t i=0;i<n;++i){ float v=(float)((int)(i%9)-4)*0.5f; uint32_t u; std::memcpy(&u,&v,4); uint16_t h=(uint16_t)(u>>16); d[i*2]=(uint8_t)h; d[i*2+1]=(uint8_t)(h>>8);} return d; }
static void wf(const std::string&p,const std::vector<uint8_t>&b){ std::ofstream o(p,std::ios::binary); o.write((char*)b.data(),(std::streamsize)b.size()); }

static std::vector<SynT> mainTensors(){
    std::vector<SynT> ts;
    { SynT t; t.name="blk.0.ffn_up.weight"; t.type=30; t.shape={512,1}; t.data=mkBF16(512); ts.push_back(t);}    
    { SynT t; t.name="blk.0.ffn_down.weight"; t.type=12; t.shape={512,1}; t.data.resize(288); for(int i=0;i<288;++i)t.data[i]=(uint8_t)(i*3+1); ts.push_back(t);}    
    { SynT t; t.name="blk.0.attn_norm.weight"; t.type=0; t.shape={512}; t.data.resize(2048); for(int i=0;i<2048;++i)t.data[i]=(uint8_t)(i*5+2); ts.push_back(t);}    
    { SynT t; t.name="blk.1.ffn_up.weight"; t.type=30; t.shape={512,1}; t.data=mkBF16(512); ts.push_back(t);}    
    return ts;
}

int main(){
    std::printf("== A04-01 size parity fixture ==\n");
    auto ts=mainTensors();
    struct Case{const char* name;QuantProfile prof;TransformOptions opts;uint64_t align;int meta;};
    std::vector<Case> cases;
    { Case c; c.name="balanced"; c.prof=QuantProfile::BALANCED; c.align=32; c.meta=0; cases.push_back(c);}    
    { Case c; c.name="ultra"; c.prof=QuantProfile::ULTRA; c.align=32; c.meta=0; cases.push_back(c);}    
    { Case c; c.name="mixed_override"; c.prof=QuantProfile::PRESERVE; c.align=32; c.meta=0;
      c.opts.typeOverrides["blk.0.ffn_up.weight"]=kTypeQ2_K; c.opts.typeOverrides["blk.1.ffn_up.weight"]=kTypeQ8_0;
      c.opts.typeOverrides["blk.0.ffn_down.weight"]=kTypeQ6_K; c.opts.authorizeRequant=true; cases.push_back(c);}    
    { Case c; c.name="meta_heavy"; c.prof=QuantProfile::BALANCED; c.align=32; c.meta=8; cases.push_back(c);}    
    { Case c; c.name="align64"; c.prof=QuantProfile::ULTRA; c.align=64; c.meta=0; cases.push_back(c);}    

    for(auto& c: cases){
        uint64_t ds=0; auto bytes=buildGGUF(ts,c.align,c.meta,ds);
        std::string src=std::string("sp_")+c.name+"_src.gguf", dst=std::string("sp_")+c.name+"_dst.gguf";
        wf(src,bytes);
        c.opts.overwrite=true;
        auto R=writeTransformed(src,dst,c.prof,c.opts);
        if(!R.success){ check(false,std::string(c.name)+"_write",R.error); continue; }
        std::error_code ec; uint64_t actual=(uint64_t)fs::file_size(dst,ec);
        char buf[128]; std::snprintf(buf,sizeof(buf),"pred=%llu actual=%llu",(unsigned long long)R.totalPhysicalBytes,(unsigned long long)actual);
        check(R.totalPhysicalBytes==actual&&actual==R.outputBytes,std::string(c.name)+"_size_parity",buf);
    }

    // Direct planLayout check: dstTypes all COPY_EXACT -> physical == source size.
    {
        std::vector<SrcTensor> st; uint64_t ds=0,al=0,pf=0; std::string err;
        std::vector<SynT> t2=mainTensors(); uint64_t sds=0; auto bb=buildGGUF(t2,32,0,sds); wf("sp_direct_src.gguf",bb);
        if(parseSource("sp_direct_src.gguf",st,ds,al,err,pf)){
            std::vector<uint32_t> dt(st.size()); for(size_t i=0;i<st.size();++i) dt[i]=st[i].type;
            auto L=planLayout(st,dt,ds,al);
            check(L.ok&&L.totalPhysicalBytes==bb.size(),"direct_layout_copy_exact_parity",
                  std::to_string(L.totalPhysicalBytes)+" vs "+std::to_string(bb.size()));
        } else check(false,"direct_parse",err);
    }
    // planLayout size mismatch rejected.
    {
        std::vector<SrcTensor> st; uint64_t ds=0,al=0,pf=0; std::string err;
        if(parseSource("sp_direct_src.gguf",st,ds,al,err,pf)){
            std::vector<uint32_t> dt(st.size()-1,0); auto L=planLayout(st,dt,ds,al);
            check(!L.ok,"layout_size_mismatch_rejected",L.error);
        }
    }

    std::printf("== A04 RESULT pass=%d fail=%d ==\n",g_pass,g_fail);
    std::printf(g_fail==0?"SIZE_PARITY_FIXTURE_PASS\n":"SIZE_PARITY_FIXTURE_FAIL\n");
    return g_fail==0?0:1;
}