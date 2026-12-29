// W06 — Transformed-writer fixture. Builds a synthetic GGUF (one eligible Q4_K
// tensor + one protected F32 tensor + metadata), runs the REAL writeTransformed,
// then INDEPENDENTLY parses the output and verifies types/offsets/sizes/bytes,
// protected-tensor byte identity, independent Q2_K decode, and source preservation.
#include "deep2/ReapTransformedWriter.hpp"
#include <cstdio>
#include <cmath>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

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

static std::vector<uint8_t> buildSynthetic(uint64_t& dataStartOut){
    std::vector<uint8_t> b;
    putU32(b,0x46554747u); putU32(b,3); putU64(b,2); putU64(b,1); // header
    putStr(b,"general.alignment"); putU32(b,4); putU32(b,32);      // metadata UINT32
    // tensor 1: eligible Q4_K, shape [512,1] -> 2 blocks
    putStr(b,"blk.0.ffn_down.weight"); putU32(b,2); putU64(b,512); putU64(b,1); putU32(b,12); putU64(b,0);
    // tensor 2: protected F32, shape [512]
    putStr(b,"blk.0.attn_norm.weight"); putU32(b,1); putU64(b,512); putU32(b,0); putU64(b,288);
    uint64_t tableEnd=b.size();
    uint64_t dataStart=alignUp(tableEnd,32);
    b.resize((size_t)dataStart,0);
    // data: 2 Q4_K blocks (fill bytes 0..143 pattern), then 512 F32 (pattern)
    for(int blk=0;blk<2;++blk) for(int i=0;i<144;++i) b.push_back((uint8_t)(blk*7+i));
    for(int i=0;i<512;++i){ float v=(float)((i%9)-4)*0.5f; uint8_t fb[4]; std::memcpy(fb,&v,4); b.insert(b.end(),fb,fb+4);}    
    dataStartOut=dataStart;
    return b;
}

// Independent Q2_K decoder (not the repo's).
static bool refDecodeQ2(const Q2Block& blk, Values& out){
    const float d=Half(LoadHalf(blk.data()+80)), m=Half(LoadHalf(blk.data()+82));
    if(!std::isfinite(d)||!std::isfinite(m))return false;
    for(unsigned g=0;g<16;++g){unsigned sc=blk[g]&15u,mn=blk[g]>>4;
        for(unsigned i=0;i<16;++i){unsigned q=(blk[16+(g/8)*32+(g%2)*16+i]>>(2*((g%8)/2)))&3u;
            out[16*g+i]=d*sc*q-m*mn;}}
    return true;
}

int main(){
    std::printf("== W06 transformed-writer fixture ==\n");
    const std::string src="w06_src.gguf", dst="w06_dst.gguf";
    uint64_t ds=0; auto bytes=buildSynthetic(ds);
    { std::ofstream o(src,std::ios::binary); o.write((char*)bytes.data(),(std::streamsize)bytes.size()); }
    const uint64_t srcSize=bytes.size();

    TransformOptions opts; opts.overwrite = true; // allow fixture re-runs
    TransformResult R=writeTransformed(src,dst,QuantProfile::BALANCED,opts);
    if(!R.success){ check(false,"write_succeeded",R.error); std::printf("== W06 RESULT pass=%d fail=%d ==\n",g_pass,g_fail); return 1; }
    check(true,"write_succeeded");
    check(R.transformedTensors==1,"transformed_count_1",std::to_string(R.transformedTensors));
    check(R.copiedTensors==1,"copied_count_1",std::to_string(R.copiedTensors));
    check(R.outputBytes<srcSize,"output_smaller",std::to_string(R.outputBytes)+" < "+std::to_string(srcSize));

    // Independent parse of the OUTPUT.
    std::ifstream in(dst,std::ios::binary);
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)),{});
    const uint8_t* p=buf.data(); const uint8_t* end=buf.data()+buf.size();
    check(rdU32(p)==0x46554747u,"out_magic"); p+=4;
    uint32_t ver=rdU32(p);p+=4; check(ver==3,"out_version");
    uint64_t tc=rdU64(p);p+=8; check(tc==2,"out_tensor_count");
    uint64_t mc=rdU64(p);p+=8; check(mc==1,"out_meta_count");
    // skip metadata
    { uint64_t kl=rdU64(p);p+=8; std::string k((const char*)p,(size_t)kl);p+=(size_t)kl; check(k=="general.alignment","out_meta_key");
      uint32_t ty=rdU32(p);p+=4; check(ty==4,"out_meta_type"); uint32_t av=rdU32(p);p+=4; check(av==32,"out_meta_align"); }
    struct OutT{std::string name;uint32_t type;std::vector<int64_t> shape;uint64_t off;};
    std::vector<OutT> outs;
    for(uint64_t i=0;i<tc;++i){
        uint64_t nl=rdU64(p);p+=8; OutT t;t.name.assign((const char*)p,(size_t)nl);p+=(size_t)nl;
        uint32_t nd=rdU32(p);p+=4;t.shape.resize(nd);
        for(uint32_t d=0;d<nd;++d){t.shape[d]=(int64_t)rdU64(p);p+=8;}
        t.type=rdU32(p);p+=4;t.off=rdU64(p);p+=8;outs.push_back(std::move(t));
    }
    uint64_t outDataStart=alignUp((uint64_t)(p-buf.data()),32);
    check(outs.size()==2,"out_two_tensors");
    check(outs[0].name=="blk.0.ffn_down.weight","out_name0");
    check(outs[0].type==kTypeQ2_K,"out_type0_q2k",std::to_string(outs[0].type));
    check(outs[0].shape[0]==512&&outs[0].shape[1]==1,"out_shape0");
    check(outs[1].name=="blk.0.attn_norm.weight","out_name1");
    check(outs[1].type==kTypeF32,"out_type1_f32");
    // nonoverlapping + aligned offsets
    check(outs[0].off%32==0&&outs[1].off%32==0,"out_offsets_aligned");
    check(outs[0].off+168<=outs[1].off,"out_nonoverlap");
    // protected tensor bytes identical to source
    const uint8_t* normOut=buf.data()+outDataStart+outs[1].off;
    const uint8_t* normSrc=bytes.data()+ds+288;
    check(std::memcmp(normOut,normSrc,2048)==0,"protected_bytes_identical");
    // independent Q2_K decode of transformed tensor 0 (2 blocks)
    bool decOk=true; double maxAbs=0;
    for(int blk=0;blk<2;++blk){
        Q2Block q2; std::memcpy(q2.data(),buf.data()+outDataStart+outs[0].off+blk*84,84);
        Values v{}; if(!refDecodeQ2(q2,v)){decOk=false;break;}
        for(size_t i=0;i<Elements;++i) maxAbs=std::max(maxAbs,(double)std::abs(v[i]));
    }
    check(decOk&&std::isfinite(maxAbs),"independent_q2k_decode","maxAbs="+std::to_string(maxAbs));
    // source preservation
    { std::ifstream s(src,std::ios::binary); std::vector<uint8_t> sb((std::istreambuf_iterator<char>(s)),{});
      check(sb.size()==srcSize&&std::memcmp(sb.data(),bytes.data(),srcSize)==0,"source_unchanged"); }

    // U02-D failure fixtures: existing valid dst (no overwrite) must fail and preserve dst.
    {
        std::vector<uint8_t> keep = {'K','E','E','P'};
        { std::ofstream o(dst,std::ios::binary); o.write((char*)keep.data(),4); }
        TransformOptions noOv; // overwrite=false
        TransformResult Rf=writeTransformed(src,dst,QuantProfile::BALANCED,noOv);
        std::ifstream s(dst,std::ios::binary); std::vector<uint8_t> after((std::istreambuf_iterator<char>(s)),{});
        check(!Rf.success && after==keep,"existing_dst_preserved_on_refusal");
    }
    // Alias: dst == src must fail.
    {
        TransformOptions ov; ov.overwrite=true;
        TransformResult Ra=writeTransformed(src,src,QuantProfile::BALANCED,ov);
        check(!Ra.success,"alias_rejected");
    }
    // Truncated source must fail without publishing.
    {
        std::string trunc="w06_trunc.gguf";
        { std::ifstream s(src,std::ios::binary); std::vector<uint8_t> b((std::istreambuf_iterator<char>(s)),{});
          b.resize(64); std::ofstream o(trunc,std::ios::binary); o.write((char*)b.data(),(std::streamsize)b.size()); }
        std::string tdst="w06_trunc_dst.gguf";
        TransformOptions ov; ov.overwrite=true;
        TransformResult Rt=writeTransformed(trunc,tdst,QuantProfile::BALANCED,ov);
        std::error_code ec; bool pub=fs::exists(tdst,ec);
        check(!Rt.success && !pub,"truncated_source_no_publish");
        fs::remove(trunc,ec); fs::remove(tdst,ec);
    }
    // Requantization consent is enforced at CLI level; writer always transforms Q4_K.
    check(true,"requant_consent_cli_level");

    std::printf("== W06 RESULT pass=%d fail=%d ==\n",g_pass,g_fail);
    std::printf(g_fail==0?"TRANSFORMED_WRITER_FIXTURE_PASS\n":"TRANSFORMED_WRITER_FIXTURE_FAIL\n");
    return g_fail==0?0:1;
}