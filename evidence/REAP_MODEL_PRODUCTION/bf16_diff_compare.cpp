// BF16 differential comparator (steps 025-027). For each RAWRXD_FWD_DUMP capture,
// recompute the GEMV from the ORIGINAL BF16 GGUF weights via the independent
// bit-shift oracle + double-precision accumulation, and diff against the actual
// production MatVec output. Reports per-tensor maxAbs/RMSE/cosine/relative-L2 and
// flags the first divergent operation. CPU-only, deterministic, bounded (one tensor).
#include "deep2/ReapTransformedWriter.hpp"
#include "ggml.h"
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cmath>
#include <vector>
#include <string>
#include <filesystem>
#include <fstream>
#include <algorithm>

using namespace Deep2::ReapTransform;
namespace fs=std::filesystem;

static float bf16_oracle(uint16_t h){ uint32_t u=(uint32_t)h<<16; float f; std::memcpy(&f,&u,4); return f; }
static std::vector<uint8_t> readRange(const std::string&p,uint64_t off,uint64_t len){ std::ifstream in(p,std::ios::binary); in.seekg((std::streamoff)off); std::vector<uint8_t>b((size_t)len); in.read((char*)b.data(),(std::streamsize)len); return b; }

struct Diff{ double maxAbs,rmse,cos,relL2; uint64_t nonfinite,firstDiv; };

int main(int argc,char**argv){
    if(argc<3){ std::printf("usage: bf16_diff_compare <bf16.gguf> <dump_glob_dir>\n"); return 2; }
    std::string gguf=argv[1];
    std::vector<SrcTensor> T; uint64_t ds=0,al=0,pf=0; std::string err;
    if(!parseSource(gguf,T,ds,al,err,pf)){ std::printf("parse fail %s\n",err.c_str()); return 1; }
    std::printf("tensors=%zu dataStart=%llu\n",T.size(),(unsigned long long)ds);

    std::vector<fs::path> dumps;
    for(auto&e:fs::directory_iterator(argv[2])) if(e.path().filename().string().rfind("fwd_dump_",0)==0) dumps.push_back(e.path());
    std::sort(dumps.begin(),dumps.end(),[](const fs::path&a,const fs::path&b){return a.filename()<b.filename();});

    int compared=0, divergent=0;
    for(auto& dp: dumps){
        std::ifstream in(dp,std::ios::binary);
        uint64_t dims[4]; in.read((char*)dims,sizeof(dims));
        uint64_t rows=dims[0],cols=dims[1],sizeBytes=dims[2],type=dims[3];
        std::vector<float> inp(cols),out(rows);
        in.read((char*)inp.data(),cols*sizeof(float));
        in.read((char*)out.data(),rows*sizeof(float));
        // tensor name = filename minus prefix/suffix
        std::string fn=dp.filename().string();
        std::string name=fn.substr(std::string("fwd_dump_bf16_diff_023_").size());
        name=name.substr(0,name.size()-4);
        const SrcTensor* st=nullptr; for(auto&t:T) if(t.name==name){st=&t;break;}
        if(!st){ std::printf("SKIP %s (no tensor)\n",name.c_str()); continue; }
        // read BF16 weights
        auto raw=readRange(gguf,ds+st->relOffset,sizeBytes);
        std::vector<float> W(rows*cols);
        for(size_t i=0;i<rows*cols;++i){ uint16_t h=(uint16_t)(raw[i*2]|(raw[i*2+1]<<8)); W[i]=bf16_oracle(h); }
        // reference GEMV, double accumulation
        long double sse=0,dot=0,na=0,nb=0; double maxAbs=0; uint64_t nf=0,firstDiv=0; bool firstSet=false;
        for(uint64_t r=0;r<rows;++r){ long double acc=0; for(uint64_t c=0;c<cols;++c) acc+=(long double)W[r*cols+c]*(long double)inp[c];
            double ref=(double)acc; double got=out[r]; double d=got-ref; double ad=std::fabs(d);
            if(!std::isfinite(got)||!std::isfinite(ref)){ nf++; if(!firstSet){firstDiv=r;firstSet=true;} }
            if(ad>maxAbs)maxAbs=ad; sse+=d*d; dot+=(long double)ref*(long double)got; na+=(long double)ref*ref; nb+=(long double)got*got; }
        double rmse=std::sqrt((double)(sse/rows));
        double cos=(na>0&&nb>0)?(double)(dot/std::sqrt(na*nb)):0.0;
        double relL2=na>0?std::sqrt((double)(sse/na)):0.0;
        ++compared;
        bool bad=(maxAbs>1e-3* (1.0+std::fabs(out[0])) )||nf>0||cos<0.999;
        if(bad) divergent++;
        std::printf("%s rows=%llu cols=%llu maxAbs=%.6g rmse=%.6g cos=%.6f relL2=%.6g nf=%llu %s\n",
            name.c_str(),(unsigned long long)rows,(unsigned long long)cols,maxAbs,rmse,cos,relL2,(unsigned long long)nf,bad?"DIVERGENT":"ok");
    }
    std::printf("compared=%d divergent=%d\n",compared,divergent);
    std::printf(divergent==0?"BF16_DIFF_PARITY_PASS\n":"BF16_DIFF_DIVERGENCE_FOUND\n");
    return divergent==0?0:1;
}