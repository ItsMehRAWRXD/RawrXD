// R08-01/03/04 — candidate measurement registry + frontier + target-size optimizer.
// For each BF16 tensor, measure all supported candidate precisions (bounded sampling)
// via ReapGeneralEncoder::convert, then greedy-select per-tensor precision to minimize
// weighted distortion under a physical byte target.
#include <nlohmann/json.hpp>
#include "deep2/ReapTransformedWriter.hpp"
#include "deep2/ReapGeneralEncoder.hpp"
#include "deep2/ReapDensePlanner.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>
#include <unordered_map>

using namespace Deep2::ReapTransform;
using namespace Deep2::ReapQuant;

static std::vector<uint8_t> readRange(const std::string& p, uint64_t off, uint64_t len){
    std::ifstream in(p,std::ios::binary); in.seekg((std::streamoff)off);
    std::vector<uint8_t> b((size_t)len); in.read((char*)b.data(),(std::streamsize)len); return b;
}

struct Cand { uint32_t type; uint64_t bytes; double rmse, cosine, maxabs; uint64_t nonfinite; bool ok; };
struct TensorPlan { std::string name; std::string role; uint64_t nElems; std::vector<Cand> cands; int chosen; };

static const char* typeName(uint32_t t){ switch(t){case 0:return "F32";case 8:return "Q8_0";case 14:return "Q6_K";case 13:return "Q5_K";case 12:return "Q4_K";case 11:return "Q3_K";case 10:return "Q2_K";} return "?"; }

int main(int argc,char**argv){
    if(argc<3){ std::printf("usage: r08_measure <bf16.gguf> <targetBytes>\n"); return 2; }
    const uint64_t target = std::strtoull(argv[2],nullptr,10);
    std::vector<SrcTensor> T; uint64_t ds=0,al=0,pf=0; std::string err;
    if(!parseSource(argv[1],T,ds,al,err,pf)){ std::printf("parse fail %s\n",err.c_str()); return 1; }

    const uint32_t candTypes[] = {8,14,13,12,11,10}; // Q8_0,Q6_K,Q5_K,Q4_K,Q3_K,Q2_K
    std::vector<TensorPlan> plans;
    for(const auto& t:T){
        if(t.type!=30) continue; // BF16 only
        uint64_t nElems=1; for(int64_t d:t.shape) nElems*=(uint64_t)d;
        TensorPlan tp; tp.name=t.name; tp.role=TensorRoleName(classifyTensorRole(t.name)); tp.nElems=nElems;
        // bounded sample (<=1M elems, 256-aligned)
        uint64_t nSamp = nElems < (1u<<20) ? nElems : (1u<<20);
        nSamp = (nSamp/256)*256; if(nSamp==0) nSamp=256;
        uint64_t sampBytes = nSamp*2;
        auto raw = readRange(argv[1], ds+t.relOffset, sampBytes);
        // Decode BF16 sample to f32 reference for error metrics.
        std::vector<float> ref((size_t)nSamp);
        for(uint64_t i=0;i<nSamp;++i){ uint16_t b=(uint16_t)(raw[i*2]|(raw[i*2+1]<<8)); uint32_t u=(uint32_t)b<<16; float f; std::memcpy(&f,&u,4); ref[i]=f; }
        for(uint32_t ct : candTypes){
            Cand c; c.type=ct; c.ok=false;
            // actual full packed bytes
            size_t be=0,bb=0; typeGeometry(ct,be,bb);
            uint64_t fullBlocks = nElems/be;
            c.bytes = fullBlocks*bb;
            uint64_t cap = (nSamp/be)*bb + 64;
            std::vector<uint8_t> dst((size_t)cap);
            GeneralConvResult R = convert(30, raw.data(), sampBytes, ct, dst.data(), cap, nSamp, 0, ref.data());
            if(R.success){ c.ok=true; c.rmse=R.rmse; c.cosine=R.cosine; c.maxabs=R.maxAbsErr; c.nonfinite=R.nonfinite; }
            else { c.rmse=-1; }
            static bool dbgDone=false;
            if(!dbgDone && ct==10){ dbgDone=true; std::fprintf(stderr,"DBG conv success=%d rmse=%.6g err=%s nSamp=%llu raw0=%02x%02x\n",(int)R.success,R.rmse,R.error.c_str(),(unsigned long long)nSamp,raw.size()>1?raw[0]:0,raw.size()>1?raw[1]:0); }
            tp.cands.push_back(c);
        }
        // COPY_EXACT candidate (type 30, 0 error, full bytes)
        Cand ce; ce.type=30; ce.bytes=nElems*2; ce.rmse=0; ce.cosine=1; ce.maxabs=0; ce.nonfinite=0; ce.ok=true;
        tp.cands.push_back(ce);
        tp.chosen=-1;
        plans.push_back(std::move(tp));
    }
    std::printf("BF16_TENSORS=%llu TARGET_BYTES=%llu\n",(unsigned long long)plans.size(),(unsigned long long)target);

    // Greedy optimizer: start all at smallest (Q2_K=10), upgrade by best rmse-reduction per byte.
    auto findCand=[&](TensorPlan& tp,uint32_t type)->int{ for(size_t i=0;i<tp.cands.size();++i) if(tp.cands[i].type==type&&tp.cands[i].ok) return (int)i; return -1; };
    uint64_t total=0;
    for(auto& tp:plans){ int i=findCand(tp,10); if(i<0) i=findCand(tp,30); tp.chosen=i; total+=tp.cands[i].bytes; }
    const uint32_t order[] = {10,11,12,13,14,8,30}; // Q2_K->Q3_K->Q4_K->Q5_K->Q6_K->Q8_0->COPY
    bool improved=true;
    while(improved){
        improved=false;
        double bestGain=0; int bestT=-1, bestTo=-1;
        for(size_t ti=0; ti<plans.size(); ++ti){
            auto& tp=plans[ti];
            for(size_t oi=0; oi<sizeof(order)/sizeof(order[0]); ++oi){
                uint32_t nt=order[oi];
                int ni=findCand(tp,nt);
                if(ni<0||ni==tp.chosen) continue;
                uint64_t newTotal = total - tp.cands[tp.chosen].bytes + tp.cands[ni].bytes;
                if(newTotal>target) continue;
                double cur=tp.cands[tp.chosen].rmse, nw=tp.cands[ni].rmse;
                double gain = cur-nw; // rmse reduction
                if(gain>bestGain){ bestGain=gain; bestT=(int)ti; bestTo=ni; }
            }
        }
        if(bestT>=0 && bestGain>0){
            auto& tp=plans[bestT];
            total = total - tp.cands[tp.chosen].bytes + tp.cands[bestTo].bytes;
            tp.chosen=bestTo; improved=true;
        }
    }

    // Report
    std::unordered_map<std::string,int> dist;
    double wsum=0, werr=0;
    for(auto& tp:plans){ dist[typeName(tp.cands[tp.chosen].type)]++; double s=1.0; wsum+=s; werr+=s*tp.cands[tp.chosen].rmse; }
    std::printf("ADAPTIVE_PLANNED_BYTES=%llu (target %llu, %s)\n",(unsigned long long)total,(unsigned long long)target, total<=target?"FEASIBLE":"INFEASIBLE");
    std::printf("WEIGHTED_RMSE=%.6g\n", wsum?werr/wsum:0);
    std::printf("DIST:");
    for(auto&kv:dist) std::printf(" %s=%d",kv.first.c_str(),kv.second);
    std::printf("\n");
    // per-tensor chosen
    for(auto& tp:plans) std::printf("PLAN %s role=%s elems=%llu -> %s bytes=%llu rmse=%.4g\n",tp.name.c_str(),tp.role.c_str(),(unsigned long long)tp.nElems,typeName(tp.cands[tp.chosen].type),(unsigned long long)tp.cands[tp.chosen].bytes,tp.cands[tp.chosen].rmse);
    std::printf("R08_MEASURE_PASS\n");
    return 0;
}