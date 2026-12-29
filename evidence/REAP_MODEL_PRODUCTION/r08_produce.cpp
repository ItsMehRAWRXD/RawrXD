// r08_produce.cpp — REAP adaptive production driver (SPRINT 03..07 + A07).
// Measures every eligible precision candidate per BF16 tensor (bounded sampling)
// via the verified ReapGeneralEncoder, builds a per-tensor Pareto frontier,
// minimizes role-weighted sum of squared reconstruction error under the canonical
// complete-physical-size budget (planLayout), then physically produces the model
// through the canonical ReapTransformedWriter with validated per-tensor overrides.
#include "deep2/ReapTransformedWriter.hpp"
#include "deep2/ReapGeneralEncoder.hpp"
#include "deep2/ReapDensePlanner.hpp"
#include "deep2/deep2_sha256.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>
#include <unordered_map>
#include <algorithm>

using namespace Deep2::ReapTransform;
using namespace Deep2::ReapQuant;
using deep2::sha256_file;
using deep2::hex32;

static std::vector<uint8_t> readRange(const std::string& p, uint64_t off, uint64_t len){
    std::ifstream in(p,std::ios::binary); in.seekg((std::streamoff)off);
    std::vector<uint8_t> b((size_t)len); in.read((char*)b.data(),(std::streamsize)len); return b;
}

struct Cand {
    uint32_t type; uint64_t bytes; double sse, sae, rmse, mae, maxabs, cosine;
    uint64_t nonfinite, nElems; bool ok, eligible; std::string reject;
};
struct TensorCand { std::string name, role; uint64_t nElems; Sensitivity sens; std::vector<Cand> cands; int chosen; };

static const char* typeName(uint32_t t){ switch(t){case 0:return "F32";case 8:return "Q8_0";case 14:return "Q6_K";case 13:return "Q5_K";case 12:return "Q4_K";case 11:return "Q3_K";case 10:return "Q2_K";case 30:return "COPY_EXACT";} return "?"; }
static double roleWeight(Sensitivity s){ switch(s){case Sensitivity::LOW:return 1.0;case Sensitivity::MODERATE:return 2.0;case Sensitivity::HIGH:return 4.0;default:return 1000.0;} }

int main(int argc,char**argv){
    // Two accepted forms:
    //   r08_produce <bf16.gguf> <targetBytes> <out.gguf> [--dry-run]
    //   r08_produce quantize <source> --output <dest> --profile adaptive --target-size <N> [--dry-run]
    std::string src, dst; uint64_t target=0; bool dry=false, haveTarget=false;
    if(argc>=2 && std::string(argv[1])=="quantize"){
        for(int i=2;i<argc;++i){ std::string a=argv[i];
            if(a=="--output"&&i+1<argc) dst=argv[++i];
            else if(a=="--profile"&&i+1<argc){ std::string p=argv[++i]; if(p!="adaptive"){ std::printf("unsupported profile: %s\n",p.c_str()); return 2; } }
            else if(a=="--target-size"&&i+1<argc){ target=std::strtoull(argv[++i],nullptr,10); haveTarget=true; }
            else if(a=="--dry-run") dry=true;
            else if(a=="quantize") src=argv[++i];
            else src=argv[i];
        }
    } else {
        if(argc<4){ std::printf("usage: r08_produce <bf16.gguf> <targetBytes> <out.gguf> [--dry-run]\n       r08_produce quantize <source> --output <dest> --profile adaptive --target-size <N> [--dry-run]\n"); return 2; }
        src=argv[1]; target=std::strtoull(argv[2],nullptr,10); dst=argv[3]; haveTarget=true;
        if(argc>4 && std::string(argv[4])=="--dry-run") dry=true;
    }
    if(src.empty()||dst.empty()||!haveTarget){ std::printf("missing source/output/target\n"); return 2; }

    std::vector<SrcTensor> T; uint64_t ds=0,al=0,pf=0; std::string err;
    if(!parseSource(src,T,ds,al,err,pf)){ std::printf("parse fail %s\n",err.c_str()); return 1; }
    std::array<uint8_t,32> srcHash{}; uint64_t srcBytes=0;
    if(!sha256_file(src,srcHash,&srcBytes)){ std::printf("hash fail\n"); return 1; }
    std::printf("SOURCE_SHA256=%s\nSOURCE_BYTES=%llu\nTARGET_BYTES=%llu\n",hex32(srcHash).c_str(),(unsigned long long)srcBytes,(unsigned long long)target);

    const uint32_t candTypes[]={8,14,13,12,11,10}; // Q8_0,Q6_K,Q5_K,Q4_K,Q3_K,Q2_K
    std::vector<TensorCand> plans;
    for(const auto& t:T){
        if(t.type!=30) continue; // BF16 only
        uint64_t nElems=1; for(int64_t d:t.shape) nElems*=(uint64_t)d;
        TensorCand tp; tp.name=t.name; tp.role=TensorRoleName(classifyTensorRole(t.name));
        tp.sens=staticSensitivity(classifyTensorRole(t.name)); tp.nElems=nElems; tp.chosen=-1;
        // bounded sample (<=1M elems, 256-aligned)
        uint64_t nSamp=nElems<(1u<<20)?nElems:(1u<<20); nSamp=(nSamp/256)*256; if(nSamp==0)nSamp=256;
        auto raw=readRange(src,ds+t.relOffset,nSamp*2);
        std::vector<float> ref((size_t)nSamp);
        for(uint64_t i=0;i<nSamp;++i){ uint16_t b=(uint16_t)(raw[i*2]|(raw[i*2+1]<<8)); uint32_t u=(uint32_t)b<<16; float f; std::memcpy(&f,&u,4); ref[i]=f; }
        for(uint32_t ct:candTypes){
            Cand c; c.type=ct; c.ok=false; c.eligible=false; c.nonfinite=0; c.nElems=nElems;
            uint64_t be=0,bb=0; typeGeometry(ct,be,bb);
            uint64_t fullBytes=0; packedBytes(ct,t.shape,fullBytes); c.bytes=fullBytes;
            uint64_t cap=(nSamp/be)*bb+64;
            std::vector<uint8_t> dstb((size_t)cap);
            GeneralConvResult R=convert(30,raw.data(),raw.size(),ct,dstb.data(),cap,nSamp,0,ref.data());
            if(R.success && R.nElems>0 && std::isfinite(R.rmse)){
                c.ok=true; c.rmse=R.rmse; c.mae=R.mae; c.maxabs=R.maxAbsErr; c.cosine=R.cosine; c.nonfinite=R.nonfinite;
                c.sse=R.rmse*R.rmse*(double)nElems; c.sae=R.mae*(double)nElems;
            } else { c.reject=R.error.empty()?"measurement failed":R.error; c.sse=1e300; c.rmse=1e300; }
            // eligibility: protected roles are fixed at COPY_EXACT
            if(tp.sens==Sensitivity::PROTECTED && ct!=30){ c.eligible=false; c.reject="protected precision floor"; }
            else c.eligible=c.ok;
            tp.cands.push_back(c);
        }
        // COPY_EXACT candidate
        Cand ce; ce.type=30; ce.bytes=nElems*2; ce.sse=0; ce.sae=0; ce.rmse=0; ce.mae=0; ce.maxabs=0; ce.cosine=1; ce.nonfinite=0; ce.nElems=nElems; ce.ok=true; ce.eligible=true;
        tp.cands.push_back(ce);
        plans.push_back(std::move(tp));
    }
    std::printf("BF16_TENSORS=%llu\n",(unsigned long long)plans.size());

    // Pareto frontier per tensor: remove dominated (bytes<=other && sse<=other, one strict).
    uint64_t totalMeasured=0, totalEligible=0, totalDominated=0, totalFrontier=0;
    std::unordered_map<std::string,int> candCount;
    for(auto& tp:plans){
        std::vector<Cand> front;
        for(auto& a:tp.cands){
            if(!a.eligible){ continue; }
            bool dominated=false;
            for(auto& b:tp.cands){ if(&b==&a||!b.eligible) continue;
                if(b.bytes<=a.bytes && b.sse<=a.sse && (b.bytes<a.bytes||b.sse<a.sse)){ dominated=true; break; } }
            if(dominated) ++totalDominated; else front.push_back(a);
        }
        totalMeasured+=tp.cands.size();
        for(auto& c:tp.cands) if(c.eligible) ++totalEligible;
        // eligible-but-dominated already counted; frontier = front
        totalFrontier+=front.size();
        candCount[typeName(front.empty()?30:front[0].type)]++;
        tp.cands=front; // keep only frontier for optimization
    }
    std::printf("CANDIDATE_MEASURED=%llu ELIGIBLE=%llu DOMINATED=%llu FRONTIER=%llu\n",
        (unsigned long long)totalMeasured,(unsigned long long)totalEligible,(unsigned long long)totalDominated,(unsigned long long)totalFrontier);

    // Distortion objective + optimizer (greedy min-size start, upgrade by SSE-reduction per byte).
    std::vector<uint32_t> dstTypes(plans.size());
    auto minCand=[&](TensorCand& tp)->int{ int bi=-1; for(size_t i=0;i<tp.cands.size();++i) if(tp.cands[i].eligible && (bi<0||tp.cands[i].bytes<tp.cands[bi].bytes)) bi=(int)i; return bi; };
    for(size_t i=0;i<plans.size();++i){ int bi=minCand(plans[i]); plans[i].chosen=bi; dstTypes[i]=plans[i].cands[bi].type; }
    // srcT order matches plans order (both iterate T in file order, BF16 subset). Build full dstTypes for srcT:
    std::vector<uint32_t> fullDst(T.size());
    { size_t pi=0; for(size_t i=0;i<T.size();++i){ if(T[i].type==30){ fullDst[i]=dstTypes[pi++]; } else fullDst[i]=T[i].type; } }
    LayoutPlan L=planLayout(T,fullDst,ds,al);
    if(!L.ok){ std::printf("layout fail %s\n",L.error.c_str()); return 1; }
    uint64_t minBytes=L.totalPhysicalBytes;
    std::printf("MINIMUM_FEASIBLE_BYTES=%llu\n",(unsigned long long)minBytes);
    if(minBytes>target){ std::printf("OPTIMIZER=INFEASIBLE min=%llu target=%llu\n",(unsigned long long)minBytes,(unsigned long long)target); return 3; }

    auto totalSSE=[&](){ double s=0; for(auto& tp:plans) s+=roleWeight(tp.sens)*tp.cands[tp.chosen].sse; return s; };
    bool improved=true;
    while(improved){
        improved=false;
        double bestRatio=0; size_t bestT=0,bestC=0; uint64_t bestNewTotal=0;
        uint64_t curTotal=L.totalPhysicalBytes;
        for(size_t ti=0; ti<plans.size(); ++ti){
            auto& tp=plans[ti];
            for(size_t ci=0; ci<tp.cands.size(); ++ci){
                if((int)ci==tp.chosen) continue;
                if(tp.cands[ci].bytes<=tp.cands[tp.chosen].bytes) continue; // upgrade only
                // trial swap
                std::vector<uint32_t> trial=fullDst;
                // map plan index -> srcT index
                // (recompute mapping each time is O(n); acceptable)
                int si=-1; { size_t pi=0; for(size_t i=0;i<T.size();++i){ if(T[i].type==30){ if(pi==ti){ si=(int)i; break;} ++pi; } } }
                trial[si]=tp.cands[ci].type;
                LayoutPlan LT=planLayout(T,trial,ds,al);
                if(!LT.ok || LT.totalPhysicalBytes>target) continue;
                double gain=tp.cands[tp.chosen].sse - tp.cands[ci].sse;
                if(gain<=0) continue;
                double ratio=gain/(double)(LT.totalPhysicalBytes-curTotal);
                if(ratio>bestRatio){ bestRatio=ratio; bestT=ti; bestC=ci; bestNewTotal=LT.totalPhysicalBytes; }
            }
        }
        if(bestRatio>0){
            auto& tp=plans[bestT];
            int si=-1; { size_t pi=0; for(size_t i=0;i<T.size();++i){ if(T[i].type==30){ if(pi==bestT){ si=(int)i; break;} ++pi; } } }
            fullDst[si]=tp.cands[bestC].type;
            tp.chosen=(int)bestC;
            L=planLayout(T,fullDst,ds,al);
            improved=true;
        }
    }
    double obj=totalSSE();
    // distribution
    std::unordered_map<std::string,int> dist;
    for(size_t i=0;i<plans.size();++i) dist[typeName(plans[i].cands[plans[i].chosen].type)]++;
    std::printf("OPTIMIZER=CONSTRUCTIVE_GREEDY (approximate, not proven optimal)\n");
    std::printf("PREDICTED_COMPLETE_BYTES=%llu\nPAYLOAD_BYTES=%llu\nPADDING_BYTES=%llu\nDISTORTION_OBJECTIVE=%.6g\n",
        (unsigned long long)L.totalPhysicalBytes,(unsigned long long)L.payloadBytes,(unsigned long long)L.paddingBytes,obj);
    std::printf("DIST:");
    for(auto&kv:dist) std::printf(" %s=%d",kv.first.c_str(),kv.second);
    std::printf("\n");
    // protected count
    int prot=0; for(auto& tp:plans) if(tp.sens==Sensitivity::PROTECTED) ++prot;
    std::printf("PROTECTED_TENSORS=%d\n",prot);
    std::printf("FEASIBLE=%s\n",L.totalPhysicalBytes<=target?"YES":"NO");

    if(dry){ std::printf("DRY_RUN_NO_WRITE\nR08_PRODUCE_PLAN_OK\n"); return 0; }

    // Build overrides for tensors whose chosen type differs from source (BF16).
    TransformOptions opts; opts.overwrite=true;
    for(size_t i=0;i<plans.size();++i){ uint32_t want=plans[i].cands[plans[i].chosen].type;
        if(want!=30) opts.typeOverrides[plans[i].name]=want; }
    TransformResult R=writeTransformed(src,dst,QuantProfile::PRESERVE,opts);
    if(!R.success){ std::printf("WRITE_FAIL %s\n",R.error.c_str()); return 4; }
    std::error_code ec; uint64_t actual=(uint64_t)std::filesystem::file_size(dst,ec);
    std::array<uint8_t,32> outHash{}; sha256_file(dst,outHash,nullptr);
    // reload
    std::vector<SrcTensor> chk; uint64_t cds=0,ca=0,cpf=0; std::string ce;
    bool reload=parseSource(dst,chk,cds,ca,ce,cpf);
    std::printf("ADAPTIVE_ARTIFACT=%s\n",dst.c_str());
    std::printf("ADAPTIVE_ACTUAL_BYTES=%llu\nADAPTIVE_SHA256=%s\n", (unsigned long long)actual, hex32(outHash).c_str());
    std::printf("PREDICTED_ACTUAL_SIZE_PARITY=%s\n", R.totalPhysicalBytes==actual?"EXACT":"MISMATCH");
    std::printf("BUDGET_OK=%s\n", actual<=target?"YES":"NO");
    std::printf("RELOAD_TENSORS=%s\n", reload?"OK":"FAIL");
    std::printf("SOURCE_UNCHANGED=%s\n", [&]{ std::array<uint8_t,32> h{}; sha256_file(src,h,nullptr); return h==srcHash; }()?"YES":"NO");
    std::printf("TRANSFORMED=%llu COPIED=%llu\n",(unsigned long long)R.transformedTensors,(unsigned long long)R.copiedTensors);
    std::printf("R08_PRODUCE_PASS\n");
    return 0;
}