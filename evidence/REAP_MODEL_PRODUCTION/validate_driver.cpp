// U03-A — per-tensor validation of a physically quantized GGUF vs its source.
// Parses both with ReapTransform::parseSource (independent of GGUFLoader), then:
//  - copied tensors (same type): require byte-exact equality (memcmp).
//  - transformed Q4_K->Q2_K: independently decode both, compute MAE/RMSE/NRMSE/
//    maxAbs/cosine/nonfinite over all blocks.
#include "deep2/ReapTransformedWriter.hpp"
#include "deep2/ReapQ4KToQ2K.hpp"
#include <cstdio>
#include <cmath>
#include <cstring>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>

using namespace Deep2::ReapTransform;
using namespace Deep2::ReapQuant;

static std::vector<uint8_t> readRange(const std::string& path, uint64_t off, uint64_t len){
    std::ifstream in(path,std::ios::binary); in.seekg((std::streamoff)off);
    std::vector<uint8_t> b((size_t)len); in.read((char*)b.data(),(std::streamsize)len);
    return b;
}

int main(int argc,char**argv){
    if(argc<3){ std::printf("usage: validate_driver <src.gguf> <dst.gguf>\n"); return 2; }
    std::vector<SrcTensor> S,D; uint64_t sds=0,dsa=0,spf=0,ddf=0,daf=0; std::string e1,e2;
    if(!parseSource(argv[1],S,sds,dsa,e1,spf)){ std::printf("src parse fail: %s\n",e1.c_str()); return 1; }
    if(!parseSource(argv[2],D,ddf,daf,e2,ddf)){ std::printf("dst parse fail: %s\n",e2.c_str()); return 1; }
    std::unordered_map<std::string,const SrcTensor*> dm;
    for(const auto&t:D) dm[t.name]=&t;

    uint64_t copiedExact=0,copiedFail=0,transformed=0,unexpected=0,missing=0;
    double sumSq=0,sumAbs=0,sumSig=0,maxAbs=0,dot=0,normA=0,normB=0;
    uint64_t nonfinite=0,totalElems=0;

    for(const auto& st:S){
        auto it=dm.find(st.name); if(it==dm.end()){ missing++; continue; }
        const SrcTensor& dt=*it->second;
        if(st.type==dt.type){
            auto a=readRange(argv[1],sds+st.relOffset,st.sizeBytes);
            auto b=readRange(argv[2],ddf+dt.relOffset,dt.sizeBytes);
            if(a.size()==b.size() && std::memcmp(a.data(),b.data(),a.size())==0) copiedExact++;
            else copiedFail++;
        } else if(st.type==kTypeQ4_K && dt.type==kTypeQ2_K){
            transformed++;
            uint64_t blocks=st.sizeBytes/144;
            std::vector<uint8_t> sb((size_t)st.sizeBytes), db((size_t)dt.sizeBytes);
            sb=readRange(argv[1],sds+st.relOffset,st.sizeBytes);
            db=readRange(argv[2],ddf+dt.relOffset,dt.sizeBytes);
            for(uint64_t blk=0;blk<blocks;++blk){
                Q4Block q4; Q2Block q2; std::memcpy(q4.data(),sb.data()+blk*144,144); std::memcpy(q2.data(),db.data()+blk*84,84);
                Values before{},after{};
                if(!DecodeQ4(q4,before)||!DecodeQ2(q2,after)){ nonfinite++; continue; }
                for(size_t i=0;i<Elements;++i){
                    double x=before[i],y=after[i];
                    if(!std::isfinite(x)||!std::isfinite(y)){ nonfinite++; continue; }
                    double d=x-y; sumSq+=d*d; sumAbs+=std::abs(d); sumSig+=x*x;
                    maxAbs=std::max(maxAbs,std::abs(d)); dot+=x*y; normA+=x*x; normB+=y*y; totalElems++;
                }
            }
        } else unexpected++;
    }

    double n=totalElems? (double)totalElems:1.0;
    double mae=sumAbs/n, rmse=std::sqrt(sumSq/n);
    double meanSig=sumSig/n; double nrmse=meanSig>0? rmse/std::sqrt(meanSig):0.0;
    double cos=normA>0&&normB>0? dot/(std::sqrt(normA)*std::sqrt(normB)):0.0;

    std::printf("SRC_TENSORS=%llu DST_TENSORS=%llu\n",(unsigned long long)S.size(),(unsigned long long)D.size());
    std::printf("COPIED_EXACT=%llu COPIED_FAIL=%llu\n",(unsigned long long)copiedExact,(unsigned long long)copiedFail);
    std::printf("TRANSFORMED=%llu UNEXPECTED=%llu MISSING=%llu\n",(unsigned long long)transformed,(unsigned long long)unexpected,(unsigned long long)missing);
    std::printf("ELEMS=%llu NONFINITE=%llu\n",(unsigned long long)totalElems,(unsigned long long)nonfinite);
    std::printf("MAE=%.6g RMSE=%.6g NRMSE=%.6g MAXABS=%.6g COSINE=%.6f\n",mae,rmse,nrmse,maxAbs,cos);
    // Structural pass: all copied tensors byte-exact, all transformed decoded finite.
    // Cosine/NRMSE are REPORTED degradation metrics (semantic quality is U03-C), not a gate.
    bool ok = copiedFail==0 && missing==0 && unexpected==0 && transformed>0 && nonfinite==0;
    std::printf(ok?"U03A_STRUCTURAL_PASS\n":"U03A_STRUCTURAL_FAIL\n");
    return ok?0:1;
}