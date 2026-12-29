// ST07-A — architecture equivalence: compare native BF16 GGUF tensors against the
// dequantized reference Q4_K GGUF (same original model, official llama.cpp layout).
// If Q/K/V match WITHOUT permutation (high cosine), no rotary permutation is needed.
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

static std::vector<uint8_t> readRange(const std::string& p, uint64_t off, uint64_t len){
    std::ifstream in(p,std::ios::binary); in.seekg((std::streamoff)off);
    std::vector<uint8_t> b((size_t)len); in.read((char*)b.data(),(std::streamsize)len); return b;
}
static float bf16ToF(uint16_t b){ uint32_t u=(uint32_t)b<<16; float f; std::memcpy(&f,&u,4); return f; }

int main(int argc,char**argv){
    if(argc<3){ std::printf("usage: verify_arch <bf16.gguf> <refQ4K.gguf>\n"); return 2; }
    std::vector<SrcTensor> B,Q; uint64_t bds=0,qds=0,bpf=0,qpf=0; std::string e1,e2;
    if(!parseSource(argv[1],B,bds,qds,e1,bpf)){ std::printf("bf16 parse fail %s\n",e1.c_str()); return 1; }
    if(!parseSource(argv[2],Q,qds,qpf,e2,qpf)){ std::printf("ref parse fail %s\n",e2.c_str()); return 1; }
    std::unordered_map<std::string,const SrcTensor*> qm;
    for(const auto&t:Q) qm[t.name]=&t;

    int checked=0, lowCos=0; double worstCos=1.0; std::string worstName;
    for(const auto& bt:B){
        auto it=qm.find(bt.name); if(it==qm.end()) continue;
        const SrcTensor& qt=*it->second;
        if(bt.type!=30 || qt.type!=12) continue; // compare BF16 vs Q4_K only
        auto bb=readRange(argv[1],bds+bt.relOffset,bt.sizeBytes);
        auto qb=readRange(argv[2],qds+qt.relOffset,qt.sizeBytes);
        uint64_t blocks=qt.sizeBytes/144;
        double dot=0,na=0,nb=0,sq=0,sig=0; bool finite=true;
        for(uint64_t blk=0;blk<blocks;++blk){
            Q4Block q4; std::memcpy(q4.data(),qb.data()+blk*144,144);
            Values before{}; if(!DecodeQ4(q4,before)){finite=false;break;}
            for(size_t i=0;i<Elements;++i){
                uint16_t raw=(uint16_t)(bb[(blk*256+i)*2] | (bb[(blk*256+i)*2+1]<<8));
                float y=bf16ToF(raw); double x=before[i];
                if(!std::isfinite(x)||!std::isfinite(y)){finite=false;break;}
                dot+=x*y; na+=x*x; nb+=y*y; double d=x-y; sq+=d*d; sig+=x*x;
            }
            if(!finite) break;
        }
        if(!finite) continue;
        double cos=na>0&&nb>0?dot/(std::sqrt(na)*std::sqrt(nb)):0.0;
        checked++;
        if(cos<worstCos){worstCos=cos;worstName=bt.name;}
        if(cos<0.99) lowCos++;
        if(bt.name.find("attn_q")!=std::string::npos||bt.name.find("attn_k")!=std::string::npos||
           bt.name.find("attn_v")!=std::string::npos||bt.name.find("token_embd")!=std::string::npos||
           bt.name.find("output.weight")!=std::string::npos)
            std::printf("CHECK %s cosine=%.6f\n",bt.name.c_str(),cos);
    }
    std::printf("COMPARED=%d LOW_COSINE(<0.99)=%d WORST=%.6f (%s)\n",checked,lowCos,worstCos,worstName.c_str());
    bool ok = checked>0 && lowCos==0;
    std::printf(ok?"ST07A_ARCH_EQUIVALENCE_PASS (no Q/K permutation needed)\n":"ST07A_ARCH_EQUIVALENCE_FAIL (possible layout mismatch)\n");
    return ok?0:1;
}