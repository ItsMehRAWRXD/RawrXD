// Independent intermediate verification: recompute layer-0 RMSNorm (and Q) from
// the dumped BOS embedding + real GGUF weights via the scalar oracle; compare to
// the native GPU arena dumps. No production kernel reuse.
#include "deep2/GGUFLoader.hpp"
#include "NativeScalarOracle.hpp"

#include <iostream>
#include <fstream>
#include <vector>
#include <span>
#include <cmath>
#include <cstring>
#include <cstdint>
#include <string>
#include <limits>

using namespace rawrxd::oracle;

static std::vector<float> decodeRow(Deep2::GGMLType t, const uint8_t* b, size_t n){
    std::vector<float> y(n,0.0f);
    switch(t){
    case Deep2::GGMLType::GGML_TYPE_F32: for(size_t i=0;i<n;++i){uint32_t u=uint32_t(b[i*4])|(uint32_t(b[i*4+1])<<8)|(uint32_t(b[i*4+2])<<16)|(uint32_t(b[i*4+3])<<24); y[i]=std::bit_cast<float>(u);} break;
    case Deep2::GGMLType::GGML_TYPE_F16: for(size_t i=0;i<n;++i) y[i]=fromHalf(halfAt(b,i*2)); break;
    case Deep2::GGMLType::GGML_TYPE_BF16: for(size_t i=0;i<n;++i) y[i]=fromBf16(halfAt(b,i*2)); break;
    case Deep2::GGMLType::GGML_TYPE_Q8_0: for(size_t i=0;i<n;++i){const uint8_t* p=b+(i/32)*34; y[i]=fromHalf(halfAt(p,0))*sbyte(p[2+i%32]);} break;
    case Deep2::GGMLType::GGML_TYPE_Q4_K: for(size_t i=0;i<n;i+=256){std::array<float,256> t2; if(q4k(b+(i/256)*144,t2)) std::copy(t2.begin(),t2.end(),y.begin()+i); else y.clear(); return y;} break;
    case Deep2::GGMLType::GGML_TYPE_Q2_K: for(size_t i=0;i<n;i+=256){std::array<float,256> t2; if(q2k(b+(i/256)*84,t2)) std::copy(t2.begin(),t2.end(),y.begin()+i); else y.clear(); return y;} break;
    case Deep2::GGMLType::GGML_TYPE_Q6_K: for(size_t i=0;i<n;i+=256){std::array<float,256> t2; if(q6k(b+(i/256)*210,t2)) std::copy(t2.begin(),t2.end(),y.begin()+i); else y.clear(); return y;} break;
    default: y.clear(); break;
    }
    return y;
}
static std::vector<float> readFloats(const std::string& p){
    std::ifstream f(p, std::ios::binary); std::vector<float> v;
    if(!f) return v; f.seekg(0,std::ios::end); size_t n=f.tellg()/4; f.seekg(0);
    v.resize(n); f.read(reinterpret_cast<char*>(v.data()), n*4); return v;
}
static const Deep2::GGUFTensor* find(Deep2::GGUFLoader& l, const std::string& sub){
    for(auto& nm : l.listTensors()){ if(nm.find(sub)!=std::string::npos) return l.getTensor(nm); }
    return nullptr;
}
int main(int argc,char**argv){
    if(argc<3){std::cerr<<"usage: diff <model.gguf> <snapdir>\n";return 2;}
    Deep2::GGUFLoader l; if(!l.load(argv[1],false)){std::cerr<<"LOAD_FAIL\n";return 1;}
    std::string d=argv[2];
    auto embed=readFloats(d+"/__gpu_embed.bin");
    auto gpuNormed=readFloats(d+"/__gpu_normed.bin");
    auto gpuQ=readFloats(d+"/__gpu_q.bin");
    if(embed.empty()||gpuNormed.empty()){std::cerr<<"MISSING embed/normed\n";return 1;}
    const size_t H=embed.size();
    // find layer-0 attn_norm weight
    const Deep2::GGUFTensor* nw=nullptr;
    for(auto sub : {"attn_norm","input_layernorm","attention_norm","attn_norm.weight"}){ nw=find(l,sub); if(nw) break; }
    if(!nw){std::cerr<<"NO_ATTN_NORM_TENSOR\n"; l.listTensors(); return 1;}
    std::cout<<"ATTN_NORM="<<nw->name<<" type="<<(int)nw->type<<" H="<<H<<"\n";
    const size_t st=nw->sizeBytes/(nw->shape.size()>1?(size_t)nw->shape[1]:1);
    auto w=decodeRow(nw->type,nw->data,H);
    if(w.size()!=H){std::cerr<<"NORM_DECODE_FAIL\n";return 1;}
    double ss=0; for(float v:embed) ss+=(double)v*v;
    const double inv=1.0/std::sqrt(ss/(double)H+1e-6);
    double maxAbs=0,ss2=0; size_t ncmp=std::min(H,gpuNormed.size());
    for(size_t i=0;i<ncmp;++i){ double r=(double)embed[i]*inv*(double)w[i]; double dd=std::abs(r-(double)gpuNormed[i]); if(dd>maxAbs)maxAbs=dd; ss2+=dd*dd; }
    std::cout<<"RMSNORM_ORACLE vs GPU_Normed: MAX_ABS="<<maxAbs<<" RMSE="<<std::sqrt(ss2/ncmp)<<" MATCH="<<(maxAbs<1e-3)<<"\n";
    std::cout<<"INTERMEDIATE_DIFF="<<(maxAbs<1e-3?"NORM_PARITY":"NORM_DIVERGENT")<<"\n";
    return 0;
}
