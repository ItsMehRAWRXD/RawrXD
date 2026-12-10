// Post-flush Q-GEMV oracle diff: Q[i] = sum_j Wq[i,j]*normed[j] vs GPU ArenaQ.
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
using namespace rawrxd::oracle;
static std::vector<float> rd(const std::string& p){ std::ifstream f(p,std::ios::binary); std::vector<float> v; if(!f)return v; f.seekg(0,std::ios::end); size_t n=f.tellg()/4; f.seekg(0); v.resize(n); f.read(reinterpret_cast<char*>(v.data()),n*4); return v; }
static std::vector<float> decodeRow(Deep2::GGMLType t,const uint8_t* b,size_t n){
    std::vector<float> y(n,0.0f);
    switch(t){
    case Deep2::GGMLType::GGML_TYPE_Q4_0: for(size_t i=0;i<n;++i){const uint8_t* p=b+(i/32)*18; float d=fromHalf(halfAt(p,0)); unsigned q=p[2+(i%16)]; int nib=(i<16)?(int(q&15)):(int(q>>4)); y[i]=d*(nib-8);} break;
    case Deep2::GGMLType::GGML_TYPE_F32: for(size_t i=0;i<n;++i){uint32_t u=uint32_t(b[i*4])|(uint32_t(b[i*4+1])<<8)|(uint32_t(b[i*4+2])<<16)|(uint32_t(b[i*4+3])<<24); y[i]=std::bit_cast<float>(u);} break;
    case Deep2::GGMLType::GGML_TYPE_F16: for(size_t i=0;i<n;++i) y[i]=fromHalf(halfAt(b,i*2)); break;
    case Deep2::GGMLType::GGML_TYPE_BF16: for(size_t i=0;i<n;++i) y[i]=fromBf16(halfAt(b,i*2)); break;
    case Deep2::GGMLType::GGML_TYPE_Q8_0: for(size_t i=0;i<n;++i){const uint8_t* p=b+(i/32)*34; y[i]=fromHalf(halfAt(p,0))*sbyte(p[2+i%32]);} break;
    case Deep2::GGMLType::GGML_TYPE_Q4_K: for(size_t i=0;i<n;i+=256){std::array<float,256> z; if(q4k(b+(i/256)*144,z)) std::copy(z.begin(),z.end(),y.begin()+i); else y.clear(); return y;} break;
    case Deep2::GGMLType::GGML_TYPE_Q2_K: for(size_t i=0;i<n;i+=256){std::array<float,256> z; if(q2k(b+(i/256)*84,z)) std::copy(z.begin(),z.end(),y.begin()+i); else y.clear(); return y;} break;
    case Deep2::GGMLType::GGML_TYPE_Q6_K: for(size_t i=0;i<n;i+=256){std::array<float,256> z; if(q6k(b+(i/256)*210,z)) std::copy(z.begin(),z.end(),y.begin()+i); else y.clear(); return y;} break;
    default: y.clear(); break;
    }
    return y;
}
int main(int argc,char**argv){
    if(argc<3){std::cerr<<"usage: qdiff <model.gguf> <dir>\n";return 2;}
    Deep2::GGUFLoader l; if(!l.load(argv[1],false)){std::cerr<<"LOAD_FAIL\n";return 1;}
    const Deep2::GGUFTensor* t=l.getTensor("blk.0.attn_q.weight");
    if(!t){std::cerr<<"NO_WQ\n";return 1;}
    auto normed=rd(std::string(argv[2])+"/__gpu_normed.bin");
    auto gpuQ=rd(std::string(argv[2])+"/__gpu_q.bin");
    if(normed.empty()||gpuQ.empty()){std::cerr<<"MISSING normed="<<normed.size()<<" q="<<gpuQ.size()<<"\n";return 1;}
    const size_t H=normed.size();
    const size_t rows=t->shape.size()>1?(size_t)t->shape[1]:0;
    const size_t rowStride=rows?t->sizeBytes/rows:0;
    if(rows==0||gpuQ.size()<rows){std::cerr<<"BAD_GEOM rows="<<rows<<"\n";return 1;}
    double maxAbs=0,ss=0,qss=0; size_t bad=0; bool finite=true;
    for(size_t i=0;i<rows;++i){
        auto w=decodeRow(t->type,t->data+i*rowStride,H);
        if(w.size()!=H){finite=false;break;}
        double acc=0; for(size_t j=0;j<H;++j) acc+=(double)w[j]*(double)normed[j];
        double d=std::abs(acc-(double)gpuQ[i]); if(d>maxAbs)maxAbs=d; ss+=d*d; qss+=acc*acc; if(acc!=(double)gpuQ[i])bad++;
    }
    double rmsQ=rows?std::sqrt(qss/rows):0; double rel=rmsQ>0?maxAbs/rmsQ:0;
    std::cout<<"WQ_TYPE="<<(int)t->type<<" rows="<<rows<<" H="<<H<<" FINITE="<<finite<<" MAX_ABS="<<maxAbs<<" RMSE="<<(rows?std::sqrt(ss/rows):0)<<" RMS_Q="<<rmsQ<<" REL_ERR="<<rel<<" DIFF="<<bad<<"\n";
    std::cout<<"QGEMV="<<(finite&&maxAbs<1e-2?"PARITY":"DIVERGENT")<<"\n";
    return 0;
}