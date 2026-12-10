// Compare GPU attnNormDevice dump vs GGUF blk.0.attn_norm.weight (both F32).
#include "deep2/GGUFLoader.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <span>
#include <cmath>
#include <cstring>
#include <cstdint>

static std::vector<float> readF(const std::string& p){
    std::ifstream f(p, std::ios::binary); std::vector<float> v;
    if(!f) return v; f.seekg(0,std::ios::end); size_t n=f.tellg()/4; f.seekg(0);
    v.resize(n); f.read(reinterpret_cast<char*>(v.data()), n*4); return v;
}
int main(int argc,char**argv){
    if(argc<3){std::cerr<<"usage: cmp <model.gguf> <dump.bin>\n";return 2;}
    Deep2::GGUFLoader l; if(!l.load(argv[1],false)){std::cerr<<"LOAD_FAIL\n";return 1;}
    const Deep2::GGUFTensor* t=l.getTensor("blk.0.attn_norm.weight");
    if(!t){std::cerr<<"NO_TENSOR\n";return 1;}
    auto gpu=readF(argv[2]);
    if(gpu.empty()){std::cerr<<"NO_DUMP\n";return 1;}
    size_t n=std::min(gpu.size(),(size_t)1152);
    // GGUF tensor is F32 (type 0) per earlier; read floats directly
    const float* w=reinterpret_cast<const float*>(t->data);
    double maxAbs=0,ss=0; size_t bad=0;
    for(size_t i=0;i<n;++i){ double d=std::abs((double)w[i]-(double)gpu[i]); if(d>maxAbs)maxAbs=d; ss+=d*d; if(w[i]!=gpu[i])bad++; }
    std::cout<<"GGUF_TYPE="<<(int)t->type<<" n="<<n<<" MAX_ABS="<<maxAbs<<" RMSE="<<std::sqrt(ss/n)<<" DIFF_COUNT="<<bad<<" MATCH="<<(maxAbs<1e-6)<<"\n";
    return 0;
}