// Same-run RMSNorm oracle diff: all three dumps from ONE run/build.
#include <iostream>
#include <fstream>
#include <vector>
#include <span>
#include <cmath>
#include <cstdint>
#include <string>

static std::vector<float> rd(const std::string& p){
    std::ifstream f(p, std::ios::binary); std::vector<float> v;
    if(!f) return v; f.seekg(0,std::ios::end); size_t n=f.tellg()/4; f.seekg(0);
    v.resize(n); f.read(reinterpret_cast<char*>(v.data()), n*4); return v;
}
int main(int argc,char**argv){
    if(argc<2){std::cerr<<"usage: samediff <dir>\n";return 2;}
    std::string d=argv[1];
    auto in=rd(d+"/__gpu_rmsnorm_input.bin");
    auto w=rd(d+"/__gpu_attn_norm.bin");
    auto g=rd(d+"/__gpu_normed.bin");
    if(in.empty()||w.empty()||g.empty()){std::cerr<<"MISSING in="<<in.size()<<" w="<<w.size()<<" g="<<g.size()<<"\n";return 1;}
    size_t n=std::min({in.size(),w.size(),g.size()});
    double ss=0; for(size_t i=0;i<n;++i) ss+=(double)in[i]*in[i];
    const double inv=1.0/std::sqrt(ss/(double)n+1e-6);
    double maxAbs=0,ss2=0; size_t bad=0;
    for(size_t i=0;i<n;++i){ double r=(double)in[i]*inv*(double)w[i]; double d=std::abs(r-(double)g[i]); if(d>maxAbs)maxAbs=d; ss2+=d*d; if(r!=(double)g[i])bad++; }
    std::cout<<"SAME_RUN n="<<n<<" MAX_ABS="<<maxAbs<<" RMSE="<<std::sqrt(ss2/n)<<" DIFF_COUNT="<<bad<<" MATCH="<<(maxAbs<1e-3)<<"\n";
    std::cout<<"SAME_RUN_RMSNORM="<<(maxAbs<1e-3?"PARITY":"DIVERGENT")<<"\n";
    return 0;
}