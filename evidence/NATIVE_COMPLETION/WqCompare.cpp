// PC149-PC152: compare device wq buffer vs GGUF blk.0.attn_q.weight bytes.
#include "deep2/GGUFLoader.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <span>
#include <cstring>
#include <cstdint>
static std::vector<uint8_t> rd(const std::string& p){ std::ifstream f(p,std::ios::binary); std::vector<uint8_t> v; if(!f)return v; f.seekg(0,std::ios::end); size_t n=f.tellg(); f.seekg(0); v.resize(n); f.read(reinterpret_cast<char*>(v.data()),n); return v; }
int main(int argc,char**argv){
    if(argc<3){std::cerr<<"usage: wqcmp <model.gguf> <dump.bin>\n";return 2;}
    Deep2::GGUFLoader l; if(!l.load(argv[1],false)){std::cerr<<"LOAD_FAIL\n";return 1;}
    const Deep2::GGUFTensor* t=l.getTensor("blk.0.attn_q.weight");
    if(!t){std::cerr<<"NO_TENSOR\n";return 1;}
    auto dev=rd(argv[2]);
    if(dev.empty()){std::cerr<<"NO_DUMP\n";return 1;}
    size_t n=std::min(dev.size(),t->sizeBytes);
    size_t diff=0; for(size_t i=0;i<n;++i) if(dev[i]!=reinterpret_cast<const uint8_t*>(t->data)[i]) diff++;
    std::cout<<"GGUF_BYTES="<<t->sizeBytes<<" DEVICE_BYTES="<<dev.size()<<" COMPARED="<<n<<" DIFF="<<diff<<" MATCH="<<(diff==0&&n==t->sizeBytes)<<"\n";
    return 0;
}