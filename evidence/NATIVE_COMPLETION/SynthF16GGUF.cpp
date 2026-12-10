// PC92: deterministic synthetic F16 GGUF generator (canonical format).
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <filesystem>
#include <cmath>
#include <iostream>
namespace fs = std::filesystem;
static void wr32(std::vector<uint8_t>& b, uint32_t v){ for(int i=0;i<4;++i) b.push_back(uint8_t(v>>(8*i))); }
static void wr64(std::vector<uint8_t>& b, uint64_t v){ for(int i=0;i<8;++i) b.push_back(uint8_t(v>>(8*i))); }
static void str(std::vector<uint8_t>& b, const std::string& s){ wr32(b,(uint32_t)s.size()); for(char c:s) b.push_back(uint8_t(c)); }
static uint16_t f2h(float f){
    uint32_t u; std::memcpy(&u,&f,4);
    uint32_t sign=(u>>16)&0x8000u, e=(u>>23)&255u, m=u&0x7FFFFFu;
    if(e==255) return uint16_t(sign|(m?0x7E00u:0x7C00u));
    int he=(int)e-127+15;
    if(he>=31) return uint16_t(sign|0x7C00u);
    if(he<=0){ if(he<-10) return uint16_t(sign); uint32_t mm=m|0x800000u; unsigned sh=unsigned(14-he); uint32_t r=mm>>sh; uint32_t rem=mm&((1u<<sh)-1u); if(rem>(1u<<(sh-1))||(rem==(1u<<(sh-1))&&(r&1u))) ++r; return uint16_t(sign|r); }
    uint32_t r=m>>13; uint32_t rem=m&0x1FFFu; if(rem>0x1000u||(rem==0x1000u&&(r&1u))) ++r; if(r==0x400u){ r=0; if(++he>=31) return uint16_t(sign|0x7C00u); }
    return uint16_t(sign|(unsigned(he)<<10)|r);
}
static uint16_t bf16(float f){ uint32_t u; std::memcpy(&u,&f,4); return uint16_t(u>>16); }
int main(int argc,char**argv){
    std::string out = argc>1?argv[1]:"synth_f16.gguf";
    std::string mode = argc>2?argv[2]:"f16";
    const uint32_t N = 256;
    std::vector<uint8_t> b;
    wr32(b,0x46554747u); wr32(b,3u); wr64(b,1u); wr64(b,1u);
    str(b,"general.alignment"); wr32(b,4u); wr32(b,64u);
    str(b,"blk.0.ffn_up.weight"); wr32(b,1u); wr64(b,N); wr32(b, mode=="bf16"?3u:1u); wr64(b,0);
    while(b.size()%64u) b.push_back(0);
    for(uint32_t i=0;i<N;++i){ float v=(float((int)i)-128)/128.0f; uint16_t h=mode=="bf16"?bf16(v):f2h(v); b.push_back(uint8_t(h&255)); b.push_back(uint8_t(h>>8)); }
    std::ofstream f(out,std::ios::binary); f.write(reinterpret_cast<const char*>(b.data()), b.size());
    std::cout<<"WROTE "<<out<<" bytes="<<b.size()<<" mode="<<mode<<"\n";
    return 0;
}