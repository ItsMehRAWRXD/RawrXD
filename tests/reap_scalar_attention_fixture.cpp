// Standalone scalar reference fixture; link with src/deep2/asm_stubs.cpp.
// Exit zero only when the computed result matches the independent expectation.
#include <cmath>
#include <cstddef>
#include <cstdint>
extern "C" void flash_attn_asm_avx2(const float*,const float*,const float*,float*,uint32_t,uint32_t,float);
int main(){float q[]={0,0},k[]={0,0},v[]={2,6},o[2]={};flash_attn_asm_avx2(q,k,v,o,2,1,1);return !(std::abs(o[0]-2)<1e-5 && std::abs(o[1]-4)<1e-5);}
