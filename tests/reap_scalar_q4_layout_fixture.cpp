// Legacy five-argument scalar GEMV contract, not GGML Q4_0 or MASM block ABI.
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdio>
extern "C" void Dequant_Q4_0_AVX2(const uint8_t*,const float*,float*,size_t,size_t);
static void block(uint8_t* w,float scale,uint8_t packed){std::memcpy(w,&scale,4);std::memset(w+4,packed,16);}
static bool layout(){uint8_t w[20];block(w,1,0x97);float x[32]={},y=0;x[0]=1;x[1]=2;Dequant_Q4_0_AVX2(w,x,&y,1,32);return y==1;}
int main(){int failures=0;auto check=[&](const char* n,bool ok){std::printf("%s=%s\n",n,ok?"PASS":"FAIL");failures+=!ok;};check("layout",layout());return failures?1:0;}
