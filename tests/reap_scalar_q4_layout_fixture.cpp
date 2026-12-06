// Standalone scalar reference fixture; link with src/deep2/asm_stubs.cpp.
// Exit zero only when the computed result matches the independent expectation.
#include <cmath>
#include <cstdio>
#include <cstddef>
#include <cstdint>
extern "C" void Dequant_Q4_0_AVX2(const uint8_t*,const float*,float*,size_t,size_t);
// Diagnostic for standard GGML Q4_0 layout, padded to avoid overread by legacy 20-byte implementation.
static bool split(){uint8_t w[20]={0,0x3c};for(int i=0;i<16;++i)w[2+i]=uint8_t(i|((15-i)<<4));for(int i=0;i<32;++i){float x[32]={},y=0;x[i]=1;Dequant_Q4_0_AVX2(w,x,&y,1,32);if(y!=float(i<16?i-8:23-i))return false;}return true;}
static bool blocks(){uint8_t w[40]={};w[1]=0x3c;w[19]=0x40;for(int i=0;i<16;++i){w[2+i]=0x99;w[20+i]=0xaa;}float x[64]={},y=0;x[0]=1;x[32]=1;Dequant_Q4_0_AVX2(w,x,&y,1,64);return y==5;}
static bool rows(){uint8_t w[40]={};w[1]=0x3c;w[19]=0x40;for(int i=0;i<16;++i){w[2+i]=0x99;w[20+i]=0xaa;}float x[32]={},y[2]={};x[0]=1;Dequant_Q4_0_AVX2(w,x,y,2,32);return y[0]==1&&y[1]==4;}
static bool negative(){uint8_t w[20]={0,0xbc};w[2]=0x97;float x[32]={},y=0;x[0]=1;x[16]=2;Dequant_Q4_0_AVX2(w,x,&y,1,32);return y==-1;}
static bool subnormal(){uint8_t w[20]={1,0};w[2]=0x99;float x[32]={},y=0;x[0]=1;Dequant_Q4_0_AVX2(w,x,&y,1,32);return y==std::ldexp(1.f,-24);}
static bool zeroScale(){uint8_t w[20]={};for(int i=0;i<16;++i)w[2+i]=0xff;float x[32]={},y=1;x[0]=1;Dequant_Q4_0_AVX2(w,x,&y,1,32);return y==0;}
static bool weighted(){uint8_t w[20]={0,0x3c};float x[32]={};float expected=0,y=0;for(int i=0;i<16;++i){w[2+i]=uint8_t(i|((15-i)<<4));x[i]=float(i+1);x[i+16]=float(2*i+1);expected+=(i-8)*x[i]+(7-i)*x[i+16];}Dequant_Q4_0_AVX2(w,x,&y,1,32);return y==expected;}
static bool signedBlocks(){uint8_t w[40]={};w[1]=0x3c;w[19]=0xc0;for(int i=0;i<16;++i){w[2+i]=0x99;w[20+i]=0xaa;}float x[64]={},y=0;x[0]=1;x[32]=1;Dequant_Q4_0_AVX2(w,x,&y,1,64);return y==-3;}
static bool zeroInput(){uint8_t w[20]={0,0x3c};float x[32]={},y=123;Dequant_Q4_0_AVX2(w,x,&y,1,32);return y==0;}
static bool matrix(){uint8_t w[80]={};for(int b=0;b<4;++b){w[18*b+1]=0x3c;for(int i=0;i<16;++i)w[18*b+2+i]=uint8_t((9+b)*17);}float x[64]={},y[2]={};x[0]=1;x[32]=2;Dequant_Q4_0_AVX2(w,x,y,2,64);return y[0]==5&&y[1]==11;}
int main(){uint8_t w[20]={0,0x3c};for(int i=0;i<16;++i)w[2+i]=0x97;float x[32]={};x[0]=1;x[16]=2;float y=0;Dequant_Q4_0_AVX2(w,x,&y,1,32);int failures=0;auto check=[&](const char* name,bool ok){std::printf("%s=%s\n",name,ok?"PASS":"FAIL");failures+=!ok;};check("layout",std::abs(y-1.f)<1e-6);check("split",split());check("blocks",blocks());check("rows",rows());check("negative",negative());check("subnormal",subnormal());check("zero",zeroScale());check("weighted",weighted());check("signedBlocks",signedBlocks());check("zeroInput",zeroInput());check("matrix",matrix());return failures?1:0;}
