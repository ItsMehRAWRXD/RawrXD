// Test the file-local scalar routines directly; compile this TU alone.
#include "../src/deep2/asm_stubs.cpp"
#include <cstdio>
static const float oracle[16]={0,.5f,1,1.5f,2,3,4,6,-0.f,-.5f,-1,-1.5f,-2,-3,-4,-6};
static bool codes(){for(unsigned i=0;i<16;++i){float v=decodeE2M1(uint8_t(i));if(v!=oracle[i]||std::signbit(v)!=std::signbit(oracle[i]))return false;}return true;}
static bool packed(){uint8_t w[36]={};float scale=2;std::memcpy(w,&scale,4);for(unsigned i=0;i<8;++i)w[4+i]=uint8_t(2*i|((2*i+1)<<4));float y[16]={};Dequant_NVFP4_AVX2(w,nullptr,y,1,16);for(unsigned i=0;i<16;++i)if(y[i]!=2*oracle[i])return false;return true;}
static bool gemv(){uint8_t w[36]={};float scale=2;std::memcpy(w,&scale,4);for(unsigned i=0;i<8;++i)w[4+i]=uint8_t(2*i|((2*i+1)<<4));for(unsigned i=0;i<16;++i){float x[16]={},y=0;x[i]=1;NVFP4_GEMV_AVX2(w,nullptr,x,&y,1,16);if(y!=2*oracle[i])return false;}return true;}
static bool rows(){uint8_t w[72]={};float a=2,b=3;std::memcpy(w,&a,4);std::memcpy(w+36,&b,4);w[4]=0x21;w[40]=0x43;float x[2]={1,2},y[2]={};NVFP4_GEMV_AVX2(w,nullptr,x,y,2,2);return y[0]==5&&y[1]==16.5f;}
static bool blocks(){uint8_t w[72]={};float a=2,b=3;std::memcpy(w,&a,4);std::memcpy(w+36,&b,4);w[4]=1;w[40]=2;float x[65]={},y=0;x[0]=1;x[64]=2;NVFP4_GEMV_AVX2(w,nullptr,x,&y,1,65);return y==7;}
int main(){int failures=0;auto check=[&](const char* n,bool ok){std::printf("%s=%s\n",n,ok?"PASS":"FAIL");failures+=!ok;};check("codes",codes());check("packed",packed());check("gemv",gemv());check("rows",rows());check("blocks",blocks());return failures?1:0;}
