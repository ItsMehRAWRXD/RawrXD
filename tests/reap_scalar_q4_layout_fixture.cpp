// Legacy five-argument scalar GEMV contract, not GGML Q4_0 or MASM block ABI.
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdio>
extern "C" void Dequant_Q4_0_AVX2(const uint8_t*,const float*,float*,size_t,size_t);
static void block(uint8_t* w,float scale,uint8_t packed){std::memcpy(w,&scale,4);std::memset(w+4,packed,16);}
static bool layout(){uint8_t w[20];block(w,1,0x97);float x[32]={},y=0;x[0]=1;x[1]=2;Dequant_Q4_0_AVX2(w,x,&y,1,32);return y==1;}
static bool positions(){uint8_t w[20];block(w,1,0);for(int i=0;i<16;++i)w[4+i]=uint8_t(i|((15-i)<<4));for(int i=0;i<32;++i){float x[32]={},y=0;x[i]=1;Dequant_Q4_0_AVX2(w,x,&y,1,32);if(y!=float(i%2?7-i/2:i/2-8))return false;}return true;}
static bool blocks(){uint8_t w[40];block(w,1,0x99);block(w+20,2,0xaa);float x[64]={},y=0;x[0]=1;x[32]=1;Dequant_Q4_0_AVX2(w,x,&y,1,64);return y==5;}
static bool rows(){uint8_t w[40];block(w,1,0x99);block(w+20,2,0xaa);float x[32]={},y[2]={};x[0]=1;Dequant_Q4_0_AVX2(w,x,y,2,32);return y[0]==1&&y[1]==4;}
static bool scales(){uint8_t w[40];block(w,-2,0x99);block(w+20,.25f,0xaa);float x[32]={},y[2]={};x[0]=1;Dequant_Q4_0_AVX2(w,x,y,2,32);return y[0]==-2&&y[1]==.5f;}
static bool boundary(){uint8_t w[21];block(w+1,1,0x99);float x[32]={},y=0;x[0]=1;Dequant_Q4_0_AVX2(w+1,x,&y,1,32);if(y!=1)return false;y=123;Dequant_Q4_0_AVX2(w+1,x,&y,1,31);return y==123;}
static bool weighted(){uint8_t w[20];block(w,.5f,0);float x[32],y=0,expected=0;for(int i=0;i<16;++i){w[4+i]=uint8_t(i|((15-i)<<4));x[2*i]=float(i+1);x[2*i+1]=float(i+2);expected+=.5f*((i-8)*x[2*i]+(7-i)*x[2*i+1]);}Dequant_Q4_0_AVX2(w,x,&y,1,32);return y==expected;}
static bool zeroScale(){uint8_t w[20];block(w,0,0xff);float x[32],y=123;for(auto& v:x)v=1;Dequant_Q4_0_AVX2(w,x,&y,1,32);return y==0;}
static bool matrix(){uint8_t w[80];for(int i=0;i<4;++i)block(w+20*i,1,uint8_t((9+i)*17));float x[64]={},y[2]={};x[0]=1;x[32]=2;Dequant_Q4_0_AVX2(w,x,y,2,64);return y[0]==5&&y[1]==11;}
static bool nullArgs(){uint8_t w[20];block(w,1,0x99);float x[32]={},y=123;Dequant_Q4_0_AVX2(nullptr,x,&y,1,32);Dequant_Q4_0_AVX2(w,nullptr,&y,1,32);Dequant_Q4_0_AVX2(w,x,nullptr,1,32);return y==123;}
static bool zeroDims(){uint8_t w[20];block(w,1,0x99);float x[32]={},y=123;Dequant_Q4_0_AVX2(w,x,&y,0,32);Dequant_Q4_0_AVX2(w,x,&y,1,0);return y==123;}
static bool overflow(){uint8_t w[20];block(w,1,0x99);float x[32]={},y=123;Dequant_Q4_0_AVX2(w,x,&y,SIZE_MAX,32);Dequant_Q4_0_AVX2(w,x,&y,1,SIZE_MAX-(SIZE_MAX%32));return y==123;}
int main(){int failures=0;auto check=[&](const char* n,bool ok){std::printf("%s=%s\n",n,ok?"PASS":"FAIL");failures+=!ok;};check("layout",layout());check("positions",positions());check("blocks",blocks());check("rows",rows());check("scales",scales());check("boundary",boundary());check("weighted",weighted());check("zeroScale",zeroScale());check("matrix",matrix());check("nullArgs",nullArgs());check("zeroDims",zeroDims());check("overflow",overflow());return failures?1:0;}
