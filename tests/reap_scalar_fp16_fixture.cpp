// Standalone scalar reference fixture; link with src/deep2/asm_stubs.cpp.
// Exit zero only when the computed result matches the independent expectation.
#include <cmath>
#include <cstddef>
#include <cstdint>
extern "C" void Deep2_FP16_GEMV(const void*,const float*,float*,unsigned,unsigned);
int main(){const uint16_t h[]={0x0001,0x03ff,0x3c00,0xbc00,0x7c00,0xfc00,0x7e00};float x=1,y=0;const float e[]={std::ldexp(1.f,-24),std::ldexp(1023.f,-24),1,-1};for(unsigned i=0;i<7;++i){Deep2_FP16_GEMV(h+i,&x,&y,1,1);if(i<4){if(y!=e[i])return 1;}else if(i<6){if(!std::isinf(y)||std::signbit(y)!=(i==5))return 2;}else if(!std::isnan(y))return 3;}return 0;}
