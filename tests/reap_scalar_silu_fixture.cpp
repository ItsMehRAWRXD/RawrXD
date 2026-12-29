// Standalone scalar reference fixture; link with src/deep2/asm_stubs.cpp.
// Exit zero only when the computed result matches the independent expectation.
#include <cmath>
#include <cstddef>
#include <cstdint>
extern "C" void silu_activation_avx512(const float*,float*,size_t);
int main(){float x[]={-10,-1,0,1,10},y[5]={};silu_activation_avx512(x,y,5);for(int i=0;i<5;++i)if(!(std::abs(y[i]-double(x[i])/(1+std::exp(-double(x[i]))))<1e-6))return 1;return 0;}
