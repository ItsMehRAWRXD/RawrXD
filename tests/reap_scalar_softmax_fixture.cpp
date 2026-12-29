// Standalone scalar reference fixture; link with src/deep2/asm_stubs.cpp.
// Exit zero only when the computed result matches the independent expectation.
#include <cmath>
#include <cstddef>
#include <cstdint>
extern "C" void softmax_forward_avx2(const float*,float*,size_t);
int main(){float x[]={1000,1001,1002},y[3]={};softmax_forward_avx2(x,y,3);double s=1+std::exp(-1.0)+std::exp(-2.0);for(int i=0;i<3;++i)if(!(std::abs(y[i]-std::exp(double(i-2))/s)<1e-6))return 1;return 0;}
