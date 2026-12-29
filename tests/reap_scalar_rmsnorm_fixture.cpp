// Standalone scalar reference fixture; link with src/deep2/asm_stubs.cpp.
// Exit zero only when the computed result matches the independent expectation.
#include <cmath>
#include <cstddef>
#include <cstdint>
extern "C" void Deep2_RMSNorm_AVX2(const float*,float*,size_t,float);
int main(){float x[]={3,4},y[2]={}; Deep2_RMSNorm_AVX2(x,y,2,0); double d=std::sqrt(12.5); return !(std::abs(y[0]-3/d)<1e-6 && std::abs(y[1]-4/d)<1e-6);}
