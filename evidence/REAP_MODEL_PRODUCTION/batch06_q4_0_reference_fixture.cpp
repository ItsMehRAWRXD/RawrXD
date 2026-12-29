#include "batch06_q4_0_reference.hpp"
#include <cstdio>
int main() {
    using namespace rawrxd::reap::batch06;
    std::array<uint8_t,18> b{};
    b[1]=0x3c; // scale 1
    for(unsigned i=0;i<16;++i) b[i+2]=uint8_t(i | ((15-i)<<4));
    std::array<double,32> w{};
    if(!decode(b,w)) return 1;
    for(unsigned i=0;i<16;++i)
        if(w[i]!=int(i)-8 || w[i+16]!=7-int(i)) return 2;
    std::array<float,32> x{};
    x.fill(1);
    double sum=0;
    if(!dot(b,x,sum) || sum!=-16) return 3;
    if(decode(std::span<const uint8_t>(b).first(17),w)) return 4;
    b[1]=0x7c;
    if(decode(b,w)) return 5;
    if(half(1)!=std::ldexp(1.0,-24) || half(0xbc00)!=-1.0) return 6;
    std::puts("BATCH06_Q4_0_REFERENCE_PASS");
    return 0;
}
