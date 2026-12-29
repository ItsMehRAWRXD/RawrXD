#include "batch06_q4_0_reference.hpp"
#include <cstdio>
int main() {
    using namespace rawrxd::reap::batch06;
    std::array<uint8_t,18> block{};
    block[1]=0x3c;
    block.fill(0x99);
    block[0]=0; block[1]=0x3c;
    std::array<double,32> w{};
    if(!decode(block,w)) return 1;
    std::array<float,32> x{};
    x[0]=16777216.0f; x[1]=1.0f; x[2]=-16777216.0f;
    // Volatile store forces each addition to round to binary32.
    volatile float ordered=0;
    for(std::size_t i=0;i<x.size();++i)
        ordered=ordered+static_cast<float>(w[i])*x[i];
    double precise=0;
    if(!dot(block,x,precise)) return 2;
    if(ordered!=0.0f || precise!=1.0) return 3;
    std::puts("BATCH09_ORDERED_FP32_DISTINCTION_PASS");
    return 0;
}
