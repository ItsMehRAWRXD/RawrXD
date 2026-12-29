#include "../src/deep2/BoltPipeline.hpp"
#include <iostream>

int main() {
    using deep2::bolt::greedy;
    try {
        const float tie[] = {4.0f, 4.0f, 1.0f};
        const float unique[] = {-2.0f, 7.0f, 3.0f};
        if (greedy(tie) != 0 || greedy(unique) != 1) return 1;
        try { greedy(std::span<const float>{}); return 2; } catch (const deep2::bolt::Error&) {}
        const float bad[] = {1.0f, std::numeric_limits<float>::quiet_NaN()};
        try { greedy(bad); return 3; } catch (const deep2::bolt::Error&) {}
        uint32_t seed=0x13579BDFu; int differential=0;
        for (int trial=0; trial<10000; ++trial) {
            float v[17];
            for (float& x : v) {
                seed=1664525u*seed+1013904223u;
                x=static_cast<float>(static_cast<int32_t>(seed>>8))/8388608.0f;
            }
            uint32_t expected=0;
            for (uint32_t i=1;i<17;++i) if (v[i]>v[expected]) expected=i;
            if (greedy(v)!=expected) return 5;
            ++differential;
        }
        std::cout << "DEEP2_GREEDY_TIE=PASS\n"
                  << "DEEP2_GREEDY_UNIQUE=PASS\n"
                  << "DEEP2_GREEDY_EMPTY_REJECTION=PASS\n"
                  << "DEEP2_GREEDY_NONFINITE_REJECTION=PASS\n"
                  << "DET05_DIFFERENTIAL_CASES=10000\n"
                  << "DET05_DIFFERENTIAL=PASS\n"
                  << "DEEP2_GREEDY_PROCESS_EXIT=0\n";
        return 0;
    } catch (...) { return 4; }
}
