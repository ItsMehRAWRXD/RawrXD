#include <cstdint>
#include <cstdio>
extern "C" float ReapWeightEight(const uint8_t*, const float*, float, float, unsigned, float);
extern "C" uint32_t ReapWeightScaleMin(const uint8_t*, unsigned);
int main() {
    for (unsigned seed=0;seed<256;++seed) {
        uint8_t s[12];
        for(unsigned i=0;i<12;++i) s[i]=static_cast<uint8_t>(seed+37*i);
        for(unsigned j=0;j<8;++j) {
            unsigned d=j<4 ? s[j]&63 : (s[j+4]&15)|((s[j-4]>>6)<<4);
            unsigned m=j<4 ? s[j+4]&63 : (s[j+4]>>4)|((s[j]>>6)<<4);
            if(ReapWeightScaleMin(s,j)!=(d|(m<<8))) return 2;
        }
        if(ReapWeightScaleMin(s,8)!=UINT32_MAX) return 3;
    }
    uint8_t packed[8];
    float act[8];
    for (unsigned seed=0; seed<256; ++seed) {
        for (unsigned i=0;i<8;++i) {
            packed[i]=static_cast<uint8_t>(seed+31*i);
            act[i]=float(int(i)-4)*0.25f;
        }
        for (unsigned high=0;high<2;++high) {
            float expected=0.5f;
            for(unsigned i=0;i<8;++i)
                expected+=(float((packed[i]>>(high*4))&15)*0.125f-0.25f)*act[i];
            if(ReapWeightEight(packed,act,0.125f,0.25f,high,0.5f)!=expected) return 1;
        }
    }
    std::puts("REAP_WEIGHT_EIGHT=PASS");
    return 0;
}
