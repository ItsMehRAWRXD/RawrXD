#include <cstdint>
#include <cstdio>
extern "C" float ReapWeightEight(const uint8_t*, const float*, float, float, unsigned, float);
extern "C" uint32_t ReapWeightScaleMin(const uint8_t*, unsigned);
extern "C" float ReapWeightBlock(const uint8_t*, const uint8_t*, const float*, const float*);
extern "C" float ReapWeightHalf(uint32_t);
extern "C" float ReapWeightRow(const uint8_t*, const float*, unsigned);
extern "C" void ReapWeightProjection(const uint8_t*, const float*, float*, unsigned, unsigned);
int main() {
    if(ReapWeightHalf(0x3c00)!=1.0f || ReapWeightHalf(1)!=0x1p-24f ||
       ReapWeightHalf(0xc000)!=-2.0f) return 5;
    uint8_t rows[2*22*144]={};
    float activation[5632], output[2]={};
    for(unsigned i=0;i<5632;++i) activation[i]=float(int(i%13)-6)*0.125f;
    for(unsigned j=0;j<44;++j) {
        auto* p=rows+j*144;
        p[1]=0x3c;
        p[3]=0x38;
        for(unsigned i=0;i<12;++i) p[4+i]=0x11;
        for(unsigned i=0;i<128;++i) p[16+i]=j<22?0x11:0x22;
    }
    float expected[2]={};
    for(unsigned r=0;r<2;++r) {
        for(unsigned k=0;k<22;++k) {
            const auto* p=rows+(r*22+k)*144;
            for(unsigned g=0;g<8;++g) {
                const auto* s=p+4;
                unsigned d=g<4?s[g]&63:(s[g+4]&15)|((s[g-4]>>6)<<4);
                unsigned m=g<4?s[g+4]&63:(s[g+4]>>4)|((s[g]>>6)<<4);
                for(unsigned i=0;i<32;++i) {
                    unsigned v=(p[16+(g/2)*32+i]>>((g%2)*4))&15;
                    expected[r]+=(float(v)*float(d)-0.5f*float(m))*activation[k*256+g*32+i];
                }
            }
        }
        if(ReapWeightRow(rows+r*22*144,activation,22)!=expected[r]) return 6;
    }
    ReapWeightProjection(rows,activation,output,22,2);
    if(output[0]!=expected[0] || output[1]!=expected[1]) return 7;

    for(unsigned seed=0;seed<256;++seed) {
        uint8_t s[12], p[128];
        float x[256], f[3]={0.125f,0.0625f,0.5f};
        for(unsigned i=0;i<12;++i) s[i]=static_cast<uint8_t>(seed+37*i);
        for(unsigned i=0;i<128;++i) p[i]=static_cast<uint8_t>(seed+31*i);
        for(unsigned i=0;i<256;++i) x[i]=float(int(i%17)-8)*0.125f;
        float expected=f[2];
        for(unsigned j=0;j<8;++j) {
            unsigned d=j<4 ? s[j]&63 : (s[j+4]&15)|((s[j-4]>>6)<<4);
            unsigned m=j<4 ? s[j+4]&63 : (s[j+4]>>4)|((s[j]>>6)<<4);
            for(unsigned i=0;i<32;++i)
                expected+=(float((p[(j/2)*32+i]>>((j%2)*4))&15)*(f[0]*d)-f[1]*m)*x[j*32+i];
        }
        if(ReapWeightBlock(s,p,x,f)!=expected) return 4;
    }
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
