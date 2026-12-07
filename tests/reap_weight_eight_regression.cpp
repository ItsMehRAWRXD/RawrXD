#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>

extern "C" int reap_weight_q4k_unpack_exact(const uint8_t*, uint8_t*);
extern "C" int reap_weight_q4k_reverse_exact(const uint8_t*, const uint8_t*, uint8_t*);
extern "C" int reap_weight_group_get_scale_min(const uint8_t*, uint32_t, uint8_t*, uint8_t*);
extern "C" const uint8_t* reap_weight_group_compute_address(const uint8_t*, uint32_t, uint32_t);
extern "C" int reap_weight_q4k_block_scalar(const uint8_t*, float*);
extern "C" int reap_weight_q4k_dot_scalar(const uint8_t*, const float*, float*);
extern "C" int reap_weight_q4k_gemv_scalar(const uint8_t*, const float*, uint32_t, uint32_t, float*);

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #expr); return 1; } } while (0)

int main() {
    std::array<uint8_t,144> block{}, recovered{};
    std::array<uint8_t,256> codes{};
    uint32_t state=0x12345678u;
    for (unsigned pass=0;pass<256;++pass) {
        for(auto& b:block) { state=state*1664525u+1013904223u; b=uint8_t(state>>24); }
        CHECK(reap_weight_q4k_unpack_exact(block.data(),codes.data()));
        CHECK(reap_weight_q4k_reverse_exact(block.data(),codes.data(),recovered.data()));
        CHECK(block==recovered);
        for(unsigned g=0;g<8;++g) {
            uint8_t s=255,m=255;
            CHECK(reap_weight_group_get_scale_min(block.data(),g,&s,&m));
            const auto* p=block.data()+4;
            unsigned es=g<4?p[g]&63:(p[g+4]&15)|((p[g-4]>>6)<<4);
            unsigned em=g<4?p[g+4]&63:(p[g+4]>>4)|((p[g]>>6)<<4);
            CHECK(s==es && m==em);
            CHECK(reap_weight_group_compute_address(block.data(),g,1)==block.data()+16+32*(g/2));
            for(unsigned j=0;j<32;++j)
                CHECK(codes[32*g+j]==((block[16+32*(g/2)+j]>>(4*(g%2)))&15));
        }
    }
    auto before=recovered;
    codes[255]=16;
    CHECK(!reap_weight_q4k_reverse_exact(block.data(),codes.data(),recovered.data()));
    CHECK(before==recovered);
    CHECK(!reap_weight_group_compute_address(block.data(),8,1));

    // Exact binary powers: d=1, dmin=0.5, arbitrary packed factors.
    block[0]=0; block[1]=0x3c; block[2]=0; block[3]=0x38;
    CHECK(reap_weight_q4k_unpack_exact(block.data(),codes.data()));
    std::array<float,256> weights{}, activation{};
    CHECK(reap_weight_q4k_block_scalar(block.data(),weights.data()));
    float expected=0;
    for(unsigned g=0;g<8;++g) {
        const auto* p=block.data()+4;
        unsigned s=g<4?p[g]&63:(p[g+4]&15)|((p[g-4]>>6)<<4);
        unsigned m=g<4?p[g+4]&63:(p[g+4]>>4)|((p[g]>>6)<<4);
        for(unsigned j=0;j<32;++j) {
            unsigned i=32*g+j;
            float w=float(s*codes[i])-0.5f*float(m);
            CHECK(weights[i]==w);
            activation[i]=float(int(i%7)-3)*0.25f;
            expected+=w*activation[i];
        }
    }
    float result=0;
    CHECK(reap_weight_q4k_dot_scalar(block.data(),activation.data(),&result));
    CHECK(result==expected);
    std::array<uint8_t,576> matrix{};
    std::array<float,512> vec{};
    std::array<float,2> out{};
    for(unsigned i=0;i<4;++i) std::memcpy(matrix.data()+144*i,block.data(),144);
    for(unsigned i=0;i<2;++i) std::memcpy(vec.data()+256*i,activation.data(),1024);
    CHECK(reap_weight_q4k_gemv_scalar(matrix.data(),vec.data(),2,2,out.data()));
    CHECK(out[0]==expected+expected && out[1]==out[0]);
    CHECK(!reap_weight_q4k_gemv_scalar(matrix.data(),vec.data(),0,2,out.data()));
    CHECK(!reap_weight_q4k_gemv_scalar(matrix.data(),vec.data(),UINT32_MAX,UINT32_MAX,out.data()));
    CHECK(!reap_weight_q4k_block_scalar(nullptr,weights.data()));
    CHECK(!reap_weight_q4k_dot_scalar(block.data(),nullptr,&result));
    std::puts("W+EIGHT roundtrip, metadata, block, dot and GEMV PASS");
    return 0;
}
