// reap_mxfp4_oracle.cpp — independent MXFP4 decode vs ggml reference (BNR-10).
// Reads one block of an MXFP4 tensor from disk, dequantizes with ggml's own
// type traits (the reference runtime path) and with an independent decoder,
// then reports per-element parity.
#include <ggml.h>
#include <gguf.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <vector>

static const float kFp4[16] = {0.0f,0.5f,1.0f,1.5f,2.0f,3.0f,4.0f,6.0f,
                               -0.0f,-0.5f,-1.0f,-1.5f,-2.0f,-3.0f,-4.0f,-6.0f};

int main(int argc, char** argv) {
    if (argc < 2) { std::fprintf(stderr, "usage: reap_mxfp4_oracle <model.gguf> [tensor]\n"); return 2; }
    const char* path = argv[1];
    const char* tname = (argc > 2) ? argv[2] : "blk.0.ffn_gate_exps.weight";

    ggml_context* gctx = nullptr;
    gguf_init_params gfp = { true, &gctx };
    gguf_context* gu = gguf_init_from_file(path, gfp);
    if (!gu) { std::printf("GGUF_INIT_FAIL\n"); return 1; }

    int64_t ti = gguf_find_tensor(gu, tname);
    if (ti < 0) { std::printf("TENSOR_NOT_FOUND %s\n", tname); return 1; }
    ggml_tensor* t = ggml_get_tensor(gctx, tname);
    const uint64_t toff = gguf_get_tensor_offset(gu, ti);
    const uint64_t dstart = gguf_get_data_offset(gu);
    const ggml_type_traits* tr = ggml_get_type_traits(t->type);
    const size_t bsz = (size_t)tr->type_size;
    const int64_t ne = tr->blck_size;

    std::printf("TENSOR %s type=%d(%s) blockBytes=%zu blockElems=%lld dataStart=%llu tensorOff=%llu\n",
        tname, (int)t->type, ggml_type_name(t->type), bsz, (long long)ne,
        (unsigned long long)dstart, (unsigned long long)toff);

    FILE* f = std::fopen(path, "rb");
    if (!f) { std::printf("OPEN_FAIL\n"); return 1; }
    std::vector<uint8_t> blk(bsz);
    if (_fseeki64(f, (__int64)(dstart + toff), SEEK_SET) != 0) { std::printf("SEEK_FAIL\n"); std::fclose(f); return 1; }
    if (std::fread(blk.data(), 1, bsz, f) != bsz) { std::printf("READ_FAIL\n"); std::fclose(f); return 1; }
    std::fclose(f);

    // Reference dequant (ggml path used by the runtime).
    std::vector<float> ref((size_t)ne);
    tr->to_float(blk.data(), ref.data(), ne);

    // Independent decode.
    if ((int)t->type != 39) { std::printf("NOT_MXFP4 (type %d)\n", (int)t->type); return 1; }
    const uint8_t e = blk[0];
    const double scale = std::ldexp(1.0, (int)e - 127);
    double maxAbs = 0.0, maxRel = 0.0;
    int mism = 0;
    const int64_t half = ne / 2;
    for (int64_t i = 0; i < ne; ++i) {
        int j = (int)(i % half);
        uint8_t b = blk[1 + j];
        int nib = (i < half) ? (b & 0x0F) : ((b >> 4) & 0x0F); // ggml: low nibbles [0..half), high [half..ne)
        float mine = (float)(kFp4[nib] * scale);
        float r = ref[(size_t)i];
        float d = std::fabs(mine - r);
        if (d > maxAbs) maxAbs = d;
        float rel = (std::fabs(r) > 1e-6f) ? d / std::fabs(r) : d;
        if (rel > maxRel) maxRel = rel;
        if (d > 1e-3f) mism++;
    }
    std::printf("BLOCK e=%u scale=%g\n", (unsigned)e, scale);
    std::printf("REF_FIRST8:"); for (int i = 0; i < 8; ++i) std::printf(" %.5f", ref[(size_t)i]); std::printf("\n");
    std::printf("MINE_FIRST8:"); for (int i = 0; i < 8; ++i) { int j=i; uint8_t b=blk[1+j]; int nib=(i<half)?(b&0xF):((b>>4)&0xF); std::printf(" %.5f", (float)(kFp4[nib]*scale)); } std::printf("\n");
    std::printf("PARITY maxAbs=%.6g maxRel=%.6g mismatches=%d / %lld -> %s\n",
        maxAbs, maxRel, mism, (long long)ne, (mism == 0) ? "PASS" : "FAIL");
    return (mism == 0) ? 0 : 1;
}