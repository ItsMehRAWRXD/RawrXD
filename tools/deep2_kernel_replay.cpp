// ============================================================================
// deep2_kernel_replay.cpp — isolated operator replay for divergence analysis.
//
// Given a quantized weight tensor and captured inputs/outputs from the GPU and
// CPU execution paths, computes an INDEPENDENT reference (ggml dequantize +
// double-precision dot) and decomposes the observed error into:
//   (1) GPU same-input kernel error      ref(inputA) vs outA
//   (2) CPU same-input kernel error      ref(inputB) vs outB
//   (3) inherited-input contribution     ref(inputA) vs ref(inputB)
//   (4) end-to-end observed difference   outA vs outB
//
// This distinguishes a kernel defect from error inherited from upstream.
// Read-only: touches no inference state.
// ============================================================================
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cmath>
#include <string>
#include <vector>

#include "deep2/GGUFLoader.hpp"
#include "ggml.h"

namespace {

struct Diff {
    double cosine = 0.0, maxAbs = 0.0, rms = 0.0;
    size_t worst = 0;
    bool valid = false;
};

Diff compare(const std::vector<float>& a, const std::vector<float>& b) {
    Diff d;
    if (a.empty() || a.size() != b.size()) return d;
    double dot = 0, aa = 0, bb = 0, se = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        const double x = a[i], y = b[i];
        if (!std::isfinite(x) || !std::isfinite(y)) return d;
        const double e = std::fabs(x - y);
        if (e > d.maxAbs) { d.maxAbs = e; d.worst = i; }
        se += e * e; dot += x * y; aa += x * x; bb += y * y;
    }
    const double den = std::sqrt(aa * bb);
    d.cosine = den > 0 ? dot / den : 1.0;
    d.rms = std::sqrt(se / static_cast<double>(a.size()));
    d.valid = true;
    return d;
}

std::vector<float> readF32(const char* path, size_t expect) {
    std::vector<float> v;
    FILE* f = std::fopen(path, "rb");
    if (!f) return v;
    std::fseek(f, 0, SEEK_END);
    const long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (n <= 0 || (size_t)n != expect * 4) { std::fclose(f); return v; }
    v.resize(expect);
    if (std::fread(v.data(), 4, expect, f) != expect) v.clear();
    std::fclose(f);
    return v;
}

void report(const char* label, const Diff& d) {
    if (!d.valid) { std::printf("%-34s INVALID\n", label); return; }
    std::printf("%-34s cos=%.9f max_abs=%.9g rms=%.9g worst=%zu\n",
                label, d.cosine, d.maxAbs, d.rms, d.worst);
}

} // namespace

int main(int argc, char** argv) {
    std::string model, tensor, inA, inB, outA, outB;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--model" && i + 1 < argc) model = argv[++i];
        else if (a == "--tensor" && i + 1 < argc) tensor = argv[++i];
        else if (a == "--input-a" && i + 1 < argc) inA = argv[++i];
        else if (a == "--input-b" && i + 1 < argc) inB = argv[++i];
        else if (a == "--out-a" && i + 1 < argc) outA = argv[++i];
        else if (a == "--out-b" && i + 1 < argc) outB = argv[++i];
        else {
            std::fprintf(stderr,
                "usage: %s --model <gguf> --tensor <name>\n"
                "          --input-a <f32> --out-a <f32>   (GPU path)\n"
                "          --input-b <f32> --out-b <f32>   (CPU path)\n", argv[0]);
            return 2;
        }
    }
    if (model.empty() || tensor.empty()) { std::fprintf(stderr, "need --model/--tensor\n"); return 2; }

    Deep2::GGUFLoader ld;
    if (!ld.load(model)) { std::fprintf(stderr, "REPLAY_FAIL model load\n"); return 3; }
    const Deep2::GGUFTensor* t = ld.getTensor(tensor);
    if (!t || !t->data) { std::fprintf(stderr, "REPLAY_FAIL tensor missing\n"); return 3; }
    if (t->shape.size() != 2 || t->shape[0] <= 0 || t->shape[1] <= 0) {
        std::fprintf(stderr, "REPLAY_FAIL tensor not 2-D\n"); return 4;
    }
    const size_t cols = static_cast<size_t>(t->shape[0]);
    const size_t rows = static_cast<size_t>(t->shape[1]);
    const int typeId = static_cast<int>(t->type);
    const ggml_type_traits* tr = ggml_get_type_traits(static_cast<ggml_type>(typeId));
    if (!tr || !tr->to_float) { std::fprintf(stderr, "REPLAY_FAIL no type traits\n"); return 4; }

    const size_t block = static_cast<size_t>(tr->blck_size ? tr->blck_size : 1);
    const size_t typeSize = static_cast<size_t>(tr->type_size ? tr->type_size : 4);
    if (cols % block != 0 || t->sizeBytes != rows * (cols / block) * typeSize) {
        std::fprintf(stderr, "REPLAY_FAIL block geometry mismatch\n"); return 4;
    }

    std::printf("REPLAY tensor=%s type=%d rows=%zu cols=%zu bytes=%zu\n",
                tensor.c_str(), typeId, rows, cols, t->sizeBytes);

    const std::vector<float> xA = readF32(inA.c_str(), cols);
    const std::vector<float> xB = readF32(inB.c_str(), cols);
    const std::vector<float> yA = readF32(outA.c_str(), rows);
    const std::vector<float> yB = readF32(outB.c_str(), rows);
    if (xA.empty() || xB.empty() || yA.empty() || yB.empty()) {
        std::fprintf(stderr, "REPLAY_FAIL tensor file missing or wrong size "
                             "(input needs %zu floats, output needs %zu)\n", cols, rows);
        return 3;
    }

    // Independent reference: per-row dequantize + double-precision accumulation.
    std::vector<float> rowBuf(cols);
    std::vector<double> refA(rows, 0.0), refB(rows, 0.0);
    const size_t rowBytes = (cols / block) * typeSize;
    for (size_t r = 0; r < rows; ++r) {
        tr->to_float(t->data + r * rowBytes, rowBuf.data(), static_cast<int64_t>(cols));
        double accA = 0.0, accB = 0.0;
        for (size_t c = 0; c < cols; ++c) {
            const double w = rowBuf[c];
            accA += w * static_cast<double>(xA[c]);
            accB += w * static_cast<double>(xB[c]);
        }
        refA[r] = accA;
        refB[r] = accB;
    }
    std::vector<float> rA(rows), rB(rows);
    for (size_t r = 0; r < rows; ++r) { rA[r] = static_cast<float>(refA[r]); rB[r] = static_cast<float>(refB[r]); }

    std::printf("--- decomposition ---\n");
    report("1 GPU same-input  ref(A) vs outA", compare(rA, yA));
    report("2 CPU same-input  ref(B) vs outB", compare(rB, yB));
    report("3 inherited input ref(A) vs ref(B)", compare(rA, rB));
    report("4 observed        outA  vs outB ", compare(yA, yB));

    const Diff k1 = compare(rA, yA), k2 = compare(rB, yB), inh = compare(rA, rB);
    const bool gpuKernelClean = k1.valid && k1.cosine >= 0.99999;
    const bool cpuKernelClean = k2.valid && k2.cosine >= 0.99999;
    const bool inheritedOnly = gpuKernelClean && cpuKernelClean && inh.valid && inh.cosine < 0.99999;
    std::printf("VERDICT=%s\n",
                inheritedOnly ? "INHERITED_INPUT" : (gpuKernelClean ? "CPU_REFERENCE_DIFFERS" : "GPU_KERNEL"));
    return 0;
}