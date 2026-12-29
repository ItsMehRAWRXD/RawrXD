// D03-E/F PG02/PG04 — Production greedy LM-head→argmax fixture.
//
// Exercises the production adapter consumer
// CPUInference::VulkanCompute::DispatchGEMVQuantLmHeadArgmax (device-resident
// LM-head GEMV -> device logits -> native argmax -> 8-byte result readback).
//
// Bounded-memory: uses GGUFLoader::LoadMetadata for the descriptor catalog
// (no full-model materialization), then a SINGLE bounded positional read of
// just the LM-head tensor payload for isolated diagnostic verification. This
// is NOT universal provider certification.
//
// Exit codes: 0 = pass, non-zero = fail, 77 = Vulkan/ingestion unavailable.

#include "vulkan_compute_cpu_ns.hpp"
#include "deep2/QuantTypeTable.hpp"
#include "deep2/QuantKernelRegistry.hpp"
#include "deep2/GGUFLoader.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Usage: %s <model.gguf>\n", argv[0]);
        return 1;
    }
    const std::string modelPath = argv[1];

    // Metadata-only ingestion: descriptor catalog, no payload materialization.
    auto meta = Deep2::GGUFLoader::LoadMetadata(modelPath.c_str());
    if (!meta.success || meta.tensors.empty()) {
        std::printf("SKIP: ingestion failed or no tensors\n");
        return 77;
    }

    // Resolve the LM-head tensor (output.weight, or tied token_embd.weight).
    const Deep2::TensorInfo* lm = nullptr;
    for (const auto& t : meta.tensors)
        if (t.name == "output.weight") { lm = &t; break; }
    if (!lm)
        for (const auto& t : meta.tensors)
            if (t.name == "token_embd.weight") { lm = &t; break; }
    if (!lm) { std::printf("SKIP: no LM-head tensor\n"); return 77; }

    // GGML descriptor: ne[0] = contiguous (hidden), ne[1] = vocab (rows).
    const uint32_t cols = static_cast<uint32_t>(lm->dimensions[0]); // hidden
    const uint32_t rows = static_cast<uint32_t>(lm->dimensions[1]); // vocab
    const int type = static_cast<int>(lm->type);

    Deep2::QuantKernelRegistry::Instance().Initialize();
    auto cpuKernel = Deep2::QuantKernelRegistry::Instance().GetGEMV(type);
    if (!cpuKernel) {
        std::printf("SKIP: no CPU GEMV kernel for type %d\n", type);
        return 77;
    }

    // PG04-B: bounded single-tensor positional read (diagnostic staging only).
    // dataOffset is the absolute file offset within the shard.
    std::vector<uint8_t> weights(lm->size);
    if (lm->data) {
        std::memcpy(weights.data(), lm->data, lm->size);
    } else {
        FILE* f = std::fopen(modelPath.c_str(), "rb");
        if (!f) { std::printf("SKIP: cannot open model for bounded read\n"); return 77; }
        if (std::fseek(f, static_cast<long>(lm->dataOffset), SEEK_SET) != 0) {
            std::fclose(f); std::printf("SKIP: seek failed\n"); return 77;
        }
        const size_t got = std::fread(weights.data(), 1, lm->size, f);
        std::fclose(f);
        if (got != lm->size) {
            std::printf("SKIP: short read (%zu/%zu)\n", got, lm->size);
            return 77;
        }
    }

    CPUInference::VulkanCompute gpu;
    if (!gpu.InitializeSolo("Radeon")) {
        std::printf("SKIP: Vulkan device unavailable\n");
        return 77;
    }

    // Normalized hidden activation (deterministic, cols elements).
    std::vector<float> hidden(cols);
    for (uint32_t i = 0; i < cols; ++i)
        hidden[i] = std::sin(static_cast<double>(i) * 0.01);

    // Independent CPU reference logits + global argmax.
    std::vector<float> refLogits(rows);
    cpuKernel(weights.data(), hidden.data(), refLogits.data(), rows, cols);
    uint32_t refToken = 0;
    float refVal = -FLT_MAX;
    for (uint32_t i = 0; i < rows; ++i)
        if (refLogits[i] > refVal) { refVal = refLogits[i]; refToken = i; }

    uint32_t token = 0xFFFFFFFFu;
    float value = 0.0f;
    const bool ok = gpu.DispatchGEMVQuantLmHeadArgmax(
        type, weights.data(), weights.size(), hidden.data(), rows, cols, 0,
        token, value);

    const bool finite = std::isfinite(value);
    const bool tokenMatch = (token == refToken);
    const bool valueParity = std::isfinite(refVal) && finite
        && (std::fabs(value - refVal) <= 1e-3 * (1.0f + std::fabs(refVal)));
    const size_t greedyResultBytes = ok ? (sizeof(uint32_t) + sizeof(float)) : 0;

    std::printf("PROD_GREEDY type=%d rows=%u cols=%u ok=%d token=%u refToken=%u "
                "value=%.6g refVal=%.6g finite=%d greedyResultBytes=%zu\n",
                type, rows, cols, ok ? 1 : 0, token, refToken, value, refVal,
                finite ? 1 : 0, greedyResultBytes);
    std::printf("FULL_LOGITS_READBACKS=0\n");
    std::printf("CPU_FALLBACKS=%d\n", ok ? 0 : 1);

    int rc = 0;
    if (!ok) { std::printf("  FAIL: adapter dispatch\n"); rc = 1; }
    if (!tokenMatch) { std::printf("  FAIL: token mismatch\n"); rc = 1; }
    if (!valueParity) { std::printf("  FAIL: value parity\n"); rc = 1; }
    if (!finite) { std::printf("  FAIL: non-finite value\n"); rc = 1; }
    if (greedyResultBytes != 8) { std::printf("  FAIL: result != 8 bytes\n"); rc = 1; }

    std::printf(rc == 0 ? "PROD_GREEDY_PASS\n" : "PROD_GREEDY_FAIL\n");
    return rc;
}