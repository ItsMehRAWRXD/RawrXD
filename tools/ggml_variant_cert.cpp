#include <cmath>
#include <algorithm>
#include <cstdio>
#include <vector>
#include <cstdint>
#include <fstream>
#include <string>
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <intrin.h>
#endif
#include "gguf.h"

#include "ggml.h"
#include "ggml-alloc.h"
#include "ggml-backend.h"

static int run_model_probe(const char * path, ggml_backend_t backend, int iterations) {
    ggml_context * model_ctx = nullptr;
    gguf_init_params gp{};
    gp.no_alloc = true;
    gp.ctx = &model_ctx;
    gguf_context * gf = gguf_init_from_file(path, gp);
    if (!gf || !model_ctx) {
        std::fprintf(stderr, "GGUF open failed: %s\n", path);
        return 10;
    }
    const int64_t tid = gguf_find_tensor(gf, "blk.0.attn_q.weight");
    if (tid < 0) {
        std::fprintf(stderr, "GGUF tensor blk.0.attn_q.weight not found\n");
        gguf_free(gf); ggml_free(model_ctx); return 11;
    }
    ggml_tensor * weight = ggml_get_tensor(model_ctx, "blk.0.attn_q.weight");
    if (!weight || weight->type == GGML_TYPE_F32 || weight->ne[1] <= 1) {
        std::fprintf(stderr, "GGUF quantized weight contract unavailable\n");
        gguf_free(gf); ggml_free(model_ctx); return 12;
    }
    ggml_init_params graph_params{};
    graph_params.mem_size = 8u << 20;
    graph_params.no_alloc = true;
    ggml_context * graph_ctx = ggml_init(graph_params);
    if (!graph_ctx) { gguf_free(gf); ggml_free(model_ctx); return 13; }
    ggml_tensor * input = ggml_new_tensor_1d(graph_ctx, GGML_TYPE_F32, weight->ne[0]);
    ggml_tensor * output = ggml_mul_mat(graph_ctx, weight, input);
    ggml_cgraph * graph = ggml_new_graph_custom(graph_ctx, 16, false);
    ggml_build_forward_expand(graph, output);
    ggml_backend_buffer * model_buffer = ggml_backend_alloc_ctx_tensors(model_ctx, backend);
    ggml_backend_buffer * graph_buffer = ggml_backend_alloc_ctx_tensors(graph_ctx, backend);
    if (!model_buffer || !graph_buffer) { if (model_buffer) ggml_backend_buffer_free(model_buffer); if (graph_buffer) ggml_backend_buffer_free(graph_buffer); ggml_free(graph_ctx); gguf_free(gf); ggml_free(model_ctx); return 13; }

    std::ifstream file(path, std::ios::binary);
    const size_t offset = gguf_get_data_offset(gf) + gguf_get_tensor_offset(gf, tid);
    const size_t bytes = gguf_get_tensor_size(gf, tid);
    std::vector<uint8_t> raw(bytes);
    file.seekg(static_cast<std::streamoff>(offset));
    file.read(reinterpret_cast<char *>(raw.data()), static_cast<std::streamsize>(raw.size()));
    if (!file || raw.empty()) { ggml_backend_buffer_free(graph_buffer); ggml_backend_buffer_free(model_buffer); ggml_free(graph_ctx); gguf_free(gf); ggml_free(model_ctx); return 14; }
    std::vector<float> values(static_cast<size_t>(weight->ne[0]), 0.001f);
    ggml_backend_tensor_set(weight, raw.data(), 0, raw.size());
    ggml_backend_tensor_set(input, values.data(), 0, values.size() * sizeof(float));
    std::vector<float> result(static_cast<size_t>(output->ne[0]));
    for (int i = 0; i < iterations; ++i) {
        const enum ggml_status status = ggml_backend_graph_compute(backend, graph);
        if (status != GGML_STATUS_SUCCESS) { ggml_backend_buffer_free(graph_buffer); ggml_backend_buffer_free(model_buffer); ggml_free(graph_ctx); gguf_free(gf); ggml_free(model_ctx); return 15; }
        ggml_backend_tensor_get(output, result.data(), 0, result.size() * sizeof(float));
        for (float value : result) if (!std::isfinite(value)) { ggml_backend_buffer_free(graph_buffer); ggml_backend_buffer_free(model_buffer); ggml_free(graph_ctx); gguf_free(gf); ggml_free(model_ctx); return 16; }
    }
    double sum = 0.0;
    double max_abs = 0.0;
    for (float value : result) { sum += value; max_abs = std::max(max_abs, std::fabs((double)value)); }
    std::printf("GGUF_TENSOR=%s TYPE=%d ELEMENTS=%lld ITERATIONS=%d OUTPUT_SUM=%.9g OUTPUT_MAXABS=%.9g QUANT_GRAPH=PASS\n",
                gguf_get_tensor_name(gf, tid), (int)weight->type, (long long)ggml_nelements(output), iterations, sum, max_abs);
    ggml_backend_buffer_free(graph_buffer); ggml_backend_buffer_free(model_buffer); ggml_free(graph_ctx); gguf_free(gf); ggml_free(model_ctx); return 0;
}

int main(int argc, char ** argv) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    int cpuid0[4] = {};
    int cpuid1[4] = {};
    int cpuid7[4] = {};
    __cpuid(cpuid0, 0);
    __cpuid(cpuid1, 1);
    __cpuidex(cpuid7, 7, 0);
    const unsigned __int64 xcr0 = _xgetbv(0);
    std::printf("CPUID_AVX=%d CPUID_FMA=%d CPUID_AVX2=%d CPUID_AVX512F=%d CPUID_AVX512VL=%d CPUID_AVX512VNNI=%d XCR0=0x%llX\n",
        (cpuid1[2] >> 28) & 1, (cpuid1[2] >> 12) & 1, (cpuid7[1] >> 5) & 1,
        (cpuid7[1] >> 16) & 1, (cpuid7[1] >> 31) & 1, (cpuid7[2] >> 11) & 1,
        static_cast<unsigned long long>(xcr0));
#endif
    ggml_backend_load_all();

    const size_t device_count = ggml_backend_dev_count();
    std::printf("GGML_DEVICES=%zu\n", device_count);
    if (device_count == 0) {
        std::fprintf(stderr, "no GGML backend devices registered\n");
        return 2;
    }
    const size_t registry_count = ggml_backend_reg_count();
    std::printf("GGML_REGISTRIES=%zu\n", registry_count);
    for (size_t i = 0; i < registry_count; ++i) {
        std::printf("REGISTRY[%zu]=%s\n", i,
                    ggml_backend_reg_name(ggml_backend_reg_get(i)));
    }

    ggml_backend_dev_t cpu_device = ggml_backend_dev_by_type(GGML_BACKEND_DEVICE_TYPE_CPU);
    if (!cpu_device) {
        std::fprintf(stderr, "no CPU backend registered\n");
        return 3;
    }
    std::printf("CPU_DEVICE=%s\n", ggml_backend_dev_name(cpu_device));

    ggml_backend_t backend = ggml_backend_dev_init(cpu_device, nullptr);
    if (!backend) {
        std::fprintf(stderr, "CPU backend initialization failed\n");
        return 4;
    }
    if (argc >= 3 && std::string(argv[1]) == "--model") {
        const int iterations = argc >= 5 && std::string(argv[3]) == "--iterations" ? std::max(1, std::atoi(argv[4])) : 1;
        const int ec = run_model_probe(argv[2], backend, iterations);
        ggml_backend_free(backend);
        return ec;
    }

    ggml_init_params params{};
    params.mem_size = 1u << 20;
    params.no_alloc = true;
    ggml_context * ctx = ggml_init(params);
    if (!ctx) {
        ggml_backend_free(backend);
        return 5;
    }

    ggml_tensor * a = ggml_new_tensor_1d(ctx, GGML_TYPE_F32, 4);
    ggml_tensor * b = ggml_new_tensor_1d(ctx, GGML_TYPE_F32, 4);
    ggml_tensor * c = ggml_add(ctx, a, b);
    ggml_cgraph * graph = ggml_new_graph_custom(ctx, 8, false);
    ggml_build_forward_expand(graph, c);

    ggml_backend_buffer * buffer = ggml_backend_alloc_ctx_tensors(ctx, backend);
    if (!buffer) {
        ggml_free(ctx);
        ggml_backend_free(backend);
        return 6;
    }

    const float av[4] = {1.f, 2.f, 3.f, 4.f};
    const float bv[4] = {5.f, 6.f, 7.f, 8.f};
    ggml_backend_tensor_set(a, av, 0, sizeof(av));
    ggml_backend_tensor_set(b, bv, 0, sizeof(bv));
    if (ggml_backend_graph_compute(backend, graph) != GGML_STATUS_SUCCESS) {
        std::fprintf(stderr, "dynamic CPU backend graph computation failed\n");
        ggml_backend_buffer_free(buffer);
        ggml_free(ctx);
        ggml_backend_free(backend);
        return 7;
    }

    float out[4] = {};
    ggml_backend_tensor_get(c, out, 0, sizeof(out));
    for (int i = 0; i < 4; ++i) {
        if (!std::isfinite(out[i]) || out[i] != av[i] + bv[i]) {
            std::fprintf(stderr, "dynamic backend result mismatch at %d: %f\n", i, out[i]);
            ggml_backend_buffer_free(buffer);
            ggml_free(ctx);
            ggml_backend_free(backend);
            return 8;
        }
    }

    std::printf("INPUT_A=1,2,3,4 INPUT_B=5,6,7,8 OUTPUT=%.9g,%.9g,%.9g,%.9g\n",
                out[0], out[1], out[2], out[3]);
    std::printf("DYNAMIC_CPU_GRAPH=PASS\n");
    ggml_backend_buffer_free(buffer);
    ggml_free(ctx);
    ggml_backend_free(backend);
    return 0;
}
