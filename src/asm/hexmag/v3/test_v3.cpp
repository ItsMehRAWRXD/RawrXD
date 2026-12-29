// ============================================================================
// test_v3.cpp — HexMag MoE V3 acceptance harness
// Loads real GGUF weights, runs hx_moe_forward, compares against C++ reference.
// ============================================================================
#include <cstdint>
#include <cstdio>
#include <cmath>
#include <cstring>
#include <vector>
#include <string>
#include <iostream>
#include <iomanip>
#include "gguf_reader.hpp"
#include "hexmag_moe_abi.h"  // declares HXMoEJob, HXMoEExpert, HXPick, hx_moe_forward

// ---- C++ reference implementations (independent verification) ----

static void ref_dense(float* out_ref, const float* x, const float* W,
                      uint32_t input_dim, uint32_t output_dim) {
    for (uint32_t r = 0; r < output_dim; ++r) {
        float acc = 0.0f;
        for (uint32_t c = 0; c < input_dim; ++c) {
            acc += x[c] * W[r * input_dim + c];
        }
        out_ref[r] = acc;
    }
}

static float ref_exp(float x) {
    // clamp like assembly
    float ax = fabsf(x);
    if (ax > 88.0f) ax = 88.0f;
    float x_clamped = (x < 0) ? -ax : ax;
    return expf(x_clamped);
}

static void ref_swiglu(float* gate, const float* up, uint32_t count) {
    for (uint32_t i = 0; i < count; ++i) {
        float g = gate[i];
        float eg = ref_exp(g);
        float silu = g / (1.0f + eg);  // g * sigmoid(g)
        gate[i] = silu * up[i];
    }
}

static void ref_mix(float* out, const float* expert, uint32_t dim, float weight) {
    for (uint32_t i = 0; i < dim; ++i) {
        out[i] += weight * expert[i];
    }
}

static void ref_route(const float* scores, uint32_t n, uint32_t k,
                      uint32_t* pick_ids, float* pick_weights) {
    // Validate
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t bits;
        std::memcpy(&bits, &scores[i], 4);
        if ((bits & 0x7F800000) == 0x7F800000) { return; } // Inf/NaN
    }
    // Find top-k
    bool used[65536] = { false };
    for (uint32_t j = 0; j < k; ++j) {
        uint32_t best = 0xFFFFFFFF;
        for (uint32_t i = 0; i < n; ++i) {
            if (!used[i] && (best == 0xFFFFFFFF || scores[i] > scores[best])) best = i;
        }
        if (best == 0xFFFFFFFF) return;
        pick_ids[j] = best;
        used[best] = true;
    }
    // Softmax weights
    float max_w = scores[pick_ids[0]];
    for (uint32_t j = 1; j < k; ++j)
        if (scores[pick_ids[j]] > max_w) max_w = scores[pick_ids[j]];
    float sum = 0.0f;
    for (uint32_t j = 0; j < k; ++j) {
        float w = expf(scores[pick_ids[j]] - max_w);
        pick_weights[j] = w;
        sum += w;
    }
    for (uint32_t j = 0; j < k; ++j) pick_weights[j] /= sum;
}

static void ref_moe_forward(const float* scores, const float** gate_w, const float** up_w,
                            const float** down_w, const float* input,
                            float* output, uint32_t output_dim,
                            uint32_t n, uint32_t k,
                            uint32_t input_dim, uint32_t hidden_dim) {
    std::memset(output, 0, output_dim * sizeof(float));

    uint32_t pick_ids[65536];
    float pick_weights[65536];
    ref_route(scores, n, k, pick_ids, pick_weights);

    std::vector<float> gate(hidden_dim);
    std::vector<float> up(hidden_dim);
    std::vector<float> down(output_dim);

    for (uint32_t j = 0; j < k; ++j) {
        uint32_t eid = pick_ids[j];
        ref_dense(gate.data(), input, gate_w[eid], input_dim, hidden_dim);
        ref_dense(up.data(), input, up_w[eid], input_dim, hidden_dim);
        ref_swiglu(gate.data(), up.data(), hidden_dim);
        ref_dense(down.data(), gate.data(), down_w[eid], hidden_dim, output_dim);
        ref_mix(output, down.data(), output_dim, pick_weights[j]);
    }
}

// ---- Test ----

int main() {
    const char* gguf_path = "F:\\rawrxd\\gemma3-1b-Q2_K.gguf";
    size_t path_len = strlen(gguf_path);

    std::cout << "EXE_PATH=" << gguf_path << " len=" << path_len << "\n";

    // Direct fopen test before GGUFReader
    errno = 0;
    FILE* fp = std::fopen(gguf_path, "rb");
    if (!fp) {
        std::cerr << "DIRECT_FOPEN_FAILED errno=" << errno << " " << strerror(errno) << "\n";
        return 1;
    }
    std::cout << "DIRECT_FOPEN_OK size=";
    std::fseek(fp, 0, SEEK_END);
    long fsize = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    std::cout << fsize << "\n";
    std::fclose(fp);

    GGUFReader reader;
    if (!reader.open(gguf_path)) {
        std::cerr << "FAIL: cannot open " << gguf_path << "\n";
        return 1;
    }

    std::cout << "GGUF opened. Tensors: " << reader.tensor_count() << "\n";

    // Find ffn gate/up/down weights for block 0
    GGUFTensorInfo gate_info, up_info, down_info;
    bool found_gate = reader.find_tensor("blk.0.ffn_gate.weight", gate_info);
    bool found_up   = reader.find_tensor("blk.0.ffn_up.weight",   up_info);
    bool found_down = reader.find_tensor("blk.0.ffn_down.weight", down_info);

    if (!found_gate || !found_up || !found_down) {
        std::cerr << "FAIL: could not find ffn tensors\n";
        // List first 20 tensor names for debugging
        uint64_t shown = 0;
        // We can't iterate tensors_ directly (private), but we can try common names
        const char* candidates[] = {
            "blk.0.ffn_gate.weight", "blk.0.ffn_up.weight", "blk.0.ffn_down.weight",
            "blk.0.attn_q.weight", "blk.0.attn_k.weight", "blk.0.attn_v.weight",
            "token_embd.weight", "output.weight",
        };
        for (const char* c : candidates) {
            GGUFTensorInfo t;
            if (reader.find_tensor(c, t)) {
                std::cout << "  found: " << c << " dims=";
                for (auto d : t.dims) std::cout << d << " ";
                std::cout << " type=" << t.data_type << "\n";
            }
        }
        return 1;
    }

    std::cout << "Found ffn tensors for blk.0:\n";
    std::cout << "  gate: ";
    for (auto d : gate_info.dims) std::cout << d << " ";
    std::cout << " type=" << gate_info.data_type << "\n";
    std::cout << "  up:   ";
    for (auto d : up_info.dims) std::cout << d << " ";
    std::cout << " type=" << up_info.data_type << "\n";
    std::cout << "  down: ";
    for (auto d : down_info.dims) std::cout << d << " ";
    std::cout << " type=" << down_info.data_type << "\n";

    // Dimensions
    uint32_t input_dim = (uint32_t)gate_info.dims[1];  // input dim
    uint32_t hidden_dim = (uint32_t)gate_info.dims[0]; // hidden dim
    uint32_t output_dim = (uint32_t)down_info.dims[1]; // output dim

    std::cout << "input_dim=" << input_dim << " hidden_dim=" << hidden_dim
              << " output_dim=" << output_dim << "\n";

    // Read tensor data
    std::vector<float> gate_w(input_dim * hidden_dim);
    std::vector<float> up_w(input_dim * hidden_dim);
    std::vector<float> down_w(hidden_dim * output_dim);

    if (!reader.read_tensor_f32(gate_info, gate_w.data())) {
        std::cerr << "FAIL: cannot read gate weights\n"; return 1;
    }
    if (!reader.read_tensor_f32(up_info, up_w.data())) {
        std::cerr << "FAIL: cannot read up weights\n"; return 1;
    }
    if (!reader.read_tensor_f32(down_info, down_w.data())) {
        std::cerr << "FAIL: cannot read down weights\n"; return 1;
    }

    // Build input vector
    std::vector<float> input(input_dim);
    for (uint32_t i = 0; i < input_dim; ++i)
        input[i] = (float)(i % 7) / 7.0f - 0.5f;

    // Build router scores (random-ish, all finite)
    uint32_t n = 1;  // single expert for this test
    uint32_t k = 1;
    std::vector<float> scores(n, 1.0f);

    // Build experts array (1 expert)
    const float* expert_ptrs[3] = { gate_w.data(), up_w.data(), down_w.data() };
    HXMoEExpert expert;
    expert.gate_w = gate_w.data();
    expert.up_w   = up_w.data();
    expert.down_w = down_w.data();

    HXMoEExpert experts[1] = { expert };

    // Build picks
    HXPick picks[1];
    picks[0].id = 0;
    picks[0].weight = 1.0f;

    // Build job
    HXMoEJob job;
    job.scores = scores.data();
    job.experts = experts;
    job.input = input.data();
    job.output = nullptr; // will allocate
    job.scratch = nullptr;
    job.picks = picks;
    job.n = n;
    job.k = k;
    job.input_dim = input_dim;
    job.hidden_dim = hidden_dim;
    job.output_dim = output_dim;

    // Allocate output and scratch
    std::vector<float> output(output_dim, 0.0f);
    size_t scratch_elems = 2 * hidden_dim + output_dim;
    std::vector<float> scratch(scratch_elems, 0.0f);
    job.output = output.data();
    job.scratch = scratch.data();

    // ---- Run V3 assembly ----
    int rc = hx_moe_forward(&job);
    if (rc != 1) {
        std::cerr << "FAIL: hx_moe_forward returned " << rc << "\n";
        return 1;
    }
    std::cout << "hx_moe_forward returned 1\n";

    // ---- C++ reference ----
    const float* gw_arr[1] = { gate_w.data() };
    const float* uw_arr[1] = { up_w.data() };
    const float* dw_arr[1] = { down_w.data() };
    std::vector<float> ref_output(output_dim, 0.0f);
    ref_moe_forward(scores.data(), gw_arr, uw_arr, dw_arr, input.data(),
                    ref_output.data(), output_dim, n, k, input_dim, hidden_dim);

    // ---- Compare ----
    uint32_t mismatches = 0;
    float max_diff = 0.0f;
    for (uint32_t i = 0; i < output_dim; ++i) {
        float diff = fabsf(output[i] - ref_output[i]);
        if (diff > max_diff) max_diff = diff;
        if (diff > 1e-4f) {
            if (mismatches < 10)
                std::cerr << "  mismatch[" << i << "]: asm=" << output[i]
                          << " ref=" << ref_output[i] << " diff=" << diff << "\n";
            mismatches++;
        }
    }

    if (mismatches == 0) {
        std::cout << "MOE_FORWARD=PASS  max_diff=" << max_diff << "\n";
        return 0;
    } else {
        std::cerr << "MOE_FORWARD=FAIL  mismatches=" << mismatches
                  << " max_diff=" << max_diff << "\n";
        return 1;
    }
}
