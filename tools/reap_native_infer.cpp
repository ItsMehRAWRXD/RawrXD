// ============================================================================
// reap_native_infer.cpp — native direct-token Harmony inference + numerical diag.
//
// Bypasses the external PEG parser. For each of 3 distinct prompts it captures:
//  - actual input token IDs
//  - first-token full-logit stats (min/max/mean/variance/nonfinite)
//  - top-20 token IDs + logits
//  - independent argmax vs sampler-selected token
//  - first 8 generated token IDs
//  - cross-prompt first-token logit variation
//
// Usage: reap_native_infer <model.gguf> [n_gen] [n_gpu_layers]
// ============================================================================
#include <llama.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdint>
#include <cstring>

static uint64_t fnv1a_bytes(const void * data, size_t size) {
    const auto * bytes = static_cast<const uint8_t *>(data);
    uint64_t hash = 1469598103934665603ull;
    for (size_t i = 0; i < size; ++i) {
        hash ^= bytes[i];
        hash *= 1099511628211ull;
    }
    return hash;
}

struct Prompt { std::string name; std::string text; bool parseSpecial; };

struct PromptDiagnostics {
    std::string name;
    std::vector<float> logits;
    int argmax = -1;
    int selected = -1;
};

static void analyze(const llama_vocab* vocab, llama_context* ctx, llama_sampler * sampler,
                    const Prompt& p, int ngen, int nv, PromptDiagnostics& diag) {
    llama_memory_clear(llama_get_memory(ctx), true);
    llama_sampler_reset(sampler);
    std::vector<llama_token> toks(4096);
    int n = llama_tokenize(vocab, p.text.c_str(), (int)p.text.size(), toks.data(), 4096, true, p.parseSpecial);
    if (n < 0) { std::printf("[%s] TOKENIZE_FAIL n=%d\n", p.name.c_str(), n); return; }
    toks.resize((size_t)n);
    std::printf("\n=== PROMPT %s (parse_special=%d) ===\n", p.name.c_str(), (int)p.parseSpecial);
    std::printf("INPUT_IDS n=%d:", n); for (llama_token t : toks) std::printf(" %d", (int)t); std::printf("\n");

    llama_batch batch = llama_batch_get_one(toks.data(), (int32_t)toks.size());
    if (llama_decode(ctx, batch) != 0) { std::printf("PROMPT_DECODE_FAIL\n"); return; }

    const float* logits = llama_get_logits_ith(ctx, -1);
    if (!logits) { std::printf("NO_LOGITS\n"); return; }
    diag.name = p.name;
    diag.logits.assign(logits, logits + nv);

    // stats
    double mn = INFINITY, mx = -INFINITY, sum = 0.0; long nonfinite = 0; long finite = 0;
    for (int i = 0; i < nv; ++i) {
        float v = logits[i];
        if (!std::isfinite(v)) { nonfinite++; continue; }
        if (v < mn) mn = v; if (v > mx) mx = v; sum += v; ++finite;
    }
    double mean = finite > 0 ? sum / (double)finite : NAN;
    double var = 0.0; long cnt = 0;
    for (int i = 0; i < nv; ++i) { float v = logits[i]; if (!std::isfinite(v)) continue; double d = v - mean; var += d * d; cnt++; }
    var = (cnt > 0) ? var / (double)cnt : 0.0;
    std::printf("LOGIT_DIGEST fnv1a64=%016llx\n", (unsigned long long)fnv1a_bytes(logits, (size_t)nv * sizeof(float)));
    std::printf("LOGIT_STATS min=%.5f max=%.5f mean=%.5f var=%.5f nonfinite=%ld finite=%ld\n", mn, mx, mean, var, nonfinite, finite);

    // top-20
    std::vector<int> idx((size_t)nv);
    for (int i = 0; i < nv; ++i) idx[(size_t)i] = i;
    std::partial_sort(idx.begin(), idx.begin() + 20, idx.end(), [&](int a, int b){ return logits[a] > logits[b]; });
    std::printf("TOP20:");
    for (int k = 0; k < 20; ++k) { int id = idx[(size_t)k]; std::printf(" %d:%.4f", id, logits[id]); }
    std::printf("\n");

    int argmax = idx[0];
    const llama_token selected = llama_sampler_sample(sampler, ctx, -1);
    diag.argmax = argmax;
    diag.selected = (int)selected;
    std::printf("INDEPENDENT_ARGMAX=%d SAMPLER_SELECTED=%d PARITY=%s\n",
                argmax, (int)selected, argmax == (int)selected ? "YES" : "NO");

    // generate first 8
    std::vector<llama_token> gen;
    std::string out;
    for (int i = 0; i < ngen; ++i) {
        llama_token tok = i == 0 ? selected : llama_sampler_sample(sampler, ctx, -1);
        gen.push_back(tok);
        char buf[256]; int l = llama_token_to_piece(vocab, tok, buf, (int)sizeof(buf), 0, true);
        if (l > 0) out.append(buf, (size_t)l);
        if (llama_vocab_is_eog(vocab, tok)) break;
        llama_sampler_accept(sampler, tok);
        llama_token t2 = tok; batch = llama_batch_get_one(&t2, 1);
        if (llama_decode(ctx, batch) != 0) break;
    }
    std::printf("FIRST8:");
    for (size_t i = 0; i < gen.size() && i < 8; ++i) std::printf(" %d", (int)gen[i]);
    std::printf("\nTEXT:%.120s\n", out.c_str());
}

int main(int argc, char** argv) {
    if (argc < 2) { std::fprintf(stderr, "usage: reap_native_infer <model.gguf> [n_gen] [ngl]\n"); return 2; }
    std::string model = argv[1];
    int ngen = (argc > 2) ? std::atoi(argv[2]) : 8;
    int ngl = (argc > 3) ? std::atoi(argv[3]) : 99;

    llama_backend_init();
    llama_model_params mp = llama_model_default_params(); mp.n_gpu_layers = ngl;
    llama_model* m = llama_model_load_from_file(model.c_str(), mp);
    if (!m) { std::printf("MODEL_LOAD_FAIL\n"); return 1; }
    llama_context_params cp = llama_context_default_params();
    cp.n_ctx = 4096; cp.n_batch = 2048; cp.n_ubatch = 512; cp.flash_attn_type = LLAMA_FLASH_ATTN_TYPE_DISABLED;
    llama_context* ctx = llama_init_from_model(m, cp);
    if (!ctx) { std::printf("CTX_FAIL\n"); llama_model_free(m); return 1; }
    const llama_vocab* vocab = llama_model_get_vocab(m);
    const int nv = llama_vocab_n_tokens(vocab);
    std::printf("MODEL n_vocab=%d\n", nv);

    llama_sampler * sampler = llama_sampler_init_greedy();
    if (!sampler) { std::printf("SAMPLER_INIT_FAIL\n"); llama_free(ctx); llama_model_free(m); llama_backend_free(); return 1; }

    std::vector<Prompt> prompts = {
        {"PLAIN", "The capital of France is", false},
        {"ARITH", "2 + 2 =", false},
        {"HARMONY", "<|start|>system<|message|>You are a helpful assistant.<|end|><|start|>user<|message|>What is the capital of France? Answer in one sentence.<|end|><|start|>assistant", true},
    };
    std::vector<PromptDiagnostics> diagnostics;
    diagnostics.reserve(prompts.size());
    for (auto& p : prompts) {
        PromptDiagnostics diag;
        analyze(vocab, ctx, sampler, p, ngen, nv, diag);
        diagnostics.push_back(std::move(diag));
    }
    for (size_t i = 0; i < diagnostics.size(); ++i) {
        for (size_t j = i + 1; j < diagnostics.size(); ++j) {
            if (diagnostics[i].logits.size() != diagnostics[j].logits.size() || diagnostics[i].logits.empty()) continue;
            double maxAbs = 0.0, sumAbs = 0.0;
            for (size_t k = 0; k < diagnostics[i].logits.size(); ++k) {
                const double d = std::abs((double)diagnostics[i].logits[k] - diagnostics[j].logits[k]);
                maxAbs = (std::max)(maxAbs, d); sumAbs += d;
            }
            std::printf("CROSS_PROMPT_LOGIT_VARIATION a=%s b=%s max_abs=%.9g mean_abs=%.9g\n",
                        diagnostics[i].name.c_str(), diagnostics[j].name.c_str(),
                        maxAbs, sumAbs / (double)diagnostics[i].logits.size());
        }
    }

    llama_sampler_free(sampler);
    llama_free(ctx); llama_model_free(m); llama_backend_free();
    return 0;
}
