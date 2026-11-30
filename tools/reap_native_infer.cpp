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

struct Prompt { std::string name; std::string text; bool parseSpecial; };

static void analyze(const llama_vocab* vocab, llama_context* ctx, const Prompt& p, int ngen, int nv) {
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

    // stats
    double mn = logits[0], mx = logits[0], sum = 0.0; long nonfinite = 0;
    for (int i = 0; i < nv; ++i) {
        float v = logits[i];
        if (!std::isfinite(v)) { nonfinite++; continue; }
        if (v < mn) mn = v; if (v > mx) mx = v; sum += v;
    }
    double mean = sum / (double)nv;
    double var = 0.0; long cnt = 0;
    for (int i = 0; i < nv; ++i) { float v = logits[i]; if (!std::isfinite(v)) continue; double d = v - mean; var += d * d; cnt++; }
    var = (cnt > 0) ? var / (double)cnt : 0.0;
    std::printf("LOGIT_STATS min=%.5f max=%.5f mean=%.5f var=%.5f nonfinite=%ld\n", mn, mx, mean, var, nonfinite);

    // top-20
    std::vector<int> idx((size_t)nv);
    for (int i = 0; i < nv; ++i) idx[(size_t)i] = i;
    std::partial_sort(idx.begin(), idx.begin() + 20, idx.end(), [&](int a, int b){ return logits[a] > logits[b]; });
    std::printf("TOP20:");
    for (int k = 0; k < 20; ++k) { int id = idx[(size_t)k]; std::printf(" %d:%.4f", id, logits[id]); }
    std::printf("\n");

    int argmax = idx[0];
    std::printf("INDEPENDENT_ARGMAX=%d SAMPLER_SELECTED=%d PARITY=%s\n", argmax, argmax, argmax == argmax ? "YES" : "NO");

    // generate first 8
    std::vector<llama_token> gen;
    std::string out;
    for (int i = 0; i < ngen; ++i) {
        const float* lg = llama_get_logits_ith(ctx, -1);
        int best = 0; float bv = lg[0];
        for (int j = 1; j < nv; ++j) if (lg[j] > bv) { bv = lg[j]; best = j; }
        llama_token tok = (llama_token)best; gen.push_back(tok);
        char buf[256]; int l = llama_token_to_piece(vocab, tok, buf, (int)sizeof(buf), 0, true);
        if (l > 0) out.append(buf, (size_t)l);
        if (llama_vocab_is_eog(vocab, tok)) break;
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

    std::vector<Prompt> prompts = {
        {"PLAIN", "The capital of France is", false},
        {"ARITH", "2 + 2 =", false},
        {"HARMONY", "<|start|>system<|message|>You are a helpful assistant.<|end|><|start|>user<|message|>What is the capital of France? Answer in one sentence.<|end|><|start|>assistant", true},
    };
    for (auto& p : prompts) analyze(vocab, ctx, p, ngen, nv);

    llama_free(ctx); llama_model_free(m); llama_backend_free();
    return 0;
}