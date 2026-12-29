// llama_logit_ref.cpp -- N02.3D independent llama.cpp full-logit reference.
// Standalone diagnostic (NOT a RawrXD production dependency).
// One-token acceptance first (CPU), then extend. Lifecycle markers are flushed
// so the 0xC0000005 faulting stage is identifiable.
// Build:
//   cl /std:c++17 /EHsc /I <ref>\include /I <ref>\ggml\include llama_logit_ref.cpp ^
//      /link <ref>\build-vulkan\src\llama.lib /OUT:llama_logit_ref.exe
// Usage: llama_logit_ref <gguf> <prompt> [maxPos=32]

#include "llama.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static void Mark(const char* s) { std::fprintf(stderr, "[MARK] %s\n", s); std::fflush(stderr); }

int main(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "usage: %s <gguf> <prompt> [maxPos]\n", argv[0]); return 2; }
    const std::string modelPath = argv[1];
    const std::string prompt = argv[2];
    const int maxPos = argc > 3 ? std::atoi(argv[3]) : 32;

    Mark("load model");
    llama_model_params mp = llama_model_default_params();
    llama_model* model = llama_load_model_from_file(modelPath.c_str(), mp);
    if (!model) { Mark("FAIL load"); return 3; }
    Mark("model loaded");

    const llama_vocab* vocab = llama_model_get_vocab(model);
    const int nVocab = llama_vocab_n_tokens(vocab);
    std::printf("LLAMA_LOGIT_REF_MODEL %s vocab=%d\n", modelPath.c_str(), nVocab);
    std::fflush(stdout);
    Mark("vocab");

    Mark("create context");
    llama_context_params cp = llama_context_default_params();
    cp.n_ctx = 4096;
    cp.n_threads = 8;
    llama_context* ctx = llama_new_context_with_model(model, cp);
    if (!ctx) { Mark("FAIL context"); return 4; }
    Mark("context created");

    std::vector<llama_token> toks(prompt.size() + 8);
    const int nTok = llama_tokenize(vocab, prompt.c_str(), (int)prompt.size(),
                                    toks.data(), (int)toks.size(), true, true);
    if (nTok <= 0) { Mark("FAIL tokenize"); return 5; }
    toks.resize(nTok);
    std::printf("LLAMA_LOGIT_REF_TOKENS %d\n", nTok);
    std::fflush(stdout);
    Mark("tokenized");

    for (int pos = 0; pos <= maxPos; pos = (pos < 16 ? pos + 1 : 32)) {
        Mark("batch init");
        llama_batch batch = llama_batch_init(nTok, 0, 1);
        static std::vector<int32_t> seqIds(nTok, 0);
        int nt = 0;
        for (int i = 0; i < nTok && i <= pos; ++i) {
            batch.token[nt] = toks[i];
            batch.pos[nt] = i;
            batch.seq_id[nt] = &seqIds[nt];  // valid per-token seq-id pointer
            ++nt;
        }
        batch.n_tokens = nt;
        Mark("decode");
        const int rc = llama_decode(ctx, batch);
        if (rc != 0) { std::fprintf(stderr, "FAIL decode rc=%d pos=%d\n", rc, pos); llama_batch_free(batch); continue; }
        Mark("get logits");
        const float* logits = llama_get_logits(ctx);
        if (!logits) { Mark("FAIL logits null"); llama_batch_free(batch); continue; }
        int argmax = 0;
        for (int i = 1; i < nVocab; ++i) if (logits[i] > logits[argmax]) argmax = i;
        double maxL = logits[0];
        for (int i = 1; i < nVocab; ++i) if (logits[i] > maxL) maxL = logits[i];
        double sum = 0.0;
        for (int i = 0; i < nVocab; ++i) sum += std::exp(logits[i] - maxL);
        double ent = 0.0;
        for (int i = 0; i < nVocab; ++i) { double p = std::exp(logits[i] - maxL) / sum; if (p > 0) ent -= p * std::log(p); }
        std::vector<int> top(nVocab);
        for (int i = 0; i < nVocab; ++i) top[i] = i;
        std::partial_sort(top.begin(), top.begin() + 10, top.end(), [&](int a, int b){ return logits[a] > logits[b]; });
        std::printf("LLAMA_LOGIT_REF %d %d %d %.6f", pos, nVocab, argmax, ent);
        for (int i = 0; i < 10; ++i) std::printf(" %d", top[i]);
        std::printf("\n"); std::fflush(stdout);
        char name[64]; std::snprintf(name, sizeof(name), "llama_logits_%02d.bin", pos);
        FILE* f = std::fopen(name, "wb");
        if (f) { std::fwrite(logits, sizeof(float), (size_t)nVocab, f); std::fclose(f); std::printf("LLAMA_LOGIT_BIN %s\n", name); }
        llama_batch_free(batch);
        Mark("position done");
        if (pos == 16) break;  // one-token acceptance first: 0..16
    }

    Mark("cleanup");
    llama_free(ctx);
    llama_free_model(model);
    Mark("exit 0");
    return 0;
}