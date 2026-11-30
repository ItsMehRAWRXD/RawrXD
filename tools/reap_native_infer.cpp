// ============================================================================
// reap_native_infer.cpp — native direct-token Harmony inference (no PEG parser).
//
// Builds a Harmony conversation prompt, tokenizes it with parse_special=true
// (so <|start|>, <|channel|>, <|message|> map to their trained control IDs),
// feeds tokens directly through llama_decode, and captures RAW generated token
// IDs plus decoded text. Bypasses the external peg-native response parser.
//
// Usage: reap_native_infer <model.gguf> ["question"] [n_gen] [n_gpu_layers]
// ============================================================================
#include <llama.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 2) { std::fprintf(stderr, "usage: reap_native_infer <model.gguf> [question] [n_gen] [ngl]\n"); return 2; }
    std::string model = argv[1];
    std::string question = (argc > 2) ? argv[2] : "What is the capital of France? Answer in one sentence.";
    int ngen = (argc > 3) ? std::atoi(argv[3]) : 128;
    int ngl = (argc > 4) ? std::atoi(argv[4]) : 99;

    llama_backend_init();

    llama_model_params mp = llama_model_default_params();
    mp.n_gpu_layers = ngl;
    llama_model* m = llama_model_load_from_file(model.c_str(), mp);
    if (!m) { std::printf("MODEL_LOAD_FAIL\n"); return 1; }

    llama_context_params cp = llama_context_default_params();
    cp.n_ctx = 4096;
    cp.n_batch = 2048;
    cp.n_ubatch = 512;
    cp.flash_attn_type = LLAMA_FLASH_ATTN_TYPE_DISABLED;
    llama_context* ctx = llama_init_from_model(m, cp);
    if (!ctx) { std::printf("CTX_FAIL\n"); llama_model_free(m); return 1; }

    const llama_vocab* vocab = llama_model_get_vocab(m);

    // Harmony conversation: system, user, then assistant final channel header.
    std::string prompt =
        "<|start|>system<|message|>You are a helpful assistant.<|end|>"
        "<|start|>user<|message|>" + question + "<|end|>"
        "<|start|>assistant";

    std::vector<llama_token> toks(4096);
    int n = llama_tokenize(vocab, prompt.c_str(), (int)prompt.size(), toks.data(), 4096, true, true);
    if (n < 0) { std::printf("TOKENIZE_FAIL n=%d\n", n); llama_free(ctx); llama_model_free(m); return 1; }
    toks.resize((size_t)n);
    std::printf("PROMPT_TOKENS n=%d ids:", n);
    for (llama_token t : toks) std::printf(" %d", (int)t);
    std::printf("\n");

    llama_batch batch = llama_batch_get_one(toks.data(), (int32_t)toks.size());
    if (llama_decode(ctx, batch) != 0) { std::printf("PROMPT_DECODE_FAIL\n"); llama_free(ctx); llama_model_free(m); return 1; }

    const int nv = llama_vocab_n_tokens(vocab);
    std::vector<llama_token> gen;
    std::string out;
    for (int i = 0; i < ngen; ++i) {
        const float* logits = llama_get_logits_ith(ctx, -1);
        if (!logits) { std::printf("NO_LOGITS\n"); break; }
        int best = 0;
        float bv = logits[0];
        for (int j = 1; j < nv; ++j) if (logits[j] > bv) { bv = logits[j]; best = j; }
        llama_token tok = (llama_token)best;
        gen.push_back(tok);
        char buf[512];
        int l = llama_token_to_piece(vocab, tok, buf, (int)sizeof(buf), 0, true);
        std::string piece = (l > 0) ? std::string(buf, (size_t)l) : std::string();
        out += piece;
        if (llama_vocab_is_eog(vocab, tok)) { break; }
        llama_token t2 = tok;
        batch = llama_batch_get_one(&t2, 1);
        if (llama_decode(ctx, batch) != 0) { std::printf("GEN_DECODE_FAIL\n"); break; }
    }

    std::printf("RAW_IDS:");
    for (llama_token t : gen) std::printf(" %d", (int)t);
    std::printf("\n");
    std::printf("TEXT:%s\n", out.c_str());

    llama_free(ctx);
    llama_model_free(m);
    llama_backend_free();
    return 0;
}