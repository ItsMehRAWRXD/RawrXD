#include "llama.h"
#include <cstdio>
#include <cstdint>
#include <algorithm>
#include <fstream>
#include <vector>

int main(int argc, char ** argv) {
    if (argc < 2) return 2;
    const char * model_path = argv[1];
    const char * out_path = argc > 2 ? argv[2] : "reference_logits.f32";
    const llama_token toks[] = { 1, 185 };
    llama_backend_init();
    llama_model_params mp = llama_model_default_params();
    mp.n_gpu_layers = 0;
    llama_model * model = llama_model_load_from_file(model_path, mp);
    if (!model) return 3;
    llama_context_params cp = llama_context_default_params();
    cp.n_ctx = 4;
    cp.n_batch = 1;
    cp.type_k = GGML_TYPE_F32;
    cp.type_v = GGML_TYPE_F32;
    llama_context * ctx = llama_init_from_model(model, cp);
    if (!ctx) { llama_model_free(model); return 4; }
    const int n_vocab = llama_vocab_n_tokens(llama_model_get_vocab(model));
    std::vector<float> logits((size_t)2 * n_vocab);
    for (int i = 0; i < 2; ++i) {
        llama_batch batch = llama_batch_init(1, 0, 1);
        batch.n_tokens = 1;
        batch.token[0] = toks[i];
        batch.pos[0] = i;
        batch.n_seq_id[0] = 1;
        batch.seq_id[0][0] = 0;
        batch.logits[0] = 1;
        if (llama_decode(ctx, batch) != 0) {
            llama_batch_free(batch);
            llama_free(ctx); llama_model_free(model); llama_backend_free(); return 5;
        }
        const float * p = llama_get_logits_ith(ctx, 0);
        if (!p) {
            llama_batch_free(batch);
            llama_free(ctx); llama_model_free(model); llama_backend_free(); return 6;
        }
        std::copy(p, p + n_vocab, logits.data() + (size_t)i * n_vocab);
        llama_batch_free(batch);
    }
    std::ofstream out(out_path, std::ios::binary);
    out.write(reinterpret_cast<const char *>(logits.data()), (std::streamsize)(logits.size() * sizeof(float)));
    const uint64_t bytes = (uint64_t)logits.size() * sizeof(float);
    std::fprintf(stderr, "REFERENCE_OK vocab=%d tokens=2 bytes=%llu\n", n_vocab, (unsigned long long)bytes);
    llama_free(ctx); llama_model_free(model); llama_backend_free();
    return out.good() ? 0 : 7;
}
