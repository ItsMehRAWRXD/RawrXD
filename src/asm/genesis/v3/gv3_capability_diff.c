/* Compare source-model procedures against currently wired Genesis capabilities. */
#include "gv3_digest.h"

static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (*s && *n + 1 < cap) out[(*n)++] = *s++;
    out[*n] = 0;
}

int gv3_capability_diff(GdRec *r, char *out, u32 cap, u32 *n) {
    u32 miss = 0;
    if (!r || !out || !n || cap < 32) return 0;
    *n = 0; out[0] = 0;
    put(out, cap, n, "native_only fact_retention\n");
    put(out, cap, n, "native_only bounded_rule_application\n");
    put(out, cap, n, "native_only integer_math\n");
    if (r->n_embed || r->embd) { put(out, cap, n, "unresolved token_embedding\n"); miss++; }
    if (r->n_attn || r->heads) { put(out, cap, n, "unresolved multihead_attention\n"); miss++; }
    if (r->n_ffn) { put(out, cap, n, "unresolved feedforward_mlp\n"); miss++; }
    if (r->n_moe || r->experts) { put(out, cap, n, "unresolved expert_routing\n"); miss++; }
    if (r->n_norm) { put(out, cap, n, "unresolved hidden_state_normalization\n"); miss++; }
    if (r->n_out || r->vocab) { put(out, cap, n, "unresolved vocabulary_projection\n"); miss++; }
    if (r->n_vision) { put(out, cap, n, "unresolved vision_projection\n"); miss++; }
    if (r->quant[0] && r->quant[0] != 'F') { put(out, cap, n, "unresolved quantized_weight_decode\n"); miss++; }
    put(out, cap, n, "unresolved autoregressive_language_decode\n"); miss++;
    put(out, cap, n, "unresolved teacher_model_behavior_replay\n"); miss++;
    put(out, cap, n, "unresolved source_model_weight_reconstruction\n"); miss++;
    r->cap_reconstructed = 0;
    r->cap_unresolved = miss;
    r->exceptions = miss;
    return 1;
}
