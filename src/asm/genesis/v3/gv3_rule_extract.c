/* Induce structural rules from recovered architecture and tensor roles. */
#include "gv3_digest.h"

static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (*s && *n + 1 < cap) out[(*n)++] = *s++;
    out[*n] = 0;
}

int gv3_rule_extract(GdRec *r, char *out, u32 cap, u32 *n) {
    u32 rules = 0;
    if (!r || !out || !n || cap < 32) return 0;
    *n = 0; out[0] = 0;
    if (r->layers && (r->n_attn || r->heads)) {
        put(out, cap, n, "rule stacked_layers_use_attention\n"); rules++;
    }
    if (r->n_ffn || r->n_moe) {
        put(out, cap, n, "rule each_layer_has_feedforward_or_experts\n"); rules++;
    }
    if (r->n_norm) {
        put(out, cap, n, "rule residual_blocks_normalize_hidden_state\n"); rules++;
    }
    if (r->n_embed && r->vocab) {
        put(out, cap, n, "rule tokens_map_through_embedding_table\n"); rules++;
    }
    if (r->experts || r->n_moe) {
        put(out, cap, n, "rule moe_routes_tokens_to_sparse_experts\n"); rules++;
    }
    if (r->n_vision) {
        put(out, cap, n, "rule vision_projector_maps_image_features\n"); rules++;
    }
    if (r->quant[0] && r->quant[0] != 'F') {
        put(out, cap, n, "rule quantized_weights_require_dequant_before_dense_math\n"); rules++;
    }
    if (r->payload_inspected && r->payload_bytes) {
        put(out, cap, n, "rule tensor_payload_bytes_follow_ggml_block_geometry\n"); rules++;
    }
    if (r->payload_inspected && r->layers_measured && r->layers && r->layers_measured == r->layers) {
        put(out, cap, n, "rule each_declared_layer_has_measured_payload_checksum\n"); rules++;
    }
    r->rules = rules;
    return rules != 0;
}
