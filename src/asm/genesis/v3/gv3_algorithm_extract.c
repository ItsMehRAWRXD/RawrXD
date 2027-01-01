/* Identify computational procedures implied by the source model structure. */
#include "gv3_digest.h"

static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (*s && *n + 1 < cap) out[(*n)++] = *s++;
    out[*n] = 0;
}

int gv3_algorithm_extract(GdRec *r, char *out, u32 cap, u32 *n) {
    u32 proc = 0;
    if (!r || !out || !n || cap < 32) return 0;
    *n = 0; out[0] = 0;
    if (r->n_embed || r->embd) { put(out, cap, n, "procedure token_embedding\n"); proc++; }
    if (r->n_attn || r->heads) { put(out, cap, n, "procedure multihead_attention\n"); proc++; }
    if (r->n_ffn) { put(out, cap, n, "procedure feedforward_mlp\n"); proc++; }
    if (r->n_moe || r->experts) { put(out, cap, n, "procedure expert_routing\n"); proc++; }
    if (r->n_norm) { put(out, cap, n, "procedure rms_or_layer_norm\n"); proc++; }
    if (r->n_out || r->vocab) { put(out, cap, n, "procedure vocabulary_projection\n"); proc++; }
    if (r->n_vision) { put(out, cap, n, "procedure vision_projection\n"); proc++; }
    if (r->quant[0] && !(r->quant[0] == 'F')) { put(out, cap, n, "procedure quantized_weight_decode\n"); proc++; }
    if (r->architecture[0]) { put(out, cap, n, "procedure autoregressive_decode\n"); proc++; }
    if (r->payload_inspected && r->payload_bytes) { put(out, cap, n, "procedure tensor_payload_hash\n"); proc++; }
    if (r->payload_inspected && r->q4_blocks) { put(out, cap, n, "procedure q4_block_scan\n"); proc++; }
    if (r->payload_inspected && r->layers_measured) { put(out, cap, n, "procedure layer_payload_checksum\n"); proc++; }
    r->procedures = proc;
    return proc != 0;
}
