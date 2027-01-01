/* Independently reparse the source header and fail closed on any mismatch. */
#include "gv3_digest.h"

int gv3_digest_verify(const wchar_t *path, const GdRec *r) {
    GdRec again;
    char hex[65];
    if (!path || !r) return 0;
    gv_zero(&again, sizeof again);
    hex[0] = 0;
    if (!gd_parse_gguf(path, &again)) return 0;
    if (!again.header_only) return 0;
    if (r->bytes != again.bytes) return 0;
    if (r->version != again.version) return 0;
    if (r->tensors != again.tensors) return 0;
    if (r->kv != again.kv) return 0;
    if (r->layers != again.layers) return 0;
    if (r->heads != again.heads) return 0;
    if (r->kv_heads != again.kv_heads) return 0;
    if (r->embd != again.embd) return 0;
    if (r->ctx != again.ctx) return 0;
    if (r->vocab != again.vocab) return 0;
    if (r->experts != again.experts) return 0;
    if (r->n_embed != again.n_embed) return 0;
    if (r->n_attn != again.n_attn) return 0;
    if (r->n_ffn != again.n_ffn) return 0;
    if (r->n_moe != again.n_moe) return 0;
    if (r->n_norm != again.n_norm) return 0;
    if (r->n_out != again.n_out) return 0;
    if (r->n_vision != again.n_vision) return 0;
    if (r->n_other != again.n_other) return 0;
    if (r->architecture[0] && again.architecture[0] && !gv_eq(r->architecture, again.architecture)) return 0;
    if (!r->architecture[0] && again.architecture[0]) return 0;
    if (r->quant[0] && again.quant[0] && !gv_eq(r->quant, again.quant)) return 0;
    if (r->hashed) {
        if (!r->digest[0] || !gd_hash_file(path, hex) || !gv_eq(r->digest, hex)) return 0;
    }
    if (r->payload_inspected) {
        GdRec pay;
        gv_zero(&pay, sizeof pay);
        pay.bytes = r->bytes;
        pay.tensors = r->tensors;
        if (!gd_inspect_gguf_payloads(path, &pay) || !pay.payload_inspected) return 0;
        if (pay.payload_bytes != r->payload_bytes) return 0;
        if (pay.payload_span != r->payload_span) return 0;
        if (pay.data_offset != r->data_offset) return 0;
        if (pay.payload_tensors != r->payload_tensors) return 0;
        if (pay.q4_blocks != r->q4_blocks) return 0;
        if (pay.layers_measured != r->layers_measured) return 0;
        if (pay.q4_nibbles != r->q4_nibbles) return 0;
        if (pay.q4_zero_weight_nibbles != r->q4_zero_weight_nibbles) return 0;
        if (!r->payload_digest[0] || !gv_eq(r->payload_digest, pay.payload_digest)) return 0;
        if (!r->layer_digest[0] || !gv_eq(r->layer_digest, pay.layer_digest)) return 0;
    }
    return 1;
}
