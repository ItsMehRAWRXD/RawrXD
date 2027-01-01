/* Encode a compact digest record and report actual retained bytes. */
#include "gv3_digest.h"

static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (*s && *n + 1 < cap) out[(*n)++] = *s++;
    out[*n] = 0;
}
static void putu(char *out, u32 cap, u32 *n, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    put(out, cap, n, t + i);
}

u32 gv3_digest_compress(const GdRec *r, char *out, u32 cap) {
    u32 n = 0;
    if (!r || !out || cap < 32) return 0;
    out[0] = 0;
    put(out, cap, &n, "GD1|");
    put(out, cap, &n, r->model_id); put(out, cap, &n, "|");
    put(out, cap, &n, r->architecture); put(out, cap, &n, "|");
    put(out, cap, &n, r->family); put(out, cap, &n, "|");
    put(out, cap, &n, r->role); put(out, cap, &n, "|");
    putu(out, cap, &n, r->bytes); put(out, cap, &n, "|");
    putu(out, cap, &n, r->layers); put(out, cap, &n, "|");
    putu(out, cap, &n, r->heads); put(out, cap, &n, "|");
    putu(out, cap, &n, r->embd); put(out, cap, &n, "|");
    putu(out, cap, &n, r->ctx); put(out, cap, &n, "|");
    putu(out, cap, &n, r->vocab); put(out, cap, &n, "|");
    putu(out, cap, &n, r->tensors); put(out, cap, &n, "|");
    putu(out, cap, &n, r->n_embed); put(out, cap, &n, ",");
    putu(out, cap, &n, r->n_attn); put(out, cap, &n, ",");
    putu(out, cap, &n, r->n_ffn); put(out, cap, &n, ",");
    putu(out, cap, &n, r->n_moe); put(out, cap, &n, ",");
    putu(out, cap, &n, r->n_norm); put(out, cap, &n, ",");
    putu(out, cap, &n, r->n_out); put(out, cap, &n, ",");
    putu(out, cap, &n, r->n_vision); put(out, cap, &n, "|");
    put(out, cap, &n, r->quant); put(out, cap, &n, "|");
    put(out, cap, &n, r->digest);
    if (r->payload_inspected && r->payload_digest[0]) {
        put(out, cap, &n, "|");
        put(out, cap, &n, r->payload_digest);
        put(out, cap, &n, "|");
        putu(out, cap, &n, r->payload_bytes);
        put(out, cap, &n, "|");
        putu(out, cap, &n, r->q4_blocks);
    }
    return n;
}
