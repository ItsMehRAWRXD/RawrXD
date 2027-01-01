/* Emit structural concepts recovered from model metadata and tensor roles. */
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

int gv3_concept_extract(GdRec *r, char *out, u32 cap, u32 *n) {
    u32 facts = 0;
    if (!r || !out || !n || cap < 32) return 0;
    *n = 0; out[0] = 0;
    if (r->architecture[0]) {
        put(out, cap, n, "concept architecture "); put(out, cap, n, r->architecture); put(out, cap, n, "\n"); facts++;
    }
    if (r->family[0]) {
        put(out, cap, n, "concept family "); put(out, cap, n, r->family); put(out, cap, n, "\n"); facts++;
    }
    if (r->tokenizer[0]) {
        put(out, cap, n, "concept tokenizer "); put(out, cap, n, r->tokenizer); put(out, cap, n, "\n"); facts++;
    }
    if (r->layers) { put(out, cap, n, "concept layers "); putu(out, cap, n, r->layers); put(out, cap, n, "\n"); facts++; }
    if (r->heads) { put(out, cap, n, "concept heads "); putu(out, cap, n, r->heads); put(out, cap, n, "\n"); facts++; }
    if (r->embd) { put(out, cap, n, "concept embedding "); putu(out, cap, n, r->embd); put(out, cap, n, "\n"); facts++; }
    if (r->ctx) { put(out, cap, n, "concept context "); putu(out, cap, n, r->ctx); put(out, cap, n, "\n"); facts++; }
    if (r->vocab) { put(out, cap, n, "concept vocab "); putu(out, cap, n, r->vocab); put(out, cap, n, "\n"); facts++; }
    if (r->experts) { put(out, cap, n, "concept experts "); putu(out, cap, n, r->experts); put(out, cap, n, "\n"); facts++; }
    if (r->quant[0]) { put(out, cap, n, "concept quantization "); put(out, cap, n, r->quant); put(out, cap, n, "\n"); facts++; }
    if (r->payload_inspected && r->payload_bytes) {
        put(out, cap, n, "concept payload_bytes "); putu(out, cap, n, r->payload_bytes); put(out, cap, n, "\n"); facts++;
    }
    if (r->payload_inspected && r->q4_blocks) {
        put(out, cap, n, "concept q4_blocks "); putu(out, cap, n, r->q4_blocks); put(out, cap, n, "\n"); facts++;
    }
    if (r->payload_inspected && r->layers_measured) {
        put(out, cap, n, "concept layers_measured "); putu(out, cap, n, r->layers_measured); put(out, cap, n, "\n"); facts++;
    }
    r->facts = facts;
    return facts != 0;
}
