/* Format the required digestion receipt fields. */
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
static void kv(char *out, u32 cap, u32 *n, const char *k, const char *v) {
    put(out, cap, n, k); put(out, cap, n, "="); put(out, cap, n, v); put(out, cap, n, "\n");
}
static void kn(char *out, u32 cap, u32 *n, const char *k, u64 v) {
    put(out, cap, n, k); put(out, cap, n, "="); putu(out, cap, n, v); put(out, cap, n, "\n");
}

u32 gv3_digest_receipt(const GdRec *r, char *out, u32 cap) {
    u32 n = 0;
    u64 unique, dupb;
    if (!r || !out || cap < 64) return 0;
    out[0] = 0;
    unique = r->duplicate ? 0 : (r->unique_bytes ? r->unique_bytes : r->bytes);
    dupb = r->duplicate ? (r->duplicate_bytes ? r->duplicate_bytes : r->bytes) : r->duplicate_bytes;
    kv(out, cap, &n, "SOURCE_KIND", r->source_kind[0] ? r->source_kind : (r->gguf ? "gguf" : "unknown"));
    kv(out, cap, &n, "SOURCE_MODEL_ID", r->model_id[0] ? r->model_id : r->path);
    kv(out, cap, &n, "SOURCE_ARCHITECTURE", r->architecture[0] ? r->architecture : "unknown");
    kn(out, cap, &n, "SOURCE_BYTES", r->bytes);
    kn(out, cap, &n, "UNIQUE_SOURCE_BYTES", unique);
    kn(out, cap, &n, "DUPLICATE_SOURCE_BYTES", dupb);
    kn(out, cap, &n, "DUPLICATE", r->duplicate);
    kn(out, cap, &n, "HEADER_PARSE_ONLY", r->header_only ? 1 : 0);
    kn(out, cap, &n, "WEIGHTS_LOADED", 0);
    kn(out, cap, &n, "PAYLOAD_INSPECTED", r->payload_inspected);
    kn(out, cap, &n, "ALIGNMENT", r->alignment);
    kn(out, cap, &n, "DATA_OFFSET", r->data_offset);
    kn(out, cap, &n, "PAYLOAD_TENSORS", r->payload_tensors);
    kn(out, cap, &n, "PAYLOAD_BYTES", r->payload_bytes);
    kn(out, cap, &n, "PAYLOAD_SPAN", r->payload_span);
    kn(out, cap, &n, "FILE_TAIL_BYTES", r->file_tail_bytes);
    kv(out, cap, &n, "PAYLOAD_DIGEST", r->payload_digest[0] ? r->payload_digest : "UNMEASURED");
    kv(out, cap, &n, "LAYER_DIGEST", r->layer_digest[0] ? r->layer_digest : "UNMEASURED");
    kn(out, cap, &n, "LAYERS_MEASURED", r->layers_measured);
    kn(out, cap, &n, "Q4_PAYLOAD_TENSORS", r->q4_payload_tensors);
    kn(out, cap, &n, "F32_PAYLOAD_TENSORS", r->f32_payload_tensors);
    kn(out, cap, &n, "OTHER_PAYLOAD_TENSORS", r->payload_tensors >= r->q4_payload_tensors + r->f32_payload_tensors ? r->payload_tensors - r->q4_payload_tensors - r->f32_payload_tensors : 0);
    kn(out, cap, &n, "Q4_BLOCKS", r->q4_blocks);
    kn(out, cap, &n, "Q4_NIBBLES", r->q4_nibbles);
    kn(out, cap, &n, "Q4_ZERO_WEIGHT_NIBBLES", r->q4_zero_weight_nibbles);
    kn(out, cap, &n, "Q4_QS_ZERO_BYTES", r->q4_qs_zero_bytes);
    kn(out, cap, &n, "Q4_SCALE_ABS_MIN_F16", r->q4_scale_abs_min);
    kn(out, cap, &n, "Q4_SCALE_ABS_MAX_F16", r->q4_scale_abs_max);
    kn(out, cap, &n, "Q4_SCALE_NONFINITE", r->q4_scale_nonfinite);
    kv(out, cap, &n, "WEIGHT_PAYLOAD", r->payload_inspected ? "MEASURED" : "UNMEASURED");
    kv(out, cap, &n, "SOURCE_MODEL_RECONSTRUCTION", "UNPROVEN");
    kn(out, cap, &n, "CAPABILITIES_OBSERVED", r->cap_observed);
    kn(out, cap, &n, "CAPABILITIES_RECONSTRUCTED", r->cap_reconstructed);
    kn(out, cap, &n, "CAPABILITIES_UNRESOLVED", r->cap_unresolved);
    kn(out, cap, &n, "RETAINED_FACTS", r->facts);
    kn(out, cap, &n, "RETAINED_RULES", r->rules);
    kn(out, cap, &n, "RETAINED_PROCEDURES", r->procedures);
    kn(out, cap, &n, "RETAINED_EXCEPTIONS", r->exceptions);
    kn(out, cap, &n, "RETAINED_BYTES", r->retained_bytes);
    kv(out, cap, &n, "INDEPENDENT_ACCURACY", "UNMEASURED");
    kv(out, cap, &n, "TEACHER_FREE_ACCURACY", "UNMEASURED");
    kv(out, cap, &n, "BEHAVIORAL_DISAGREEMENT", "UNMEASURED");
    kv(out, cap, &n, "BEHAVIOR_EVIDENCE", r->payload_inspected ? "PAYLOAD_STATS" : "METADATA");
    kv(out, cap, &n, "BEHAVIOR_ARCHITECTURE", r->architecture[0] ? r->architecture : "unmeasured");
    kn(out, cap, &n, "BEHAVIOR_LAYERS", r->layers);
    kn(out, cap, &n, "BEHAVIOR_HEADS", r->heads);
    kn(out, cap, &n, "BEHAVIOR_KV_HEADS", r->kv_heads);
    kn(out, cap, &n, "BEHAVIOR_EMBEDDING", r->embd);
    kn(out, cap, &n, "BEHAVIOR_CONTEXT", r->ctx);
    kn(out, cap, &n, "BEHAVIOR_VOCAB", r->vocab);
    kv(out, cap, &n, "BEHAVIOR_QUANT", r->quant[0] ? r->quant : "unmeasured");
    kn(out, cap, &n, "BEHAVIOR_EXPERTS", r->experts);
    kv(out, cap, &n, "FAMILY", r->family);
    kv(out, cap, &n, "ROLE", r->role);
    kv(out, cap, &n, "QUANTIZATION", r->quant[0] ? r->quant : "unknown");
    kn(out, cap, &n, "TENSORS", r->tensors);
    kn(out, cap, &n, "TENSOR_EMBED", r->n_embed);
    kn(out, cap, &n, "TENSOR_ATTN", r->n_attn);
    kn(out, cap, &n, "TENSOR_FFN", r->n_ffn);
    kn(out, cap, &n, "TENSOR_MOE", r->n_moe);
    kn(out, cap, &n, "TENSOR_NORM", r->n_norm);
    kn(out, cap, &n, "TENSOR_OUT", r->n_out);
    kn(out, cap, &n, "TENSOR_VISION", r->n_vision);
    kn(out, cap, &n, "TENSOR_OTHER", r->n_other);
    kn(out, cap, &n, "LAYERS", r->layers);
    kn(out, cap, &n, "HEADS", r->heads);
    kn(out, cap, &n, "EMBEDDING", r->embd);
    kn(out, cap, &n, "CONTEXT", r->ctx);
    kn(out, cap, &n, "VOCAB", r->vocab);
    kn(out, cap, &n, "EXPERTS", r->experts);
    kv(out, cap, &n, "TOKENIZER", r->tokenizer[0] ? r->tokenizer : "unknown");
    kv(out, cap, &n, "DIGEST", r->digest[0] ? r->digest : "UNHASHED");
    kv(out, cap, &n, "MODEL_DIGESTION", r->payload_inspected ? "PAYLOAD_MEASURED" : "HEADER_PARSED");
    kv(out, cap, &n, "INTELLIGENCE_RECONSTRUCTION", "UNPROVEN");
    kv(out, cap, &n, "RETENTION_TARGET_50MIB", "UNPROVEN");
    return n;
}
