/* Native model digestion. Kernel32 only. Header parse never loads full weights. */
#ifndef GV3_DIGEST_H
#define GV3_DIGEST_H
#include "gv3.h"

#define GD_PATH 260
#define GD_ID 96
#define GD_ARCH 48
#define GD_FAM 40
#define GD_ROLE 24
#define GD_QUANT 24
#define GD_TOK 32
#define GD_NAME 80
#define GD_TENSOR_KEEP 12
#define GD_ARTMAX 512

typedef struct {
    char path[GD_PATH];
    char model_id[GD_ID];
    char architecture[GD_ARCH];
    char family[GD_FAM];
    char role[GD_ROLE];
    char quant[GD_QUANT];
    char tokenizer[GD_TOK];
    char digest[65];
    char tensor_name[GD_TENSOR_KEEP][GD_NAME];
    u32 tensor_role[GD_TENSOR_KEEP];
    u64 bytes;
    u32 version, tensors, kv, layers, heads, kv_heads, embd, ctx, vocab, experts;
    u32 n_embed, n_attn, n_ffn, n_moe, n_norm, n_out, n_vision, n_other;
    u32 n_f32, n_f16, n_q4, n_q8, n_qk, n_iq, n_mx, n_tother;
    u32 facts, rules, procedures, exceptions;
    u32 cap_observed, cap_reconstructed, cap_unresolved;
    u64 retained_bytes, unique_bytes, duplicate_bytes;
    u32 cloud, gguf, hashed, duplicate, header_only;
    u32 alignment, payload_inspected, payload_tensors, layers_measured;
    u32 q4_blocks, q4_scale_nonfinite, f32_payload_tensors, q4_payload_tensors;
    u32 q4_scale_abs_min, q4_scale_abs_max;
    u64 data_offset, payload_bytes, payload_span, file_tail_bytes;
    u64 q4_nibbles, q4_zero_weight_nibbles, q4_qs_zero_bytes;
    char payload_digest[65];
    char layer_digest[65];
    char source_kind[16];
} GdRec;

enum {
    GD_TR_OTHER, GD_TR_EMBED, GD_TR_ATTN, GD_TR_FFN, GD_TR_MOE,
    GD_TR_NORM, GD_TR_OUT, GD_TR_VISION
};

int gd_read_magic(const wchar_t *path, char magic[5], u64 *bytes);
int gd_parse_gguf(const wchar_t *path, GdRec *r);
int gd_inspect_gguf_payloads(const wchar_t *path, GdRec *r);
int gd_hash_file(const wchar_t *path, char hex[65]);
void gd_classify(GdRec *r, const char *hint);
u32 gd_tensor_role(const char *name);
const char *gd_tensor_role_name(u32 role);
const char *gd_ggml_type(u32 type);
u32 gd_ggml_blck(u32 type);
u32 gd_ggml_type_size(u32 type);
int gd_ggml_nbytes(u32 type, const u64 *ne, u32 nd, u64 *out);

int gv3_tensor_semantics(GdRec *r);
int gv3_behavior_extract(GdRec *r);
int gv3_concept_extract(GdRec *r, char *out, u32 cap, u32 *n);
int gv3_rule_extract(GdRec *r, char *out, u32 cap, u32 *n);
int gv3_algorithm_extract(GdRec *r, char *out, u32 cap, u32 *n);
int gv3_capability_diff(GdRec *r, char *out, u32 cap, u32 *n);
int gv3_knowledge_merge(GdRec *dst, const GdRec *src);
u32 gv3_digest_compress(const GdRec *r, char *out, u32 cap);
int gv3_digest_verify(const wchar_t *path, const GdRec *r);
u32 gv3_digest_receipt(const GdRec *r, char *out, u32 cap);

int gv3_model_behavior_acquire(const wchar_t *mind_root, const char *path, const GdRec *r, char *out, u32 cap);
int gv3_prog_intel_retain_rules(void);
int gv3_prog_intel_emit(const char *name, const char *lang, char *out, u32 cap);
int gv3_prog_intel_complete(const char *prefix, char *out, u32 cap);
int gv3_digest_one(const wchar_t *mind_root, const char *path, char *out, u32 cap);
int gv3_digest_inventory(const wchar_t *mind_root, const char *root, char *out, u32 cap);
int gv3_digest_scrape(const wchar_t *mind_root, const char *root, char *out, u32 cap);
int gv3_digest_reevaluate(const wchar_t *mind_root, char *out, u32 cap);
/* In-process digestive acquire/reuse/baseline measurement. Does not claim 1111X. */
int gv3_digest_1111x(const wchar_t *mind_root, const char *args, char *out, u32 cap);
void gv3_digest_1111x_load(const wchar_t *mind_root);
u32 gv3_digest_1111x_demonstrated(void);
int Gv3_DigestLearnSourceW(const wchar_t *path, const wchar_t *save_ramf);
int Gv3_DigestLoadW(const wchar_t *ramf);

/* Bounded tensor-structure analysis and compact neural feature records.
   Header/table only: never a full weight dump. Kernel32 only. */
#define GD_TENS_KEEP 512
#define GD_TNAME 96
#define GD_FEAT_VER 1

typedef struct {
    char name[GD_TNAME];
    u32 nd, typ, role;
    u64 ne[8];
    u64 offset, nbytes, elems;
} GdTensorInfo;

typedef struct {
    char path[GD_PATH];
    char architecture[GD_ARCH];
    char model_id[GD_ID];
    char identity[65];
    u32 version, tensor_count, kv_count, kept, alignment;
    u32 layers, heads, kv_heads, embd, ctx, vocab, experts;
    u32 max_nd, max_layer;
    u32 n_embed, n_attn, n_ffn, n_moe, n_norm, n_out, n_vision, n_other;
    u32 n_f32, n_f16, n_q4, n_q8, n_qk, n_iq, n_mx, n_tother;
    u64 bytes, table_end, data_offset, total_elems, total_nbytes;
    GdTensorInfo *tensor;
} GdTensorAnalysis;

typedef struct {
    char architecture[GD_ARCH];
    char model_id[GD_ID];
    char identity[65];
    u32 version, tensor_count, kv_count, kept, alignment;
    u32 layers, heads, kv_heads, embd, ctx, vocab, experts;
    u32 max_nd, max_layer;
    u32 n_embed, n_attn, n_ffn, n_moe, n_norm, n_out, n_vision, n_other;
    u32 n_f32, n_f16, n_q4, n_q8, n_qk, n_iq, n_mx, n_tother;
    u64 bytes, data_offset, total_elems, total_nbytes;
    GdTensorInfo tensor[GD_TENS_KEEP];
} GdFeature;

int gd_tensor_analyze(const wchar_t *path, GdTensorAnalysis *a);
void gd_tensor_analysis_free(GdTensorAnalysis *a);
int gd_feature_extract(const GdTensorAnalysis *a, GdFeature *f);
u32 gd_feature_encode(const GdFeature *f, char *out, u32 cap);
int gd_feature_decode(const char *text, u32 n, GdFeature *f);
int gd_feature_write(const wchar_t *path, const GdFeature *f);
int gd_feature_read(const wchar_t *path, GdFeature *f);
int gd_feature_identity_match(const GdTensorAnalysis *a, const GdFeature *f);
u32 gd_feature_recover_identity(const GdFeature *f, char *out, u32 cap);
int gd_write_minimal_gguf(const wchar_t *path);
#endif
