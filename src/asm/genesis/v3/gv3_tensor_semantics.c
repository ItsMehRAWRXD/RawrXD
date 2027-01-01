/* Classify GGUF tensor names into computational roles. */
#include "gv3_digest.h"

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int hasi(const char *s, const char *p) {
    u32 i, j;
    if (!s || !p) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j] && lowc(s[i + j]) == lowc(p[j]); j++) {}
        if (!p[j]) return 1;
    }
    return 0;
}

u32 gd_tensor_role(const char *name) {
    if (!name || !name[0]) return GD_TR_OTHER;
    if (hasi(name, "mmproj") || hasi(name, "v.patch") || hasi(name, "patch_embd") ||
        hasi(name, "vision") || hasi(name, "visual") || hasi(name, "clip.vision") ||
        hasi(name, "v.blk") || hasi(name, "v.position")) return GD_TR_VISION;
    if (hasi(name, "norm") || hasi(name, "ln_") || hasi(name, "rms_norm")) return GD_TR_NORM;
    if (hasi(name, "token_embd") || hasi(name, "tok_embd") || hasi(name, "embed_tokens") ||
        hasi(name, "tok_embeddings") || hasi(name, "position_embd") || hasi(name, "embed")) return GD_TR_EMBED;
    if (hasi(name, "expert") || hasi(name, "moe") || hasi(name, "_exps") || hasi(name, "exps.") ||
        hasi(name, "ffn_gate_inp") || hasi(name, "ffn_gate_exps") || hasi(name, "ffn_down_exps") ||
        hasi(name, "ffn_up_exps")) return GD_TR_MOE;
    if (hasi(name, "attn") || hasi(name, "attention") || hasi(name, ".wq") || hasi(name, ".wk") ||
        hasi(name, ".wv") || hasi(name, ".wo") || hasi(name, "qkv") || hasi(name, "q_proj") ||
        hasi(name, "k_proj") || hasi(name, "v_proj") || hasi(name, "o_proj")) return GD_TR_ATTN;
    if (hasi(name, "ffn") || hasi(name, "mlp") || hasi(name, "ffn_up") || hasi(name, "ffn_down") ||
        hasi(name, "ffn_gate") || hasi(name, "up_proj") || hasi(name, "down_proj") ||
        hasi(name, "gate_proj") || hasi(name, "up.weight") || hasi(name, "down.weight")) return GD_TR_FFN;
    if (hasi(name, "lm_head") || hasi(name, "output.weight") || hasi(name, "output")) return GD_TR_OUT;
    return GD_TR_OTHER;
}

const char *gd_tensor_role_name(u32 role) {
    switch (role) {
    case GD_TR_EMBED: return "embed";
    case GD_TR_ATTN: return "attention";
    case GD_TR_FFN: return "ffn";
    case GD_TR_MOE: return "moe";
    case GD_TR_NORM: return "norm";
    case GD_TR_OUT: return "output";
    case GD_TR_VISION: return "vision";
    default: return "other";
    }
}

const char *gd_ggml_type(u32 type) {
    switch (type) {
    case 0: return "F32";
    case 1: return "F16";
    case 2: return "Q4_0";
    case 3: return "Q4_1";
    case 6: return "Q5_0";
    case 7: return "Q5_1";
    case 8: return "Q8_0";
    case 10: return "Q2_K";
    case 11: return "Q3_K";
    case 12: return "Q4_K";
    case 13: return "Q5_K";
    case 14: return "Q6_K";
    case 15: return "Q8_K";
    case 16: return "IQ2_XXS";
    case 17: return "IQ2_XS";
    case 18: return "IQ3_XXS";
    case 19: return "IQ1_S";
    case 20: return "IQ4_NL";
    case 21: return "IQ3_S";
    case 22: return "IQ2_S";
    case 23: return "IQ4_XS";
    case 29: return "IQ1_M";
    case 30: return "BF16";
    case 39: return "MXFP4";
    default: return "OTHER";
    }
}

u32 gd_ggml_blck(u32 type) {
    switch (type) {
    case 2: case 3: case 6: case 7: case 8: case 9: case 20: case 39: return 32;
    case 40: return 64;
    case 10: case 11: case 12: case 13: case 14: case 15:
    case 16: case 17: case 18: case 19: case 21: case 22: case 23: case 29:
    case 34: case 35: return 256;
    case 0: case 1: case 24: case 25: case 26: case 27: case 28: case 30: return 1;
    default: return 0;
    }
}

u32 gd_ggml_type_size(u32 type) {
    switch (type) {
    case 0: return 4;
    case 1: return 2;
    case 2: return 18;
    case 3: return 20;
    case 6: return 22;
    case 7: return 24;
    case 8: return 34;
    case 9: return 36;
    case 10: return 84;
    case 11: return 110;
    case 12: return 144;
    case 13: return 176;
    case 14: return 210;
    case 15: return 292;
    case 16: return 66;
    case 17: return 74;
    case 18: return 98;
    case 19: return 50;
    case 20: return 18;
    case 21: return 110;
    case 22: return 82;
    case 23: return 136;
    case 24: return 1;
    case 25: return 2;
    case 26: return 4;
    case 27: return 8;
    case 28: return 8;
    case 29: return 56;
    case 30: return 2;
    case 34: return 54;
    case 35: return 66;
    case 39: return 17;
    case 40: return 36;
    default: return 0;
    }
}

int gd_ggml_nbytes(u32 type, const u64 *ne, u32 nd, u64 *out) {
    u32 blck, tsz, i;
    u64 rows = 1, row_bytes, nbytes;
    if (out) *out = 0;
    if (!ne || !nd || nd > 8 || !out) return 0;
    blck = gd_ggml_blck(type);
    tsz = gd_ggml_type_size(type);
    if (!blck || !tsz || !ne[0]) return 0;
    if (blck > 1 && (ne[0] % blck) != 0) return 0;
    row_bytes = (ne[0] / blck) * (u64)tsz;
    if (ne[0] / blck && row_bytes / (ne[0] / blck) != tsz) return 0;
    for (i = 1; i < nd; i++) {
        if (!ne[i]) return 0;
        if (rows > (~0ull) / ne[i]) return 0;
        rows *= ne[i];
    }
    if (rows && row_bytes > (~0ull) / rows) return 0;
    nbytes = row_bytes * rows;
    *out = nbytes;
    return nbytes != 0;
}

int gv3_tensor_semantics(GdRec *r) {
    u32 i, sum;
    if (!r) return 0;
    sum = r->n_embed + r->n_attn + r->n_ffn + r->n_moe + r->n_norm + r->n_out + r->n_vision + r->n_other;
    if (!sum) {
        for (i = 0; i < r->tensors && i < GD_TENSOR_KEEP; i++) {
            u32 role = gd_tensor_role(r->tensor_name[i]);
            r->tensor_role[i] = role;
            if (role == GD_TR_EMBED) r->n_embed++;
            else if (role == GD_TR_ATTN) r->n_attn++;
            else if (role == GD_TR_FFN) r->n_ffn++;
            else if (role == GD_TR_MOE) r->n_moe++;
            else if (role == GD_TR_NORM) r->n_norm++;
            else if (role == GD_TR_OUT) r->n_out++;
            else if (role == GD_TR_VISION) r->n_vision++;
            else r->n_other++;
        }
        return 1;
    }
    for (i = 0; i < r->tensors && i < GD_TENSOR_KEEP; i++) {
        r->tensor_role[i] = gd_tensor_role(r->tensor_name[i]);
    }
    return 1;
}
