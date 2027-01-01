/* Genesis digestion coordinator: parse source, extract, compress, retain. */
#include "gv3_digest.h"
#include "gv3_intel.h"
#include "gv3_skill_memory.h"
#include "gv3_guuru.h"
#include "gv3_hexmag300.h"
#include "gv3_acquire.h"
#include "gv3_gurre.h"
#include "gv3_telem.h"

static int rd(HANDLE h, void *p, DWORD n) {
    DWORD g = 0; return ReadFile(h, p, n, &g, 0) && g == n;
}
static int rd_u32(HANDLE h, u32 *v) { return rd(h, v, 4); }
static int rd_u64(HANDLE h, u64 *v) { return rd(h, v, 8); }
static int skip(HANDLE h, u64 n) {
    LARGE_INTEGER d; d.QuadPart = (LONGLONG)n;
    return SetFilePointerEx(h, d, 0, FILE_CURRENT) != 0;
}
static void copy_cap(char *d, u32 cap, const char *s, u32 n) {
    u32 i = 0; if (!d || !cap) return;
    while (i < n && i + 1 < cap) { d[i] = s[i]; i++; } d[i] = 0;
}
static int ends(const char *s, const char *suf) {
    u32 n = gv_len(s), m = gv_len(suf);
    return n >= m && gv_eq(s + n - m, suf);
}
static int hasi(const char *s, const char *p) {
    u32 i, j;
    if (!s || !p) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j]; j++) {
            char a = s[i + j], b = p[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
        }
        if (!p[j]) return 1;
    }
    return 0;
}

int gd_read_magic(const wchar_t *path, char magic[5], u64 *bytes) {
    HANDLE h; LARGE_INTEGER sz; char m[4];
    if (bytes) *bytes = 0;
    if (magic) { magic[0] = 0; }
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || !rd(h, m, 4)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    if (magic) { magic[0] = m[0]; magic[1] = m[1]; magic[2] = m[2]; magic[3] = m[3]; magic[4] = 0; }
    if (bytes) *bytes = (u64)sz.QuadPart;
    return 1;
}

static int read_str(HANDLE h, char *out, u32 cap) {
    u64 n = 0; char tmp[256];
    if (!rd_u64(h, &n) || n > 16 * 1024 * 1024) return 0;
    if (out && cap) out[0] = 0;
    while (n) {
        DWORD chunk = n > sizeof tmp ? (DWORD)sizeof tmp : (DWORD)n;
        if (!rd(h, tmp, chunk)) return 0;
        if (out && cap && !out[0]) copy_cap(out, cap, tmp, chunk);
        n -= chunk;
    }
    return 1;
}
static int skip_val(HANDLE h, u32 type);

static int skip_array(HANDLE h) {
    u32 et = 0; u64 n = 0, i;
    if (!rd_u32(h, &et) || !rd_u64(h, &n) || n > 100000000ull) return 0;
    for (i = 0; i < n; i++) if (!skip_val(h, et)) return 0;
    return 1;
}
static int skip_val(HANDLE h, u32 type) {
    switch (type) {
    case 0: case 1: case 7: return skip(h, 1);
    case 2: case 3: return skip(h, 2);
    case 4: case 5: case 6: return skip(h, 4);
    case 10: case 11: case 12: return skip(h, 8);
    case 8: return read_str(h, 0, 0);
    case 9: return skip_array(h);
    default: return 0;
    }
}
static int read_num(HANDLE h, u32 type, u64 *out) {
    u32 u = 0; u64 v = 0;
    if (!out) return 0;
    *out = 0;
    if (type == 4) { if (!rd_u32(h, &u)) return 0; *out = u; return 1; }
    if (type == 5) { if (!rd_u32(h, &u)) return 0; *out = (u64)(i64)(int)u; return 1; }
    if (type == 10 || type == 11) { if (!rd_u64(h, &v)) return 0; *out = v; return 1; }
    if (type == 0 || type == 1 || type == 7) { u8 b = 0; if (!rd(h, &b, 1)) return 0; *out = b; return 1; }
    return skip_val(h, type);
}

int gd_hash_file(const wchar_t *path, char hex[65]) {
    HANDLE h; GvSha s; u8 digest[32], buf[65536]; DWORD got = 0; u32 i;
    static const char *xd = "0123456789abcdef";
    if (hex) hex[0] = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    gv_sha_init(&s);
    while (ReadFile(h, buf, sizeof buf, &got, 0) && got) gv_sha_add(&s, buf, got);
    CloseHandle(h);
    gv_sha_end(&s, digest);
    if (hex) for (i = 0; i < 32; i++) { hex[i * 2] = xd[digest[i] >> 4]; hex[i * 2 + 1] = xd[digest[i] & 15]; }
    if (hex) hex[64] = 0;
    return 1;
}

void gd_classify(GdRec *r, const char *hint) {
    const char *a = r && r->architecture[0] ? r->architecture : hint;
    if (!r) return;
    if (hasi(a, "qwen")) { copy_cap(r->family, GD_FAM, "qwen", 4); }
    else if (hasi(a, "llama")) { copy_cap(r->family, GD_FAM, "llama", 5); }
    else if (hasi(a, "glm")) { copy_cap(r->family, GD_FAM, "glm", 3); }
    else if (hasi(a, "mistral")) { copy_cap(r->family, GD_FAM, "mistral", 7); }
    else if (a && a[0]) copy_cap(r->family, GD_FAM, a, gv_len(a));
    else copy_cap(r->family, GD_FAM, "unknown", 7);
    if (r->n_vision) copy_cap(r->role, GD_ROLE, "vision", 6);
    else if (r->experts || r->n_moe) copy_cap(r->role, GD_ROLE, "moe", 3);
    else copy_cap(r->role, GD_ROLE, "language", 8);
}

int gd_parse_gguf(const wchar_t *path, GdRec *r) {
    HANDLE h; char magic[4]; u32 ver = 0, kv_i; u64 nt = 0, nk = 0, i;
    LARGE_INTEGER sz;
    if (!path || !r) return 0;
    gv_zero(r, sizeof *r);
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || !rd(h, magic, 4) || magic[0] != 'G' || magic[1] != 'G' || magic[2] != 'U' || magic[3] != 'F') {
        CloseHandle(h); return 0;
    }
    r->gguf = 1; r->bytes = (u64)sz.QuadPart;
    if (!rd_u32(h, &ver) || !rd_u64(h, &nt) || !rd_u64(h, &nk) || nt > 1000000ull || nk > 1000000ull) { CloseHandle(h); return 0; }
    r->version = ver; r->tensors = (u32)nt; r->kv = (u32)nk;
    for (kv_i = 0; kv_i < (u32)nk; kv_i++) {
        char key[96]; u32 type = 0; u64 num = 0;
        if (!read_str(h, key, sizeof key) || !rd_u32(h, &type)) { CloseHandle(h); return 0; }
        if (type == 8) {
            char val[96];
            if (!read_str(h, val, sizeof val)) { CloseHandle(h); return 0; }
            if (gv_eq(key, "general.architecture")) copy_cap(r->architecture, GD_ARCH, val, gv_len(val));
            else if (gv_eq(key, "general.name")) copy_cap(r->model_id, GD_ID, val, gv_len(val));
            else if (gv_eq(key, "tokenizer.ggml.model")) copy_cap(r->tokenizer, GD_TOK, val, gv_len(val));
            else if (hasi(key, "quant") || gv_eq(key, "general.file_type")) copy_cap(r->quant, GD_QUANT, val, gv_len(val));
        } else if (type == 9) {
            u32 et = 0; u64 n = 0, j;
            if (!rd_u32(h, &et) || !rd_u64(h, &n) || n > 100000000ull) { CloseHandle(h); return 0; }
            if (gv_eq(key, "tokenizer.ggml.tokens")) r->vocab = (u32)n;
            for (j = 0; j < n; j++) if (!skip_val(h, et)) { CloseHandle(h); return 0; }
        } else if (read_num(h, type, &num)) {
            if (ends(key, ".block_count") || ends(key, ".layer_count")) r->layers = (u32)num;
            else if (ends(key, ".attention.head_count")) r->heads = (u32)num;
            else if (ends(key, ".attention.head_count_kv")) r->kv_heads = (u32)num;
            else if (ends(key, ".embedding_length")) r->embd = (u32)num;
            else if (ends(key, ".context_length")) r->ctx = (u32)num;
            else if (ends(key, ".expert_count")) r->experts = (u32)num;
            else if (gv_eq(key, "general.file_type") && !r->quant[0]) {
                const char *q = gd_ggml_type((u32)num);
                copy_cap(r->quant, GD_QUANT, q, gv_len(q));
            } else if (gv_eq(key, "general.alignment") && num) r->alignment = (u32)num;
        } else if (!skip_val(h, type)) { CloseHandle(h); return 0; }
    }
    for (i = 0; i < nt; i++) {
        char name[GD_NAME]; u32 nd = 0, typ = 0, d; u64 dim = 0, off = 0, role;
        if (!read_str(h, name, sizeof name) || !rd_u32(h, &nd) || nd > 8) { CloseHandle(h); return 0; }
        for (d = 0; d < nd; d++) if (!rd_u64(h, &dim)) { CloseHandle(h); return 0; }
        if (!rd_u32(h, &typ) || !rd_u64(h, &off)) { CloseHandle(h); return 0; }
        role = gd_tensor_role(name);
        if (i < GD_TENSOR_KEEP) {
            copy_cap(r->tensor_name[i], GD_NAME, name, gv_len(name));
            r->tensor_role[i] = (u32)role;
        }
        if (role == GD_TR_EMBED) r->n_embed++;
        else if (role == GD_TR_ATTN) r->n_attn++;
        else if (role == GD_TR_FFN) r->n_ffn++;
        else if (role == GD_TR_MOE) r->n_moe++;
        else if (role == GD_TR_NORM) r->n_norm++;
        else if (role == GD_TR_OUT) r->n_out++;
        else if (role == GD_TR_VISION) r->n_vision++;
        else r->n_other++;
        if (typ == 0) r->n_f32++;
        else if (typ == 1) r->n_f16++;
        else if (typ == 2 || typ == 3) r->n_q4++;
        else if (typ == 8) r->n_q8++;
        else if (typ >= 10 && typ <= 15) r->n_qk++;
        else if (typ >= 16 && typ <= 29) r->n_iq++;
        else if (typ == 39) r->n_mx++;
        else r->n_tother++;
        if (!r->quant[0]) copy_cap(r->quant, GD_QUANT, gd_ggml_type(typ), gv_len(gd_ggml_type(typ)));
    }
    CloseHandle(h);
    if (!r->alignment) r->alignment = 32;
    if (!r->model_id[0]) copy_cap(r->model_id, GD_ID, "unnamed", 7);
    r->header_only = 1;
    copy_cap(r->source_kind, sizeof r->source_kind, "gguf", 4);
    gd_classify(r, r->architecture);
    gv3_tensor_semantics(r);
    return r->architecture[0] != 0 || r->tensors != 0;
}

static void hex32(const u8 *digest, char hex[65]) {
    static const char *xd = "0123456789abcdef";
    u32 i;
    if (!hex) return;
    for (i = 0; i < 32; i++) { hex[i * 2] = xd[digest[i] >> 4]; hex[i * 2 + 1] = xd[digest[i] & 15]; }
    hex[64] = 0;
}

static int seek_abs(HANDLE h, u64 off) {
    LARGE_INTEGER d; d.QuadPart = (LONGLONG)off;
    return SetFilePointerEx(h, d, 0, FILE_BEGIN) != 0;
}

static int tell_abs(HANDLE h, u64 *off) {
    LARGE_INTEGER z, cur;
    z.QuadPart = 0;
    if (!off || !SetFilePointerEx(h, z, &cur, FILE_CURRENT)) return 0;
    *off = (u64)cur.QuadPart;
    return 1;
}

static u64 align_up(u64 v, u32 a) {
    u64 m;
    if (!a) return v;
    m = (u64)a - 1;
    return (v + m) & ~m;
}

static int layer_index(const char *name, u32 *layer) {
    u32 i = 0, v = 0, digits = 0;
    if (layer) *layer = 0xffffffffu;
    if (!name) return 0;
    if (!(name[0] == 'b' && name[1] == 'l' && name[2] == 'k' && name[3] == '.')) return 0;
    i = 4;
    while (name[i] >= '0' && name[i] <= '9') {
        if (v > 1000000u) return 0;
        v = v * 10u + (u32)(name[i] - '0');
        i++; digits++;
    }
    if (!digits || name[i] != '.') return 0;
    if (layer) *layer = v;
    return 1;
}

static int power2_align(u32 a) {
    return a >= 8 && (a & (a - 1)) == 0;
}

typedef struct {
    char name[96];
    u32 nd, typ, layer;
    u64 ne[8], off, nbytes;
    u8 hash[32];
} GdTen;

static int q4_scan_block(GdRec *r, const u8 *blk) {
    u32 scale, mag;
    u32 i, z = 0;
    if (!r || !blk) return 0;
    scale = (u32)blk[0] | ((u32)blk[1] << 8);
    mag = scale & 0x7fffu;
    if ((scale & 0x7c00u) == 0x7c00u) r->q4_scale_nonfinite++;
    else {
        if (!r->q4_blocks || mag < r->q4_scale_abs_min) r->q4_scale_abs_min = mag;
        if (!r->q4_blocks || mag > r->q4_scale_abs_max) r->q4_scale_abs_max = mag;
    }
    for (i = 0; i < 16; i++) {
        u8 b = blk[2 + i];
        u8 lo = (u8)(b & 15u), hi = (u8)(b >> 4);
        if (!b) z++;
        if (lo == 8) r->q4_zero_weight_nibbles++;
        if (hi == 8) r->q4_zero_weight_nibbles++;
        r->q4_nibbles += 2;
    }
    r->q4_qs_zero_bytes += z;
    r->q4_blocks++;
    return 1;
}

int gd_inspect_gguf_payloads(const wchar_t *path, GdRec *r) {
    HANDLE h;
    char magic[4];
    u32 ver = 0, kv_i, align = 32, i, j, max_layer = 0, have_layer = 0, unlayered = 0;
    u64 nt = 0, nk = 0, table_end = 0, data_off, span = 0, sum = 0;
    LARGE_INTEGER sz;
    GdTen *ten = 0;
    GvSha payload, layers, one;
    GvSha *layer_sha = 0;
    u8 digest[32], *seen = 0;
    u8 buf[65536];
    DWORD got = 0;

    if (!path || !r) return 0;
    r->payload_inspected = 0;
    r->payload_digest[0] = 0;
    r->layer_digest[0] = 0;
    r->layers_measured = 0;
    (void)ver;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || !rd(h, magic, 4) || magic[0] != 'G' || magic[1] != 'G' || magic[2] != 'U' || magic[3] != 'F') {
        CloseHandle(h); return 0;
    }
    if ((u64)sz.QuadPart != r->bytes && r->bytes) { CloseHandle(h); return 0; }
    if (!rd_u32(h, &ver) || !rd_u64(h, &nt) || !rd_u64(h, &nk) || nt > 65536ull || nk > 1000000ull) { CloseHandle(h); return 0; }
    if (r->tensors && r->tensors != (u32)nt) { CloseHandle(h); return 0; }
    for (kv_i = 0; kv_i < (u32)nk; kv_i++) {
        char key[96]; u32 type = 0; u64 num = 0;
        if (!read_str(h, key, sizeof key) || !rd_u32(h, &type)) { CloseHandle(h); return 0; }
        if (type == 8) {
            if (!read_str(h, 0, 0)) { CloseHandle(h); return 0; }
        } else if (type == 9) {
            u32 et = 0; u64 n = 0, k;
            if (!rd_u32(h, &et) || !rd_u64(h, &n) || n > 100000000ull) { CloseHandle(h); return 0; }
            for (k = 0; k < n; k++) if (!skip_val(h, et)) { CloseHandle(h); return 0; }
        } else if (read_num(h, type, &num)) {
            if (gv_eq(key, "general.alignment") && num) align = (u32)num;
        } else if (!skip_val(h, type)) { CloseHandle(h); return 0; }
    }
    if (!power2_align(align)) { CloseHandle(h); return 0; }
    ten = (GdTen *)gv_alloc((u64)nt * sizeof(GdTen));
    if (!ten) { CloseHandle(h); return 0; }
    gv_zero(ten, (u64)nt * sizeof(GdTen));
    for (i = 0; i < (u32)nt; i++) {
        u32 d;
        if (!read_str(h, ten[i].name, sizeof ten[i].name) || !rd_u32(h, &ten[i].nd) || !ten[i].nd || ten[i].nd > 8) {
            gv_free(ten); CloseHandle(h); return 0;
        }
        for (d = 0; d < ten[i].nd; d++) if (!rd_u64(h, &ten[i].ne[d])) { gv_free(ten); CloseHandle(h); return 0; }
        if (!rd_u32(h, &ten[i].typ) || !rd_u64(h, &ten[i].off)) { gv_free(ten); CloseHandle(h); return 0; }
        if ((ten[i].off % align) != 0) { gv_free(ten); CloseHandle(h); return 0; }
        if (!gd_ggml_nbytes(ten[i].typ, ten[i].ne, ten[i].nd, &ten[i].nbytes)) { gv_free(ten); CloseHandle(h); return 0; }
        if (layer_index(ten[i].name, &ten[i].layer)) {
            if (ten[i].layer > 4096u) { gv_free(ten); CloseHandle(h); return 0; }
            have_layer = 1;
            if (ten[i].layer > max_layer) max_layer = ten[i].layer;
        } else ten[i].layer = 0xffffffffu;
    }
    if (!tell_abs(h, &table_end)) { gv_free(ten); CloseHandle(h); return 0; }
    data_off = align_up(table_end, align);
    if (!data_off || data_off > (u64)sz.QuadPart) { gv_free(ten); CloseHandle(h); return 0; }
    for (i = 0; i < (u32)nt; i++) {
        u64 abs, end;
        if (data_off > (~0ull) - ten[i].off) { gv_free(ten); CloseHandle(h); return 0; }
        abs = data_off + ten[i].off;
        if (ten[i].nbytes > (~0ull) - abs) { gv_free(ten); CloseHandle(h); return 0; }
        end = abs + ten[i].nbytes;
        if (end > (u64)sz.QuadPart) { gv_free(ten); CloseHandle(h); return 0; }
        if (ten[i].off + ten[i].nbytes > span) span = ten[i].off + ten[i].nbytes;
        sum += ten[i].nbytes;
        for (j = 0; j < i; j++) {
            u64 a0 = ten[j].off, a1 = ten[j].off + ten[j].nbytes;
            u64 b0 = ten[i].off, b1 = ten[i].off + ten[i].nbytes;
            if (a0 < b1 && b0 < a1) { gv_free(ten); CloseHandle(h); return 0; }
        }
    }
    if (have_layer) {
        layer_sha = (GvSha *)gv_alloc(((u64)max_layer + 1ull) * sizeof(GvSha));
        seen = (u8 *)gv_alloc((u64)max_layer + 1ull);
        if (!layer_sha || !seen) { gv_free(layer_sha); gv_free(seen); gv_free(ten); CloseHandle(h); return 0; }
        for (i = 0; i <= max_layer; i++) { gv_sha_init(&layer_sha[i]); seen[i] = 0; }
    }
    gv_sha_init(&payload);
    gv_sha_init(&one);
    r->q4_blocks = 0; r->q4_scale_nonfinite = 0; r->q4_scale_abs_min = 0; r->q4_scale_abs_max = 0;
    r->q4_nibbles = 0; r->q4_zero_weight_nibbles = 0; r->q4_qs_zero_bytes = 0;
    r->f32_payload_tensors = 0; r->q4_payload_tensors = 0;
    for (i = 0; i < (u32)nt; i++) {
        u64 left = ten[i].nbytes, abs = data_off + ten[i].off;
        u8 qcarry[18]; u32 qn = 0;
        if (!seek_abs(h, abs)) { gv_free(layer_sha); gv_free(seen); gv_free(ten); CloseHandle(h); return 0; }
        gv_sha_init(&one);
        if (ten[i].typ == 2) r->q4_payload_tensors++;
        if (ten[i].typ == 0) r->f32_payload_tensors++;
        while (left) {
            DWORD chunk = left > sizeof buf ? (DWORD)sizeof buf : (DWORD)left;
            u32 p = 0;
            if (!ReadFile(h, buf, chunk, &got, 0) || got != chunk) {
                gv_free(layer_sha); gv_free(seen); gv_free(ten); CloseHandle(h); return 0;
            }
            gv_sha_add(&one, buf, chunk);
            gv_sha_add(&payload, buf, chunk);
            if (ten[i].typ == 2) {
                while (p < chunk) {
                    u32 need = 18u - qn;
                    u32 take = (chunk - p) < need ? (chunk - p) : need;
                    u32 t;
                    for (t = 0; t < take; t++) qcarry[qn + t] = buf[p + t];
                    qn += take; p += take;
                    if (qn == 18) { q4_scan_block(r, qcarry); qn = 0; }
                }
            }
            left -= chunk;
        }
        if (ten[i].typ == 2 && qn) { gv_free(layer_sha); gv_free(seen); gv_free(ten); CloseHandle(h); return 0; }
        gv_sha_end(&one, ten[i].hash);
        if (ten[i].layer != 0xffffffffu && layer_sha) {
            gv_sha_add(&layer_sha[ten[i].layer], ten[i].name, gv_len(ten[i].name));
            gv_sha_add(&layer_sha[ten[i].layer], ten[i].hash, 32);
            seen[ten[i].layer] = 1;
        } else unlayered++;
    }
    CloseHandle(h);
    gv_sha_end(&payload, digest);
    hex32(digest, r->payload_digest);
    gv_sha_init(&layers);
    if (layer_sha && seen) {
        for (i = 0; i <= max_layer; i++) {
            u8 lh[32];
            u8 idx[4];
            if (!seen[i]) continue;
            gv_sha_end(&layer_sha[i], lh);
            idx[0] = (u8)(i); idx[1] = (u8)(i >> 8); idx[2] = (u8)(i >> 16); idx[3] = (u8)(i >> 24);
            gv_sha_add(&layers, idx, 4);
            gv_sha_add(&layers, lh, 32);
            r->layers_measured++;
        }
    }
    for (i = 0; i < (u32)nt; i++) {
        if (ten[i].layer == 0xffffffffu) {
            gv_sha_add(&layers, ten[i].name, gv_len(ten[i].name));
            gv_sha_add(&layers, ten[i].hash, 32);
        }
    }
    gv_sha_end(&layers, digest);
    hex32(digest, r->layer_digest);
    r->alignment = align;
    r->data_offset = data_off;
    r->payload_tensors = (u32)nt;
    r->payload_bytes = sum;
    r->payload_span = span;
    r->file_tail_bytes = (u64)sz.QuadPart - (data_off + span);
    r->payload_inspected = 1;
    r->header_only = 0;
    gv_free(layer_sha);
    gv_free(seen);
    gv_free(ten);
    (void)unlayered;
    return r->payload_digest[0] && r->payload_bytes != 0;
}

static int tokch(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}
static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

static int c_id0(char c) {
    c = lowc(c);
    return (c >= 'a' && c <= 'z') || c == '_';
}
static int c_id(char c) {
    c = lowc(c);
    return c_id0(c) || (c >= '0' && c <= '9');
}
static int c_type(const char *w) {
    return gv_eq(w, "int") || gv_eq(w, "long") || gv_eq(w, "short") || gv_eq(w, "void") ||
           gv_eq(w, "i64") || gv_eq(w, "u32") || gv_eq(w, "bool") || gv_eq(w, "unsigned");
}
static void c_skip(const char *text, u32 bytes, u32 *i) {
    while (*i < bytes) {
        while (*i < bytes && (text[*i] == ' ' || text[*i] == '\t' || text[*i] == '\r' || text[*i] == '\n')) (*i)++;
        if (*i + 1 < bytes && text[*i] == '/' && text[*i + 1] == '/') {
            *i += 2;
            while (*i < bytes && text[*i] != '\n') (*i)++;
            continue;
        }
        if (*i + 1 < bytes && text[*i] == '/' && text[*i + 1] == '*') {
            *i += 2;
            while (*i + 1 < bytes && !(text[*i] == '*' && text[*i + 1] == '/')) (*i)++;
            if (*i + 1 < bytes) *i += 2;
            continue;
        }
        break;
    }
}
static int c_word(const char *text, u32 bytes, u32 *i, char *w, u32 cap) {
    u32 k = 0;
    c_skip(text, bytes, i);
    if (*i >= bytes || !c_id0(text[*i])) { if (w && cap) w[0] = 0; return 0; }
    while (*i < bytes && c_id(text[*i]) && k + 1 < cap) w[k++] = lowc(text[(*i)++]);
    w[k] = 0;
    return k != 0;
}
static int already_rule(const char *block, const char *name) {
    char key[48];
    u32 n = 0, i = 0;
    key[n++] = 'r'; key[n++] = 'u'; key[n++] = 'l'; key[n++] = 'e'; key[n++] = ' ';
    while (name[i] && n + 1 < sizeof key) key[n++] = name[i++];
    if (n + 1 < sizeof key) key[n++] = '(';
    key[n] = 0;
    return hasi(block, key);
}
static u32 digest_c_functions(const char *text, u32 bytes, char *block, u32 cap, u32 n, u32 *rules) {
    u32 i = 0;
    if (!text || !block) return n;
    while (i < bytes) {
        char w[32], name[32], args[48], formula[160];
        u32 an = 0, fn = 0, save;
        int saw_type = 0;
        c_skip(text, bytes, &i);
        if (i >= bytes) break;
        save = i;
        if (!c_word(text, bytes, &i, w, sizeof w)) { i = save + 1; continue; }
        while (c_type(w)) {
            saw_type = 1;
            if (!c_word(text, bytes, &i, w, sizeof w)) break;
        }
        if (!saw_type || !w[0] || c_type(w)) continue;
        copy_cap(name, sizeof name, w, gv_len(w));
        c_skip(text, bytes, &i);
        if (i >= bytes || text[i] != '(') continue;
        i++;
        args[0] = 0;
        for (;;) {
            char t[32], a[32];
            c_skip(text, bytes, &i);
            if (i < bytes && text[i] == ')') { i++; break; }
            if (!c_word(text, bytes, &i, t, sizeof t)) return n;
            while (c_type(t)) {
                if (!c_word(text, bytes, &i, t, sizeof t)) return n;
            }
            copy_cap(a, sizeof a, t, gv_len(t));
            if (an && an + 1 < sizeof args) args[an++] = ',';
            {
                u32 z = 0;
                while (a[z] && an + 1 < sizeof args) args[an++] = a[z++];
            }
            args[an] = 0;
            c_skip(text, bytes, &i);
            if (i < bytes && text[i] == ',') { i++; continue; }
            if (i < bytes && text[i] == ')') { i++; break; }
            return n;
        }
        c_skip(text, bytes, &i);
        if (i >= bytes || text[i] != '{') continue;
        i++;
        c_skip(text, bytes, &i);
        if (!c_word(text, bytes, &i, w, sizeof w) || !gv_eq(w, "return")) continue;
        c_skip(text, bytes, &i);
        while (i < bytes && text[i] != ';' && text[i] != '}' && fn + 1 < sizeof formula) {
            if (text[i] != ' ' && text[i] != '\t' && text[i] != '\r' && text[i] != '\n')
                formula[fn++] = text[i];
            i++;
        }
        formula[fn] = 0;
        if (i >= bytes || text[i] != ';' || !formula[0] || already_rule(block, name)) continue;
        i++;
        c_skip(text, bytes, &i);
        if (i >= bytes || text[i] != '}') continue;
        {
            const char *p = "rule "; u32 z = 0;
            while (p[z] && n + 1 < cap) block[n++] = p[z++];
            z = 0; while (name[z] && n + 1 < cap) block[n++] = name[z++];
            if (n + 1 < cap) block[n++] = '(';
            z = 0; while (args[z] && n + 1 < cap) block[n++] = args[z++];
            if (n + 1 < cap) block[n++] = ')';
            if (n + 1 < cap) block[n++] = '=';
            z = 0; while (formula[z] && n + 1 < cap) block[n++] = formula[z++];
            if (n + 1 < cap) block[n++] = '\n';
            p = "procedure "; z = 0;
            while (p[z] && n + 1 < cap) block[n++] = p[z++];
            z = 0; while (name[z] && n + 1 < cap) block[n++] = name[z++];
            if (n + 1 < cap) block[n++] = '\n';
            if (rules) (*rules)++;
        }
    }
    block[n] = 0;
    return n;
}

static u32 digest_document(const char *text, u32 bytes, char *block, u32 cap) {
    u32 n = 0, facts = 0, rules = 0, i = 0;
    char prev[48], prev2[48], word[48];
    prev[0] = prev2[0] = 0;
    if (!text || !block || cap < 32) return 0;
    block[0] = 0;
    while (i < bytes) {
        u32 k = 0;
        while (i < bytes && !tokch(text[i])) i++;
        if (i >= bytes) break;
        while (i < bytes && tokch(text[i]) && k + 1 < sizeof word) word[k++] = lowc(text[i++]);
        while (i < bytes && tokch(text[i])) i++;
        word[k] = 0;
        if (prev[0] && prev2[0] && prev[0] == 'i' && prev[1] == 's' && !prev[2] && word[0] >= '0' && word[0] <= '9') {
            const char *p = "fact "; u32 z = 0;
            while (p[z] && n + 1 < cap) block[n++] = p[z++];
            z = 0; while (prev2[z] && n + 1 < cap) block[n++] = prev2[z++];
            if (n + 1 < cap) block[n++] = ' ';
            z = 0; while (word[z] && n + 1 < cap) block[n++] = word[z++];
            if (n + 1 < cap) block[n++] = '\n';
            facts++;
        }
        copy_cap(prev2, sizeof prev2, prev, gv_len(prev));
        copy_cap(prev, sizeof prev, word, gv_len(word));
    }
    i = 0;
    while (i < bytes) {
        char name[32], val[32];
        u32 k = 0, vn = 0;
        while (i < bytes && !tokch(text[i])) i++;
        if (i >= bytes) break;
        while (i < bytes && tokch(text[i]) && k + 1 < sizeof name) name[k++] = lowc(text[i++]);
        while (i < bytes && tokch(text[i])) i++;
        name[k] = 0;
        while (i < bytes && (text[i] == ' ' || text[i] == '\t')) i++;
        if (name[0] && i < bytes && text[i] == '=' && (i + 1 >= bytes || text[i + 1] != '=')) {
            i++;
            while (i < bytes && (text[i] == ' ' || text[i] == '\t')) i++;
            if (i < bytes && text[i] == '-') { if (vn + 1 < sizeof val) val[vn++] = text[i++]; }
            while (i < bytes && text[i] >= '0' && text[i] <= '9' && vn + 1 < sizeof val) val[vn++] = text[i++];
            val[vn] = 0;
            if (val[0] && (val[0] != '-' || val[1])) {
                const char *p = "fact "; u32 z = 0;
                while (p[z] && n + 1 < cap) block[n++] = p[z++];
                z = 0; while (name[z] && n + 1 < cap) block[n++] = name[z++];
                if (n + 1 < cap) block[n++] = ' ';
                z = 0; while (val[z] && n + 1 < cap) block[n++] = val[z++];
                if (n + 1 < cap) block[n++] = '\n';
                facts++;
            }
        }
    }
    i = 0;
    while (i + 4 < bytes) {
        char name[32], val[32];
        u32 k = 0, vn = 0, j;
        if (text[i] != '"') { i++; continue; }
        j = i + 1;
        while (j < bytes && text[j] != '"' && k + 1 < sizeof name) name[k++] = lowc(text[j++]);
        name[k] = 0;
        if (j >= bytes || text[j] != '"' || !name[0]) { i++; continue; }
        j++;
        while (j < bytes && (text[j] == ' ' || text[j] == '\t')) j++;
        if (j >= bytes || text[j] != ':') { i++; continue; }
        j++;
        while (j < bytes && (text[j] == ' ' || text[j] == '\t')) j++;
        if (j < bytes && text[j] == '-') { if (vn + 1 < sizeof val) val[vn++] = text[j++]; }
        while (j < bytes && text[j] >= '0' && text[j] <= '9' && vn + 1 < sizeof val) val[vn++] = text[j++];
        val[vn] = 0;
        if (val[0] && (val[0] != '-' || val[1])) {
            const char *p = "fact "; u32 z = 0;
            while (p[z] && n + 1 < cap) block[n++] = p[z++];
            z = 0; while (name[z] && n + 1 < cap) block[n++] = name[z++];
            if (n + 1 < cap) block[n++] = ' ';
            z = 0; while (val[z] && n + 1 < cap) block[n++] = val[z++];
            if (n + 1 < cap) block[n++] = '\n';
            facts++;
            i = j;
            continue;
        }
        i++;
    }
    i = 0;
    while (i < bytes) {
        char name[32], args[48], formula[160], exceptn[32], a[24], b[24], r[24];
        u32 k = 0, an = 0, fn = 0;
        while (i < bytes && !tokch(text[i])) i++;
        if (i >= bytes) break;
        while (i < bytes && tokch(text[i]) && k + 1 < sizeof name) name[k++] = lowc(text[i++]);
        while (i < bytes && tokch(text[i])) i++;
        name[k] = 0;
        while (i < bytes && (text[i] == ' ' || text[i] == '\t')) i++;
        if (gv_eq(name, "except") && i < bytes && tokch(text[i])) {
            k = 0; while (i < bytes && tokch(text[i]) && k + 1 < sizeof exceptn) exceptn[k++] = lowc(text[i++]);
            exceptn[k] = 0;
            while (i < bytes && !tokch(text[i]) && text[i] != '\n') i++;
            k = 0; while (i < bytes && tokch(text[i]) && k + 1 < sizeof a) a[k++] = text[i++];
            a[k] = 0;
            while (i < bytes && !tokch(text[i]) && text[i] != '\n') i++;
            k = 0; while (i < bytes && tokch(text[i]) && k + 1 < sizeof b) b[k++] = text[i++];
            b[k] = 0;
            while (i < bytes && !tokch(text[i]) && text[i] != '\n') i++;
            k = 0; while (i < bytes && tokch(text[i]) && k + 1 < sizeof r) r[k++] = text[i++];
            r[k] = 0;
            if (exceptn[0] && a[0] && r[0]) {
                const char *p = "exception "; u32 z = 0;
                while (p[z] && n + 1 < cap) block[n++] = p[z++];
                z = 0; while (exceptn[z] && n + 1 < cap) block[n++] = exceptn[z++];
                if (n + 1 < cap) block[n++] = ' ';
                z = 0; while (a[z] && n + 1 < cap) block[n++] = a[z++];
                if (b[0]) {
                    if (n + 1 < cap) block[n++] = ' ';
                    z = 0; while (b[z] && n + 1 < cap) block[n++] = b[z++];
                }
                if (n + 1 < cap) block[n++] = ' ';
                z = 0; while (r[z] && n + 1 < cap) block[n++] = r[z++];
                if (n + 1 < cap) block[n++] = '\n';
            }
            continue;
        }
        if (i < bytes && text[i] == '(') {
            i++;
            while (i < bytes && text[i] != ')' && an + 1 < sizeof args) {
                if (text[i] != ' ' && text[i] != '\t') args[an++] = lowc(text[i]);
                i++;
            }
            args[an] = 0;
            if (i < bytes && text[i] == ')') i++;
            while (i < bytes && (text[i] == ' ' || text[i] == '\t')) i++;
            if (i < bytes && text[i] == '=') {
                i++;
                while (i < bytes && (text[i] == ' ' || text[i] == '\t')) i++;
                while (i < bytes && text[i] != '\n' && text[i] != '\r' && fn + 1 < sizeof formula) {
                    if (text[i] != ' ' && text[i] != '\t') formula[fn++] = text[i];
                    i++;
                }
                formula[fn] = 0;
                if (name[0] && formula[0]) {
                    const char *p = "rule "; u32 z = 0;
                    while (p[z] && n + 1 < cap) block[n++] = p[z++];
                    z = 0; while (name[z] && n + 1 < cap) block[n++] = name[z++];
                    if (n + 1 < cap) block[n++] = '(';
                    z = 0; while (args[z] && n + 1 < cap) block[n++] = args[z++];
                    if (n + 1 < cap) block[n++] = ')';
                    if (n + 1 < cap) block[n++] = '=';
                    z = 0; while (formula[z] && n + 1 < cap) block[n++] = formula[z++];
                    if (n + 1 < cap) block[n++] = '\n';
                    p = "procedure "; z = 0;
                    while (p[z] && n + 1 < cap) block[n++] = p[z++];
                    z = 0; while (name[z] && n + 1 < cap) block[n++] = name[z++];
                    if (n + 1 < cap) block[n++] = '\n';
                    rules++;
                }
            }
        }
    }
    n = digest_c_functions(text, bytes, block, cap, n, &rules);
    {
        /* Retain distinctive document tokens so entity queries can reconstruct
           the facts extracted from the same source. Digesting X is N still
           stores fact names; source tokens keep names such as document
           entities that never appear on those fact lines. */
        static const char *stop[] = {
            "the", "and", "for", "with", "from", "that", "this", "are", "was",
            "were", "have", "has", "had", "not", "but", "you", "your", 0
        };
        u32 seen = 0;
        char seenw[32][48];
        const char *p = "source";
        u32 z = 0;
        while (p[z] && n + 1 < cap) block[n++] = p[z++];
        i = 0;
        while (i < bytes && seen < 32) {
            u32 k = 0, skip = 0, dup = 0, s;
            while (i < bytes && !tokch(text[i])) i++;
            if (i >= bytes) break;
            while (i < bytes && tokch(text[i]) && k + 1 < sizeof word) word[k++] = lowc(text[i++]);
            while (i < bytes && tokch(text[i])) i++;
            word[k] = 0;
            if (k < 3) continue;
            if (word[0] >= '0' && word[0] <= '9') continue;
            for (s = 0; stop[s]; s++) if (gv_eq(word, stop[s])) { skip = 1; break; }
            if (skip) continue;
            for (s = 0; s < seen; s++) if (gv_eq(seenw[s], word)) { dup = 1; break; }
            if (dup) continue;
            copy_cap(seenw[seen], sizeof seenw[seen], word, k);
            seen++;
            if (n + 1 < cap) block[n++] = ' ';
            z = 0; while (word[z] && n + 1 < cap) block[n++] = word[z++];
        }
        if (n + 1 < cap) block[n++] = '\n';
    }
    {
        const char *p = "digested_facts "; u32 z = 0; char t[16]; int ti = 15; u32 v = facts;
        while (p[z] && n + 1 < cap) block[n++] = p[z++];
        t[15] = 0; do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        z = (u32)ti; while (t[z] && n + 1 < cap) block[n++] = t[z++];
        if (n + 1 < cap) block[n++] = '\n';
        p = "digested_rules "; z = 0; v = rules; ti = 15; t[15] = 0;
        while (p[z] && n + 1 < cap) block[n++] = p[z++];
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        z = (u32)ti; while (t[z] && n + 1 < cap) block[n++] = t[z++];
        if (n + 1 < cap) block[n++] = '\n';
    }
    block[n] = 0;
    return n;
}

static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}

static u64 retained_total(void) {
    return gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes();
}

static int persist_room(u64 extra) {
    if (retained_total() > 52428800ull) return 0;
    if (extra > 52428800ull - retained_total()) return 0;
    return gv3_intel_room(extra);
}

static int persist_sealed(void) {
    return retained_total() <= 52428800ull && gv3_intel_physical_bytes() <= 52428800ull;
}

static void join_root_leaf(wchar_t *out, u32 cap, const wchar_t *root, const wchar_t *leaf) {
    u32 i = 0, k = 0;
    if (!out || !cap) return;
    out[0] = 0;
    if (!root) return;
    while (root[i] && i + 1 < cap) { out[i] = root[i]; i++; }
    if (i && out[i - 1] != L'\\' && out[i - 1] != L'/' && i + 1 < cap) out[i++] = L'\\';
    while (leaf && leaf[k] && i + 1 < cap) out[i++] = leaf[k++];
    out[i] = 0;
}

static int intel_has_text(const char *needle) {
    char *text;
    u32 n = 0, i, m;
    if (!needle || !needle[0]) return 0;
    text = gv3_intel_load(&n);
    if (!text) return 0;
    m = gv_len(needle);
    for (i = 0; i + m <= n; i++) {
        u32 k = 0;
        while (k < m && text[i + k] == needle[k]) k++;
        if (k == m) { gv_free(text); return 1; }
    }
    gv_free(text);
    return 0;
}

static int checkpoint_has(const wchar_t *root, const char *hex) {
    wchar_t path[MAX_PATH];
    char *text;
    u32 n = 0, i;
    if (!root || !hex || !hex[0]) return 0;
    join_root_leaf(path, MAX_PATH, root, L"digest.chk");
    text = gv_read(path, 1u << 20, &n);
    if (!text) return 0;
    for (i = 0; i + 64 <= n; i++) {
        u32 k = 0;
        while (k < 64 && text[i + k] == hex[k]) k++;
        if (k == 64) { gv_free(text); return 1; }
    }
    gv_free(text);
    return 0;
}

static int checkpoint_add(const wchar_t *root, const char *hex) {
    wchar_t path[MAX_PATH];
    HANDLE h;
    DWORD wr = 0;
    char line[68];
    u32 i = 0, oldn = 0;
    char *old;
    if (!root || !hex || gv_len(hex) < 64) return 0;
    if (checkpoint_has(root, hex)) return 1;
    if (!persist_room(65ull)) return 0;
    join_root_leaf(path, MAX_PATH, root, L"digest.chk");
    old = gv_read(path, 1u << 20, &oldn);
    while (hex[i] && i < 64) { line[i] = hex[i]; i++; }
    line[i++] = '\n';
    h = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) { gv_free(old); return 0; }
    if (!WriteFile(h, line, i, &wr, 0) || wr != i) { CloseHandle(h); gv_free(old); return 0; }
    CloseHandle(h);
    if (!persist_sealed()) {
        if (old && oldn) gv_write(path, old, oldn);
        else DeleteFileW(path);
        gv_free(old);
        return 0;
    }
    gv_free(old);
    return 1;
}

static int digest_safetensors(const wchar_t *mind_root, const char *path, const wchar_t *w, u64 bytes, char *out, u32 cap) {
    HANDLE h;
    u64 hlen = 0, i, payload_bytes = 0;
    char *hdr, hex[65], first[80], block[2048], receipt[1024], payload_hex[65];
    u32 n = 0, tensors = 0, fn = 0;
    DWORD rdn = 0, got = 0;
    LARGE_INTEGER sz;
    GvSha payload;
    u8 digest[32], buf[65536];
    if (!w || !path) return 0;
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 10) { CloseHandle(h); return 0; }
    if (!rd_u64(h, &hlen) || hlen < 2 || hlen > (1u << 20) || (u64)sz.QuadPart < 8ull + hlen) { CloseHandle(h); return 0; }
    hdr = (char *)gv_alloc(hlen + 1);
    if (!hdr || !ReadFile(h, hdr, (DWORD)hlen, &rdn, 0) || rdn != (DWORD)hlen) {
        gv_free(hdr); CloseHandle(h); return 0;
    }
    hdr[hlen] = 0;
    if (hdr[0] != '{') { gv_free(hdr); CloseHandle(h); return 0; }
    first[0] = 0;
    for (i = 0; i + 6 < hlen; i++) {
        if (hdr[i] == '"' && hdr[i + 1] == 'd' && hdr[i + 2] == 't' && hdr[i + 3] == 'y' &&
            hdr[i + 4] == 'p' && hdr[i + 5] == 'e' && hdr[i + 6] == '"') tensors++;
    }
    i = 0;
    while (i < hlen && hdr[i] != '"') i++;
    if (i < hlen && hdr[i] == '"') i++;
    while (i < hlen && hdr[i] != '"' && fn + 1 < sizeof first) first[fn++] = hdr[i++];
    first[fn] = 0;
    gv_free(hdr);
    if (!tensors) { CloseHandle(h); return 0; }
    payload_bytes = (u64)sz.QuadPart - 8ull - hlen;
    if (!payload_bytes) { CloseHandle(h); return 0; }
    gv_sha_init(&payload);
    while (ReadFile(h, buf, sizeof buf, &got, 0) && got) {
        gv_sha_add(&payload, buf, got);
    }
    CloseHandle(h);
    gv_sha_end(&payload, digest);
    hex32(digest, payload_hex);
    if (!payload_hex[0]) return 0;
    hex[0] = 0;
    if (!gd_hash_file(w, hex) || !hex[0]) return 0;
    n = 0; block[0] = 0;
    put(block, sizeof block, &n, "REC model "); put(block, sizeof block, &n, path); put(block, sizeof block, &n, "\n");
    put(block, sizeof block, &n, "concept architecture safetensors\n");
    put(block, sizeof block, &n, "concept tensors ");
    {
        char t[16]; int ti = 15; u32 v = tensors; t[15] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(block, sizeof block, &n, t + ti);
    }
    put(block, sizeof block, &n, "\n");
    if (first[0] && first[0] != '_') {
        put(block, sizeof block, &n, "concept tensor "); put(block, sizeof block, &n, first); put(block, sizeof block, &n, "\n");
    }
    put(block, sizeof block, &n, "concept payload_bytes ");
    {
        char t[24]; int ti = 23; u64 v = payload_bytes; t[23] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(block, sizeof block, &n, t + ti);
    }
    put(block, sizeof block, &n, "\nconcept payload_digest ");
    put(block, sizeof block, &n, payload_hex);
    put(block, sizeof block, &n, "\nnative_only payload-structure\n");
    put(block, sizeof block, &n, "unresolved computational-behavior\n");
    put(block, sizeof block, &n, "ENDREC\n");
    if (intel_has_text(block)) {
        n = 0;
        put(out, cap, &n, "SOURCE_KIND=safetensors\nGREED_DUPLICATE=1\nWEIGHTS_LOADED=0\n");
        put(out, cap, &n, "INTELLIGENCE_RECONSTRUCTION=PAYLOAD_VERIFIED\nBEHAVIOR=UNPROVEN\n");
        return 1;
    }
    if (!persist_room((u64)n + 65ull)) return 0;
    if (!gv3_intel_append(block, n)) return 0;
    if (mind_root && !checkpoint_add(mind_root, hex)) return 0;
    n = 0;
    put(receipt, sizeof receipt, &n, "SOURCE_KIND=safetensors\nDIGEST_COORDINATOR=ACTIVE\n");
    put(receipt, sizeof receipt, &n, "MODEL_DIGESTION=PAYLOAD_MEASURED\nWEIGHTS_LOADED=0\nHEADER_PARSE_ONLY=0\n");
    put(receipt, sizeof receipt, &n, "PAYLOAD_BYTES=");
    {
        char t[24]; int ti = 23; u64 v = payload_bytes; t[23] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(receipt, sizeof receipt, &n, t + ti);
    }
    put(receipt, sizeof receipt, &n, "\nPAYLOAD_DIGEST=");
    put(receipt, sizeof receipt, &n, payload_hex);
    put(receipt, sizeof receipt, &n, "\nBEHAVIOR=UNPROVEN\nINTELLIGENCE_RECONSTRUCTION=PAYLOAD_VERIFIED\n");
    {
        char l3[768];
        GdRec rec;
        l3[0] = 0;
        gv_zero(&rec, sizeof rec);
        rec.tensors = tensors;
        rec.payload_inspected = 1;
        rec.payload_bytes = payload_bytes;
        rec.gguf = 0;
        copy_cap(rec.payload_digest, sizeof rec.payload_digest, payload_hex, 64);
        if (gv3_model_behavior_acquire(mind_root, path, &rec, l3, sizeof l3) && l3[0] &&
            hasi(l3, "L3_LEARNED_BEHAVIOR=ACQUIRED")) {
            put(receipt, sizeof receipt, &n, l3);
        }
    }
    copy_cap(out, cap, receipt, n);
    (void)bytes;
    return persist_sealed();
}

int gv3_digest_one(const wchar_t *mind_root, const char *path, char *out, u32 cap) {
    wchar_t *w; char magic[5]; u64 bytes = 0; u32 n = 0;
    GdRec rec; char concepts[1024], rules[1024], algs[1024], diff[1024], compact[768], receipt[6144], block[8192];
    u32 cn = 0, rn = 0, an = 0, dn = 0;
    DWORD attr;
    if (out && cap) out[0] = 0;
    if (!path || !path[0]) return 0;
    if (mind_root) {
        gv3_intel_bind(mind_root);
        gv3_correct_bind(mind_root);
        gv3_acquire_bind(mind_root);
    }
    w = gv_wide(path);
    if (!w) return 0;
    attr = GetFileAttributesW(w);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        gv_free(w);
        return gv3_digest_inventory(mind_root, path, out, cap);
    }
    if (!gd_read_magic(w, magic, &bytes)) { gv_free(w); return 0; }
    if (magic[0] == 'G' && magic[1] == 'G' && magic[2] == 'U' && magic[3] == 'F') {
        if (!gd_parse_gguf(w, &rec)) { gv_free(w); return 0; }
        copy_cap(rec.path, GD_PATH, path, gv_len(path));
        rec.bytes = bytes;
        rec.duplicate = 0;
        rec.unique_bytes = bytes;
        rec.duplicate_bytes = 0;
        if (!gd_hash_file(w, rec.digest) || !rec.digest[0]) { gv_free(w); return 0; }
        rec.hashed = 1;
        {
            wchar_t *wpay = gv_wide(path);
            if (!wpay || !gd_inspect_gguf_payloads(wpay, &rec) || !rec.payload_inspected) { gv_free(wpay); gv_free(w); return 0; }
            gv_free(wpay);
        }
        gv_free(w);
        if (rec.header_only || !rec.payload_inspected) return 0;
        gv3_behavior_extract(&rec);
        gv3_concept_extract(&rec, concepts, sizeof concepts, &cn);
        gv3_rule_extract(&rec, rules, sizeof rules, &rn);
        gv3_algorithm_extract(&rec, algs, sizeof algs, &an);
        gv3_capability_diff(&rec, diff, sizeof diff, &dn);
        rec.retained_bytes = gv3_digest_compress(&rec, compact, sizeof compact);
        {
            wchar_t *w2 = gv_wide(path);
            if (!w2 || !gv3_digest_verify(w2, &rec)) { gv_free(w2); return 0; }
            gv_free(w2);
        }
        gv3_digest_receipt(&rec, receipt, sizeof receipt);
        n = 0; block[0] = 0;
        put(block, sizeof block, &n, "REC model "); put(block, sizeof block, &n, rec.model_id); put(block, sizeof block, &n, "\n");
        put(block, sizeof block, &n, compact); put(block, sizeof block, &n, "\n");
        put(block, sizeof block, &n, concepts); put(block, sizeof block, &n, rules);
        put(block, sizeof block, &n, algs); put(block, sizeof block, &n, diff);
        put(block, sizeof block, &n, "ENDREC\n");
        if (!persist_room((u64)n + 65ull)) return 0;
        if (!gv3_intel_append(block, n)) return 0;
        n = 0;
        put(out, cap, &n, receipt);
        put(out, cap, &n, "SOURCE_KIND=gguf\n");
        put(out, cap, &n, "DIGEST_COORDINATOR=ACTIVE\nMODEL_DIGESTION=PAYLOAD_MEASURED\n");
        put(out, cap, &n, "WEIGHTS_LOADED=0\nHEADER_PARSE_ONLY=0\nWEIGHT_PAYLOAD=MEASURED\n");
        put(out, cap, &n, "SOURCE_MODEL_RECONSTRUCTION=UNPROVEN\n");
        put(out, cap, &n, rec.payload_inspected && rec.payload_digest[0] ?
            "INTELLIGENCE_RECONSTRUCTION=PAYLOAD_VERIFIED\n" :
            "INTELLIGENCE_RECONSTRUCTION=UNPROVEN\n");
        {
            char l3[768];
            l3[0] = 0;
            if (gv3_model_behavior_acquire(mind_root, path, &rec, l3, sizeof l3) && l3[0])
                put(out, cap, &n, l3);
            else
                put(out, cap, &n, "BEHAVIOR=STRUCTURE_MEASURED\nL3_LEARNED_BEHAVIOR=UNPROVEN\n");
        }
        if (mind_root) {
            wchar_t *wg = gv_wide(path);
            char hex[65];
            hex[0] = 0;
            if (wg && gd_hash_file(wg, hex) && !checkpoint_add(mind_root, hex)) { gv_free(wg); return 0; }
            gv_free(wg);
            gv3_guuru_learn_route("gguf tensor-structure supported", "extract gguf");
        }
        return persist_sealed();
    }
    gv_free(w);
    {
        char cats[160], route[64], learned[64];
        int have_learned;
        cats[0] = 0; route[0] = 0; learned[0] = 0;
        if (!gv3_guuru_categories(path, cats, sizeof cats)) return 0;
        have_learned = gv3_guuru_learned_route(cats, learned, sizeof learned);
        if (have_learned) copy_cap(route, sizeof route, learned, gv_len(learned));
        else if (!gv3_guuru_infer_route(cats, route, sizeof route)) return 0;
        if (gv_eq(route, "extract safetensors") || (cats[0] && hasi(cats, "safetensors") && !have_learned)) {
            wchar_t *ws = gv_wide(path);
            int ok;
            if (!ws) return 0;
            ok = digest_safetensors(mind_root, path, ws, bytes, out, cap);
            gv_free(ws);
            if (ok) gv3_guuru_learn_route(cats, "extract safetensors");
            return ok && persist_sealed();
        }
        if (gv_eq(route, "queue unresolved") &&
            !(hasi(cats, "json") || hasi(cats, "csv") || hasi(cats, "markdown"))) {
            if (!persist_room(768ull)) return 0;
            if (!mind_root || !gv3_guuru_queue_unresolved(mind_root, path, cats)) return 0;
            n = 0;
            put(out, cap, &n, "SOURCE_KIND=unresolved\nUNRESOLVED_QUEUE=1\nINTELLIGENCE_CREDIT=0\n");
            put(out, cap, &n, "DOCUMENT_DIGESTION=ABSTAIN\nINTELLIGENCE_RECONSTRUCTION=UNPROVEN\n");
            return persist_sealed();
        }
        if (!gv3_guuru_supported_digest(path) &&
            !(hasi(cats, "json") || hasi(cats, "csv") || hasi(cats, "markdown"))) {
            if (!persist_room(768ull)) return 0;
            if (!mind_root || !gv3_guuru_queue_unresolved(mind_root, path, cats)) return 0;
            n = 0;
            put(out, cap, &n, "SOURCE_KIND=unresolved\nUNRESOLVED_QUEUE=1\nINTELLIGENCE_CREDIT=0\n");
            put(out, cap, &n, "DOCUMENT_DIGESTION=ABSTAIN\nINTELLIGENCE_RECONSTRUCTION=UNPROVEN\n");
            return persist_sealed();
        }
        {
            u32 got = 0; char *text; wchar_t *w3 = gv_wide(path); char hex[65], hm[256];
            u32 extracted = 0;
            text = w3 ? gv_read(w3, 1u << 20, &got) : 0;
            hex[0] = 0;
            if (w3) gd_hash_file(w3, hex);
            gv_free(w3);
            if (!text) return 0;
            n = 0; block[0] = 0;
            put(block, sizeof block, &n, "REC document "); put(block, sizeof block, &n, path); put(block, sizeof block, &n, "\n");
            n += digest_document(text, got, block + n, sizeof block - n);
            put(block, sizeof block, &n, "ENDREC\n");
            gv_free(text);
            extracted = hasi(block, "fact ") || hasi(block, "rule ");
            if (!extracted) {
                if (!persist_room(768ull)) return 0;
                if (!mind_root || !gv3_guuru_queue_unresolved(mind_root, path, cats)) return 0;
                n = 0;
                put(out, cap, &n, "SOURCE_KIND=unresolved\nUNRESOLVED_QUEUE=1\nINTELLIGENCE_CREDIT=0\n");
                put(out, cap, &n, "DOCUMENT_DIGESTION=ABSTAIN\nINTELLIGENCE_RECONSTRUCTION=UNPROVEN\n");
                return persist_sealed();
            }
            if (intel_has_text(block)) {
                n = 0;
                put(out, cap, &n, "SOURCE_KIND=document\nGREED_DUPLICATE=1\nDOCUMENT_DIGESTION=REUSED\n");
                return 1;
            }
            if (!persist_room((u64)n + 65ull)) return 0;
            if (!gv3_intel_append(block, n)) return 0;
            if (mind_root && hex[0] && !checkpoint_add(mind_root, hex)) return 0;
            gv3_guuru_learn_route(cats, "extract document");
            hm[0] = 0;
            n = 0;
            put(out, cap, &n, have_learned ? "ROUTE=learned\n" : "ROUTE=inferred\n");
            put(out, cap, &n, "SOURCE_KIND=document\nDIGEST_COORDINATOR=ACTIVE\n");
            put(out, cap, &n, "DOCUMENT_DIGESTION=EXTRACTED\nINTELLIGENCE_RECONSTRUCTION=RETAINED\n");
            put(out, cap, &n, "PROGRAMMING_RULES=RETAINED\nTEACHER_REQUIRED_AT_RUNTIME=0\n");
            if (gv3_hexmag300_ensure() && gv3_hexmag300_run("digest-exec", hm, sizeof hm) && hm[0])
                put(out, cap, &n, "HEXMAG_BINDING=EXECUTED\n");
            else if (gv3_hexmag300_ensure())
                put(out, cap, &n, "HEXMAG_BINDING=ENSURED\nHEXMAG_EXECUTE=ABSTAIN\n");
            else
                put(out, cap, &n, "HEXMAG_BINDING=UNAVAILABLE\n");
            return persist_sealed();
        }
    }
}

#define GD_SEEN 128
static char s_seen[GD_SEEN][65];
static u32 s_seen_n;

static int seen_digest(const char *hex) {
    u32 i;
    if (!hex || !hex[0]) return 0;
    for (i = 0; i < s_seen_n; i++) if (gv_eq(s_seen[i], hex)) return 1;
    return 0;
}

static void remember_digest(const char *hex) {
    u32 i;
    if (!hex || !hex[0] || s_seen_n >= GD_SEEN || seen_digest(hex)) return;
    for (i = 0; hex[i] && i < 64; i++) s_seen[s_seen_n][i] = hex[i];
    s_seen[s_seen_n][i] = 0;
    s_seen_n++;
}

#define GD_WALK_DEPTH 8

static int digest_dot_dir(const wchar_t *name) {
    if (!name || name[0] != L'.') return 0;
    if (!name[1]) return 1;
    return name[1] == L'.' && !name[2];
}

static void digest_join(const char *root, const char *name, char *path, u32 cap) {
    u32 p = 0, k = 0;
    if (!path || !cap) return;
    path[0] = 0;
    if (!root || !name) return;
    while (root[p] && p + 1 < cap) { path[p] = root[p]; p++; }
    if (p && path[p - 1] != '\\' && path[p - 1] != '/') {
        if (p + 1 < cap) path[p++] = '\\';
    }
    while (name[k] && p + 1 < cap) path[p++] = name[k++];
    path[p] = 0;
}

static void digest_walk(const wchar_t *mind_root, const char *root, u32 depth,
                       u32 *done, u32 *skipped, u32 *unique_n, u32 *dup_n, u32 *scanned,
                       u64 *unique_bytes, u64 *duplicate_bytes, char *last, u32 last_cap) {
    wchar_t *wroot, pat[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h; u32 i;
    if (!root || !root[0] || depth > GD_WALK_DEPTH) return;
    wroot = gv_wide(root);
    if (!wroot) return;
    i = 0; while (wroot[i] && i + 4 < MAX_PATH) { pat[i] = wroot[i]; i++; }
    pat[i++] = L'\\'; pat[i++] = L'*'; pat[i] = 0;
    gv_free(wroot);
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        char *name, path[GD_PATH], magic[5], hex[65], one[4096];
        u64 bytes = 0; wchar_t *w;
        name = gv_utf8(fd.cFileName);
        if (!name) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!digest_dot_dir(fd.cFileName) &&
                !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                name[0] && name[0] != '.') {
                digest_join(root, name, path, GD_PATH);
                digest_walk(mind_root, path, depth + 1, done, skipped, unique_n, dup_n, scanned,
                            unique_bytes, duplicate_bytes, last, last_cap);
            }
            gv_free(name);
            continue;
        }
        (*scanned)++;
        if (!name[0] || name[0] == '.') { (*skipped)++; gv_free(name); continue; }
        digest_join(root, name, path, GD_PATH);
        gv_free(name);
        w = gv_wide(path);
        if (!w || !gd_read_magic(w, magic, &bytes)) { gv_free(w); (*skipped)++; continue; }
        hex[0] = 0;
        if (!gd_hash_file(w, hex) || !hex[0]) { gv_free(w); (*skipped)++; continue; }
        gv_free(w);
        if (mind_root && checkpoint_has(mind_root, hex)) {
            (*dup_n)++;
            *duplicate_bytes += bytes;
            continue;
        }
        if (seen_digest(hex)) {
            (*dup_n)++;
            *duplicate_bytes += bytes;
            continue;
        }
        one[0] = 0;
        if (gv3_digest_one(mind_root, path, one, sizeof one)) {
            if (hasi(one, "SOURCE_KIND=unresolved")) {
                (*skipped)++;
            } else {
                remember_digest(hex);
                (*unique_n)++;
                *unique_bytes += bytes;
                (*done)++;
                copy_cap(last, last_cap, one, gv_len(one));
            }
        } else (*skipped)++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

int gv3_digest_inventory(const wchar_t *mind_root, const char *root, char *out, u32 cap) {
    u32 done = 0, i, skipped = 0, unique_n = 0, dup_n = 0, scanned = 0;
    u64 unique_bytes = 0, duplicate_bytes = 0;
    char last[4096];
    DWORD attr;
    wchar_t *w;
    if (out && cap) out[0] = 0;
    last[0] = 0;
    s_seen_n = 0;
    if (!root || !root[0]) return 0;
    w = gv_wide(root);
    if (!w) return 0;
    attr = GetFileAttributesW(w);
    gv_free(w);
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) return 0;
    digest_walk(mind_root, root, 0, &done, &skipped, &unique_n, &dup_n, &scanned,
                &unique_bytes, &duplicate_bytes, last, sizeof last);
    if (!done && !dup_n && !skipped) return 0;
    i = 0;
    put(out, cap, &i, "SOURCE_KIND=guuru\n");
    put(out, cap, &i, "GREED_CONSOLIDATION=ACTIVE\n");
    put(out, cap, &i, "UNRESOLVED_QUEUE=ACTIVE\n");
    put(out, cap, &i, "CHECKPOINT=digest.chk\n");
    put(out, cap, &i, "INVENTORY_SCANNED="); 
    {
        char t[24]; int ti = 23; u64 v = scanned; t[23] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(out, cap, &i, t + ti);
    }
    put(out, cap, &i, "\nINVENTORY_SKIPPED=");
    {
        char t[24]; int ti = 23; u64 v = skipped; t[23] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(out, cap, &i, t + ti);
    }
    put(out, cap, &i, "\nINVENTORY_UNIQUE=");
    {
        char t[24]; int ti = 23; u64 v = unique_n; t[23] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(out, cap, &i, t + ti);
    }
    put(out, cap, &i, "\nINVENTORY_DUPLICATE=");
    {
        char t[24]; int ti = 23; u64 v = dup_n; t[23] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(out, cap, &i, t + ti);
    }
    put(out, cap, &i, "\nUNIQUE_SOURCE_BYTES=");
    {
        char t[24]; int ti = 23; u64 v = unique_bytes; t[23] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(out, cap, &i, t + ti);
    }
    put(out, cap, &i, "\nDUPLICATE_SOURCE_BYTES=");
    {
        char t[24]; int ti = 23; u64 v = duplicate_bytes; t[23] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(out, cap, &i, t + ti);
    }
    put(out, cap, &i, "\nDIGEST_COORDINATOR=ACTIVE\nMODEL_DIGESTION=PAYLOAD_MEASURED\n");
    put(out, cap, &i, "WEIGHTS_LOADED=0\nHEADER_PARSE_ONLY=0\nWEIGHT_PAYLOAD=MEASURED\n");
    put(out, cap, &i, "SOURCE_MODEL_RECONSTRUCTION=UNPROVEN\n");
    put(out, cap, &i, "INTELLIGENCE_RECONSTRUCTION=UNPROVEN\n");
    if (last[0]) put(out, cap, &i, last);
    return persist_sealed();
}

/* ---- Bounded tensor-structure analysis and compact neural features ---- */

static void dg_zero(void *d, u64 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static void dg_copy(void *d, const void *s, u64 n) {
    u8 *a = (u8 *)d; const u8 *b = (const u8 *)s;
    while (n--) *a++ = *b++;
}
static u32 dg_len(const char *s) {
    u32 n = 0; if (!s) return 0; while (s[n]) n++; return n;
}
static int dg_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}
static void dg_cap(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void *dg_alloc(u64 n) {
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? (SIZE_T)n : 1);
}
static void dg_free(void *p) {
    if (p) HeapFree(GetProcessHeap(), 0, p);
}
static int dg_rd(HANDLE h, void *p, DWORD n) {
    DWORD g = 0; return ReadFile(h, p, n, &g, 0) && g == n;
}
static int dg_u32(HANDLE h, u32 *v) { return dg_rd(h, v, 4); }
static int dg_u64(HANDLE h, u64 *v) { return dg_rd(h, v, 8); }
static int dg_tell(HANDLE h, u64 *off) {
    LARGE_INTEGER z, cur; z.QuadPart = 0;
    if (!off || !SetFilePointerEx(h, z, &cur, FILE_CURRENT)) return 0;
    *off = (u64)cur.QuadPart; return 1;
}
static int dg_skip(HANDLE h, u64 n) {
    LARGE_INTEGER d; d.QuadPart = (LONGLONG)n;
    return SetFilePointerEx(h, d, 0, FILE_CURRENT) != 0;
}
static int dg_str(HANDLE h, char *out, u32 cap) {
    u64 n = 0; char tmp[256];
    if (!dg_u64(h, &n) || n > 16ull * 1024 * 1024) return 0;
    if (out && cap) out[0] = 0;
    while (n) {
        DWORD chunk = n > sizeof tmp ? (DWORD)sizeof tmp : (DWORD)n;
        if (!dg_rd(h, tmp, chunk)) return 0;
        if (out && cap && !out[0]) {
            u32 i = 0, m = chunk;
            if (m + 1 > cap) m = cap - 1;
            while (i < m) { out[i] = tmp[i]; i++; }
            out[i] = 0;
        }
        n -= chunk;
    }
    return 1;
}
static int dg_skip_val(HANDLE h, u32 type);
static int dg_skip_array(HANDLE h) {
    u32 et = 0; u64 n = 0, i;
    if (!dg_u32(h, &et) || !dg_u64(h, &n) || n > 100000000ull) return 0;
    for (i = 0; i < n; i++) if (!dg_skip_val(h, et)) return 0;
    return 1;
}
static int dg_skip_val(HANDLE h, u32 type) {
    switch (type) {
    case 0: case 1: case 7: return dg_skip(h, 1);
    case 2: case 3: return dg_skip(h, 2);
    case 4: case 5: case 6: return dg_skip(h, 4);
    case 10: case 11: case 12: return dg_skip(h, 8);
    case 8: return dg_str(h, 0, 0);
    case 9: return dg_skip_array(h);
    default: return 0;
    }
}
static int dg_read_num(HANDLE h, u32 type, u64 *out) {
    u32 u = 0; u64 v = 0; u8 b = 0;
    if (!out) return 0;
    *out = 0;
    if (type == 4 || type == 5 || type == 6) { if (!dg_u32(h, &u)) return 0; *out = u; return 1; }
    if (type == 10 || type == 11 || type == 12) { if (!dg_u64(h, &v)) return 0; *out = v; return 1; }
    if (type == 0 || type == 1 || type == 7) { if (!dg_rd(h, &b, 1)) return 0; *out = b; return 1; }
    if (type == 2 || type == 3) {
        u8 w[2]; if (!dg_rd(h, w, 2)) return 0;
        *out = (u64)w[0] | ((u64)w[1] << 8); return 1;
    }
    return 0;
}
static int dg_ends(const char *s, const char *suf) {
    u32 n = dg_len(s), m = dg_len(suf), i;
    if (n < m) return 0;
    for (i = 0; i < m; i++) if (s[n - m + i] != suf[i]) return 0;
    return 1;
}
static u64 dg_align_up(u64 v, u32 a) {
    u64 m; if (!a) return v; m = (u64)a - 1; return (v + m) & ~m;
}
static int dg_layer_index(const char *name, u32 *layer) {
    u32 i = 0, v = 0, digits = 0;
    if (layer) *layer = 0xffffffffu;
    if (!name) return 0;
    if (!(name[0] == 'b' && name[1] == 'l' && name[2] == 'k' && name[3] == '.')) return 0;
    i = 4;
    while (name[i] >= '0' && name[i] <= '9') {
        if (v > 1000000u) return 0;
        v = v * 10u + (u32)(name[i] - '0');
        i++; digits++;
    }
    if (!digits || name[i] != '.') return 0;
    if (layer) *layer = v;
    return 1;
}

static const u32 DG_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
#define DG_ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
typedef struct { u32 h[8]; u64 total; u8 b[64]; } DgSha;
static void dg_sha_block(DgSha *s, const u8 *p) {
    u32 w[64], v[8], i;
    for (i = 0; i < 16; i++) w[i] = (u32)p[i * 4] << 24 | (u32)p[i * 4 + 1] << 16 | (u32)p[i * 4 + 2] << 8 | p[i * 4 + 3];
    for (; i < 64; i++)
        w[i] = w[i - 16] + w[i - 7] + (DG_ROR(w[i - 15], 7) ^ DG_ROR(w[i - 15], 18) ^ (w[i - 15] >> 3)) +
               (DG_ROR(w[i - 2], 17) ^ DG_ROR(w[i - 2], 19) ^ (w[i - 2] >> 10));
    for (i = 0; i < 8; i++) v[i] = s->h[i];
    for (i = 0; i < 64; i++) {
        u32 t1 = v[7] + (DG_ROR(v[4], 6) ^ DG_ROR(v[4], 11) ^ DG_ROR(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + DG_K[i] + w[i];
        u32 t2 = (DG_ROR(v[0], 2) ^ DG_ROR(v[0], 13) ^ DG_ROR(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1; v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) s->h[i] += v[i];
}
static void dg_sha_init(DgSha *s) {
    s->h[0] = 0x6a09e667; s->h[1] = 0xbb67ae85; s->h[2] = 0x3c6ef372; s->h[3] = 0xa54ff53a;
    s->h[4] = 0x510e527f; s->h[5] = 0x9b05688c; s->h[6] = 0x1f83d9ab; s->h[7] = 0x5be0cd19;
    s->total = 0;
}
static void dg_sha_add(DgSha *s, const void *data, u64 n) {
    const u8 *p = (const u8 *)data; u32 used = (u32)(s->total & 63);
    s->total += n;
    while (n) {
        if (!used && n >= 64) { dg_sha_block(s, p); p += 64; n -= 64; continue; }
        s->b[used++] = *p++; n--;
        if (used == 64) { dg_sha_block(s, s->b); used = 0; }
    }
}
static void dg_sha_end(DgSha *s, u8 *out) {
    u64 bits = s->total * 8; u8 c = 0x80, t[8]; int i;
    dg_sha_add(s, &c, 1);
    c = 0;
    while ((s->total & 63) != 56) dg_sha_add(s, &c, 1);
    for (i = 0; i < 8; i++) t[i] = (u8)(bits >> (56 - 8 * i));
    dg_sha_add(s, t, 8);
    for (i = 0; i < 32; i++) out[i] = (u8)(s->h[i / 4] >> (24 - 8 * (i % 4)));
}
static void dg_hex32(const u8 *digest, char hex[65]) {
    static const char *xd = "0123456789abcdef";
    u32 i;
    if (!hex) return;
    for (i = 0; i < 32; i++) { hex[i * 2] = xd[digest[i] >> 4]; hex[i * 2 + 1] = xd[digest[i] & 15]; }
    hex[64] = 0;
}
static void dg_put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}
static void dg_putu(char *out, u32 cap, u32 *n, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    dg_put(out, cap, n, t + i);
}
static int dg_parse_u64(const char *s, u64 *out) {
    u64 v = 0; u32 i = 0;
    if (!s || !s[0] || !out) return 0;
    while (s[i] >= '0' && s[i] <= '9') {
        u64 d = (u64)(s[i] - '0');
        if (v > (~0ull - d) / 10ull) return 0;
        v = v * 10ull + d; i++;
    }
    if (s[i] || !i) return 0;
    *out = v; return 1;
}

static void dg_count_type(GdTensorAnalysis *a, u32 typ) {
    if (typ == 0) a->n_f32++;
    else if (typ == 1) a->n_f16++;
    else if (typ == 2 || typ == 3) a->n_q4++;
    else if (typ == 8) a->n_q8++;
    else if (typ >= 10 && typ <= 15) a->n_qk++;
    else if (typ >= 16 && typ <= 29) a->n_iq++;
    else if (typ == 39) a->n_mx++;
    else a->n_tother++;
}
static void dg_count_role(GdTensorAnalysis *a, u32 role) {
    if (role == GD_TR_EMBED) a->n_embed++;
    else if (role == GD_TR_ATTN) a->n_attn++;
    else if (role == GD_TR_FFN) a->n_ffn++;
    else if (role == GD_TR_MOE) a->n_moe++;
    else if (role == GD_TR_NORM) a->n_norm++;
    else if (role == GD_TR_OUT) a->n_out++;
    else if (role == GD_TR_VISION) a->n_vision++;
    else a->n_other++;
}

static void dg_identity(const GdTensorInfo *t, u32 n, char hex[65]) {
    DgSha s; u8 digest[32]; u32 i, d;
    dg_sha_init(&s);
    for (i = 0; i < n; i++) {
        dg_sha_add(&s, t[i].name, dg_len(t[i].name));
        dg_sha_add(&s, &t[i].nd, 4);
        dg_sha_add(&s, &t[i].typ, 4);
        for (d = 0; d < t[i].nd && d < 8; d++) dg_sha_add(&s, &t[i].ne[d], 8);
        dg_sha_add(&s, &t[i].offset, 8);
        dg_sha_add(&s, &t[i].nbytes, 8);
    }
    dg_sha_end(&s, digest);
    dg_hex32(digest, hex);
}

void gd_tensor_analysis_free(GdTensorAnalysis *a) {
    if (!a) return;
    dg_free(a->tensor);
    a->tensor = 0;
    a->kept = 0;
}

int gd_tensor_analyze(const wchar_t *path, GdTensorAnalysis *a) {
    HANDLE h; LARGE_INTEGER sz; char magic[4];
    u32 ver = 0, kv_i, i, d, align = 32;
    u64 nt = 0, nk = 0, num = 0;
    if (!path || !a) return 0;
    if (a->tensor) gd_tensor_analysis_free(a);
    dg_zero(a, sizeof *a);
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || !dg_rd(h, magic, 4) || magic[0] != 'G' || magic[1] != 'G' || magic[2] != 'U' || magic[3] != 'F') {
        CloseHandle(h); return 0;
    }
    a->bytes = (u64)sz.QuadPart;
    if (!dg_u32(h, &ver) || !dg_u64(h, &nt) || !dg_u64(h, &nk) || nt > 1000000ull || nk > 1000000ull) {
        CloseHandle(h); return 0;
    }
    a->version = ver; a->tensor_count = (u32)nt; a->kv_count = (u32)nk;
    for (kv_i = 0; kv_i < (u32)nk; kv_i++) {
        char key[96]; u32 type = 0;
        if (!dg_str(h, key, sizeof key) || !dg_u32(h, &type)) { CloseHandle(h); return 0; }
        if (type == 8) {
            char val[96];
            if (!dg_str(h, val, sizeof val)) { CloseHandle(h); return 0; }
            if (dg_eq(key, "general.architecture")) dg_cap(a->architecture, GD_ARCH, val);
            else if (dg_eq(key, "general.name")) dg_cap(a->model_id, GD_ID, val);
        } else if (type == 9) {
            u32 et = 0; u64 n = 0, j;
            if (!dg_u32(h, &et) || !dg_u64(h, &n) || n > 100000000ull) { CloseHandle(h); return 0; }
            if (dg_eq(key, "tokenizer.ggml.tokens")) a->vocab = (u32)n;
            for (j = 0; j < n; j++) if (!dg_skip_val(h, et)) { CloseHandle(h); return 0; }
        } else if (dg_read_num(h, type, &num)) {
            if (dg_ends(key, ".block_count") || dg_ends(key, ".layer_count")) a->layers = (u32)num;
            else if (dg_ends(key, ".attention.head_count") || dg_eq(key, "attention.head_count")) a->heads = (u32)num;
            else if (dg_ends(key, ".attention.head_count_kv") || dg_eq(key, "attention.head_count_kv")) a->kv_heads = (u32)num;
            else if (dg_ends(key, ".embedding_length")) a->embd = (u32)num;
            else if (dg_ends(key, ".context_length")) a->ctx = (u32)num;
            else if (dg_ends(key, ".expert_count")) a->experts = (u32)num;
            else if (dg_eq(key, "general.alignment") && num) align = (u32)num;
        } else if (!dg_skip_val(h, type)) { CloseHandle(h); return 0; }
    }
    if (align < 8 || (align & (align - 1))) { CloseHandle(h); return 0; }
    a->alignment = align;
    a->kept = nt < GD_TENS_KEEP ? (u32)nt : GD_TENS_KEEP;
    if (a->kept) {
        a->tensor = (GdTensorInfo *)dg_alloc((u64)a->kept * sizeof(GdTensorInfo));
        if (!a->tensor) { CloseHandle(h); return 0; }
    }
    for (i = 0; i < (u32)nt; i++) {
        char name[GD_TNAME]; u32 nd = 0, typ = 0; u64 ne[8], off = 0, nbytes = 0, elems = 1; u32 role, layer;
        dg_zero(ne, sizeof ne);
        if (!dg_str(h, name, sizeof name) || !dg_u32(h, &nd) || !nd || nd > 8) {
            gd_tensor_analysis_free(a); CloseHandle(h); return 0;
        }
        for (d = 0; d < nd; d++) if (!dg_u64(h, &ne[d]) || !ne[d]) { gd_tensor_analysis_free(a); CloseHandle(h); return 0; }
        if (!dg_u32(h, &typ) || !dg_u64(h, &off)) { gd_tensor_analysis_free(a); CloseHandle(h); return 0; }
        if (!gd_ggml_nbytes(typ, ne, nd, &nbytes)) { gd_tensor_analysis_free(a); CloseHandle(h); return 0; }
        for (d = 0; d < nd; d++) {
            if (elems > (~0ull) / ne[d]) { gd_tensor_analysis_free(a); CloseHandle(h); return 0; }
            elems *= ne[d];
        }
        role = gd_tensor_role(name);
        dg_count_role(a, role);
        dg_count_type(a, typ);
        if (nd > a->max_nd) a->max_nd = nd;
        if (dg_layer_index(name, &layer) && layer != 0xffffffffu) {
            if (!a->max_layer || layer > a->max_layer) a->max_layer = layer;
        }
        a->total_elems += elems;
        a->total_nbytes += nbytes;
        if (i < a->kept) {
            dg_cap(a->tensor[i].name, GD_TNAME, name);
            a->tensor[i].nd = nd; a->tensor[i].typ = typ; a->tensor[i].role = role;
            for (d = 0; d < nd; d++) a->tensor[i].ne[d] = ne[d];
            a->tensor[i].offset = off; a->tensor[i].nbytes = nbytes; a->tensor[i].elems = elems;
        }
    }
    if (!dg_tell(h, &a->table_end)) { gd_tensor_analysis_free(a); CloseHandle(h); return 0; }
    CloseHandle(h);
    a->data_offset = dg_align_up(a->table_end, align);
    if (!a->model_id[0]) dg_cap(a->model_id, GD_ID, a->architecture[0] ? a->architecture : "unnamed");
    if (!a->layers && a->max_layer != 0xffffffffu && a->max_layer) a->layers = a->max_layer + 1;
    dg_identity(a->tensor, a->kept, a->identity);
    return a->tensor_count != 0 && a->kept != 0 && a->identity[0];
}

int gd_feature_extract(const GdTensorAnalysis *a, GdFeature *f) {
    u32 i, d;
    if (!a || !f || !a->kept || !a->tensor) return 0;
    dg_zero(f, sizeof *f);
    dg_cap(f->architecture, GD_ARCH, a->architecture);
    dg_cap(f->model_id, GD_ID, a->model_id);
    f->version = a->version; f->tensor_count = a->tensor_count; f->kv_count = a->kv_count;
    f->kept = a->kept; f->alignment = a->alignment;
    f->layers = a->layers; f->heads = a->heads; f->kv_heads = a->kv_heads;
    f->embd = a->embd; f->ctx = a->ctx; f->vocab = a->vocab; f->experts = a->experts;
    f->max_nd = a->max_nd; f->max_layer = a->max_layer;
    f->n_embed = a->n_embed; f->n_attn = a->n_attn; f->n_ffn = a->n_ffn; f->n_moe = a->n_moe;
    f->n_norm = a->n_norm; f->n_out = a->n_out; f->n_vision = a->n_vision; f->n_other = a->n_other;
    f->n_f32 = a->n_f32; f->n_f16 = a->n_f16; f->n_q4 = a->n_q4; f->n_q8 = a->n_q8;
    f->n_qk = a->n_qk; f->n_iq = a->n_iq; f->n_mx = a->n_mx; f->n_tother = a->n_tother;
    f->bytes = a->bytes; f->data_offset = a->data_offset;
    f->total_elems = a->total_elems; f->total_nbytes = a->total_nbytes;
    for (i = 0; i < a->kept; i++) {
        dg_cap(f->tensor[i].name, GD_TNAME, a->tensor[i].name);
        f->tensor[i].nd = a->tensor[i].nd; f->tensor[i].typ = a->tensor[i].typ;
        f->tensor[i].role = a->tensor[i].role; f->tensor[i].offset = a->tensor[i].offset;
        f->tensor[i].nbytes = a->tensor[i].nbytes; f->tensor[i].elems = a->tensor[i].elems;
        for (d = 0; d < 8; d++) f->tensor[i].ne[d] = a->tensor[i].ne[d];
    }
    dg_identity(f->tensor, f->kept, f->identity);
    return f->identity[0] && f->kept != 0;
}

u32 gd_feature_encode(const GdFeature *f, char *out, u32 cap) {
    u32 n = 0, i, d;
    if (!f || !out || cap < 32) return 0;
    out[0] = 0;
    dg_put(out, cap, &n, "GV3NF1\n");
    dg_put(out, cap, &n, "architecture="); dg_put(out, cap, &n, f->architecture); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "model_id="); dg_put(out, cap, &n, f->model_id); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "identity="); dg_put(out, cap, &n, f->identity); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "version="); dg_putu(out, cap, &n, f->version); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "tensors="); dg_putu(out, cap, &n, f->tensor_count); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "kv="); dg_putu(out, cap, &n, f->kv_count); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "kept="); dg_putu(out, cap, &n, f->kept); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "alignment="); dg_putu(out, cap, &n, f->alignment); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "bytes="); dg_putu(out, cap, &n, f->bytes); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "data_offset="); dg_putu(out, cap, &n, f->data_offset); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "total_elems="); dg_putu(out, cap, &n, f->total_elems); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "total_nbytes="); dg_putu(out, cap, &n, f->total_nbytes); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "layers="); dg_putu(out, cap, &n, f->layers); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "heads="); dg_putu(out, cap, &n, f->heads); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "kv_heads="); dg_putu(out, cap, &n, f->kv_heads); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "embd="); dg_putu(out, cap, &n, f->embd); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "ctx="); dg_putu(out, cap, &n, f->ctx); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "vocab="); dg_putu(out, cap, &n, f->vocab); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "experts="); dg_putu(out, cap, &n, f->experts); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "max_nd="); dg_putu(out, cap, &n, f->max_nd); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "max_layer="); dg_putu(out, cap, &n, f->max_layer); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_embed="); dg_putu(out, cap, &n, f->n_embed); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_attn="); dg_putu(out, cap, &n, f->n_attn); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_ffn="); dg_putu(out, cap, &n, f->n_ffn); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_moe="); dg_putu(out, cap, &n, f->n_moe); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_norm="); dg_putu(out, cap, &n, f->n_norm); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_out="); dg_putu(out, cap, &n, f->n_out); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_vision="); dg_putu(out, cap, &n, f->n_vision); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_other="); dg_putu(out, cap, &n, f->n_other); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_f32="); dg_putu(out, cap, &n, f->n_f32); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_f16="); dg_putu(out, cap, &n, f->n_f16); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_q4="); dg_putu(out, cap, &n, f->n_q4); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_q8="); dg_putu(out, cap, &n, f->n_q8); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_qk="); dg_putu(out, cap, &n, f->n_qk); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_iq="); dg_putu(out, cap, &n, f->n_iq); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_mx="); dg_putu(out, cap, &n, f->n_mx); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "n_tother="); dg_putu(out, cap, &n, f->n_tother); dg_put(out, cap, &n, "\n");
    dg_put(out, cap, &n, "weights_dumped=0\n");
    for (i = 0; i < f->kept; i++) {
        dg_put(out, cap, &n, "T|");
        dg_putu(out, cap, &n, i); dg_put(out, cap, &n, "|");
        dg_put(out, cap, &n, f->tensor[i].name); dg_put(out, cap, &n, "|");
        dg_putu(out, cap, &n, f->tensor[i].nd);
        for (d = 0; d < f->tensor[i].nd; d++) { dg_put(out, cap, &n, "|"); dg_putu(out, cap, &n, f->tensor[i].ne[d]); }
        dg_put(out, cap, &n, "|"); dg_putu(out, cap, &n, f->tensor[i].typ);
        dg_put(out, cap, &n, "|"); dg_put(out, cap, &n, gd_ggml_type(f->tensor[i].typ));
        dg_put(out, cap, &n, "|"); dg_putu(out, cap, &n, f->tensor[i].role);
        dg_put(out, cap, &n, "|"); dg_put(out, cap, &n, gd_tensor_role_name(f->tensor[i].role));
        dg_put(out, cap, &n, "|"); dg_putu(out, cap, &n, f->tensor[i].offset);
        dg_put(out, cap, &n, "|"); dg_putu(out, cap, &n, f->tensor[i].nbytes);
        dg_put(out, cap, &n, "|"); dg_putu(out, cap, &n, f->tensor[i].elems);
        dg_put(out, cap, &n, "\n");
    }
    dg_put(out, cap, &n, "END\n");
    return n;
}

static int dg_line(const char *text, u32 n, u32 *pos, char *line, u32 cap) {
    u32 k = 0;
    if (*pos >= n) return 0;
    while (*pos < n && text[*pos] != '\n' && text[*pos] != '\r') {
        if (k + 1 < cap) line[k++] = text[*pos];
        (*pos)++;
    }
    line[k] = 0;
    if (*pos < n && text[*pos] == '\r') (*pos)++;
    if (*pos < n && text[*pos] == '\n') (*pos)++;
    return 1;
}
static int dg_kv(const char *line, const char *key, const char **val) {
    u32 i = 0;
    while (key[i] && line[i] == key[i]) i++;
    if (key[i] || line[i] != '=') return 0;
    *val = line + i + 1;
    return 1;
}
static int dg_split(char *line, char **part, u32 max) {
    u32 n = 0, i = 0;
    part[n++] = line;
    while (line[i] && n < max) {
        if (line[i] == '|') { line[i] = 0; part[n++] = line + i + 1; }
        i++;
    }
    return (int)n;
}

int gd_feature_decode(const char *text, u32 n, GdFeature *f) {
    u32 pos = 0, tensors_seen = 0; char line[512]; const char *v;
    if (!text || !f || n < 8) return 0;
    dg_zero(f, sizeof *f);
    if (!dg_line(text, n, &pos, line, sizeof line) || !dg_eq(line, "GV3NF1")) return 0;
    while (dg_line(text, n, &pos, line, sizeof line)) {
        if (dg_eq(line, "END")) break;
        if (line[0] == 'T' && line[1] == '|') {
            char tmp[512]; char *part[20]; int np, d; u64 u;
            u32 idx = 0;
            dg_cap(tmp, sizeof tmp, line);
            np = dg_split(tmp, part, 20);
            if (np < 8) return 0;
            if (!dg_parse_u64(part[1], &u) || u >= GD_TENS_KEEP) return 0;
            idx = (u32)u;
            dg_cap(f->tensor[idx].name, GD_TNAME, part[2]);
            if (!dg_parse_u64(part[3], &u) || !u || u > 8) return 0;
            f->tensor[idx].nd = (u32)u;
            if ((u32)np < 4 + f->tensor[idx].nd + 7) return 0;
            for (d = 0; d < (int)f->tensor[idx].nd; d++) {
                if (!dg_parse_u64(part[4 + d], &f->tensor[idx].ne[d]) || !f->tensor[idx].ne[d]) return 0;
            }
            if (!dg_parse_u64(part[4 + f->tensor[idx].nd], &u)) return 0;
            f->tensor[idx].typ = (u32)u;
            /* part[5+nd] is dtype name; skip */
            if (!dg_parse_u64(part[6 + f->tensor[idx].nd], &u)) return 0;
            f->tensor[idx].role = (u32)u;
            if (!dg_parse_u64(part[8 + f->tensor[idx].nd], &f->tensor[idx].offset)) return 0;
            if (!dg_parse_u64(part[9 + f->tensor[idx].nd], &f->tensor[idx].nbytes)) return 0;
            if (!dg_parse_u64(part[10 + f->tensor[idx].nd], &f->tensor[idx].elems)) return 0;
            tensors_seen++;
            if (idx + 1 > f->kept) f->kept = idx + 1;
            continue;
        }
        if (dg_kv(line, "architecture", &v)) dg_cap(f->architecture, GD_ARCH, v);
        else if (dg_kv(line, "model_id", &v)) dg_cap(f->model_id, GD_ID, v);
        else if (dg_kv(line, "identity", &v)) dg_cap(f->identity, 65, v);
        else if (dg_kv(line, "version", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->version = (u32)u; }
        else if (dg_kv(line, "tensors", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->tensor_count = (u32)u; }
        else if (dg_kv(line, "kv", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->kv_count = (u32)u; }
        else if (dg_kv(line, "kept", &v)) { u64 u; if (!dg_parse_u64(v, &u) || u > GD_TENS_KEEP) return 0; f->kept = (u32)u; }
        else if (dg_kv(line, "alignment", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->alignment = (u32)u; }
        else if (dg_kv(line, "bytes", &v)) { if (!dg_parse_u64(v, &f->bytes)) return 0; }
        else if (dg_kv(line, "data_offset", &v)) { if (!dg_parse_u64(v, &f->data_offset)) return 0; }
        else if (dg_kv(line, "total_elems", &v)) { if (!dg_parse_u64(v, &f->total_elems)) return 0; }
        else if (dg_kv(line, "total_nbytes", &v)) { if (!dg_parse_u64(v, &f->total_nbytes)) return 0; }
        else if (dg_kv(line, "layers", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->layers = (u32)u; }
        else if (dg_kv(line, "heads", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->heads = (u32)u; }
        else if (dg_kv(line, "kv_heads", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->kv_heads = (u32)u; }
        else if (dg_kv(line, "embd", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->embd = (u32)u; }
        else if (dg_kv(line, "ctx", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->ctx = (u32)u; }
        else if (dg_kv(line, "vocab", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->vocab = (u32)u; }
        else if (dg_kv(line, "experts", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->experts = (u32)u; }
        else if (dg_kv(line, "max_nd", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->max_nd = (u32)u; }
        else if (dg_kv(line, "max_layer", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->max_layer = (u32)u; }
        else if (dg_kv(line, "n_embed", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_embed = (u32)u; }
        else if (dg_kv(line, "n_attn", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_attn = (u32)u; }
        else if (dg_kv(line, "n_ffn", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_ffn = (u32)u; }
        else if (dg_kv(line, "n_moe", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_moe = (u32)u; }
        else if (dg_kv(line, "n_norm", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_norm = (u32)u; }
        else if (dg_kv(line, "n_out", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_out = (u32)u; }
        else if (dg_kv(line, "n_vision", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_vision = (u32)u; }
        else if (dg_kv(line, "n_other", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_other = (u32)u; }
        else if (dg_kv(line, "n_f32", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_f32 = (u32)u; }
        else if (dg_kv(line, "n_f16", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_f16 = (u32)u; }
        else if (dg_kv(line, "n_q4", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_q4 = (u32)u; }
        else if (dg_kv(line, "n_q8", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_q8 = (u32)u; }
        else if (dg_kv(line, "n_qk", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_qk = (u32)u; }
        else if (dg_kv(line, "n_iq", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_iq = (u32)u; }
        else if (dg_kv(line, "n_mx", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_mx = (u32)u; }
        else if (dg_kv(line, "n_tother", &v)) { u64 u; if (!dg_parse_u64(v, &u)) return 0; f->n_tother = (u32)u; }
    }
    if (!tensors_seen || tensors_seen != f->kept) return 0;
    {
        char again[65];
        dg_identity(f->tensor, f->kept, again);
        if (!dg_eq(again, f->identity)) return 0;
    }
    return 1;
}

int gd_feature_write(const wchar_t *path, const GdFeature *f) {
    char *buf; u32 n; HANDLE h; DWORD w = 0; int ok;
    if (!path || !f) return 0;
    buf = (char *)dg_alloc(262144);
    if (!buf) return 0;
    n = gd_feature_encode(f, buf, 262144);
    if (!n) { dg_free(buf); return 0; }
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) { dg_free(buf); return 0; }
    ok = WriteFile(h, buf, n, &w, 0) && w == n;
    CloseHandle(h); dg_free(buf);
    return ok;
}

int gd_feature_read(const wchar_t *path, GdFeature *f) {
    HANDLE h; LARGE_INTEGER sz; char *buf; DWORD got = 0; int ok;
    if (!path || !f) return 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 262144) { CloseHandle(h); return 0; }
    buf = (char *)dg_alloc((u64)sz.QuadPart + 1);
    if (!buf) { CloseHandle(h); return 0; }
    ok = ReadFile(h, buf, (DWORD)sz.QuadPart, &got, 0) && got == (DWORD)sz.QuadPart;
    CloseHandle(h);
    if (!ok) { dg_free(buf); return 0; }
    buf[got] = 0;
    ok = gd_feature_decode(buf, got, f);
    dg_free(buf);
    return ok;
}

int gd_feature_identity_match(const GdTensorAnalysis *a, const GdFeature *f) {
    u32 i, d;
    if (!a || !f || !a->tensor || a->kept != f->kept) return 0;
    if (!dg_eq(a->identity, f->identity)) return 0;
    for (i = 0; i < a->kept; i++) {
        if (!dg_eq(a->tensor[i].name, f->tensor[i].name)) return 0;
        if (a->tensor[i].nd != f->tensor[i].nd || a->tensor[i].typ != f->tensor[i].typ) return 0;
        if (a->tensor[i].offset != f->tensor[i].offset || a->tensor[i].nbytes != f->tensor[i].nbytes) return 0;
        for (d = 0; d < a->tensor[i].nd; d++) if (a->tensor[i].ne[d] != f->tensor[i].ne[d]) return 0;
    }
    return 1;
}

u32 gd_feature_recover_identity(const GdFeature *f, char *out, u32 cap) {
    u32 n = 0, i, d;
    if (!f || !out || cap < 8) return 0;
    out[0] = 0;
    for (i = 0; i < f->kept; i++) {
        dg_put(out, cap, &n, f->tensor[i].name);
        dg_put(out, cap, &n, ":");
        dg_put(out, cap, &n, gd_ggml_type(f->tensor[i].typ));
        dg_put(out, cap, &n, ":");
        for (d = 0; d < f->tensor[i].nd; d++) {
            if (d) dg_put(out, cap, &n, "x");
            dg_putu(out, cap, &n, f->tensor[i].ne[d]);
        }
        dg_put(out, cap, &n, "\n");
    }
    return n;
}

static int dg_wr(HANDLE h, const void *p, DWORD n) {
    DWORD w = 0; return WriteFile(h, p, n, &w, 0) && w == n;
}
static int dg_wr_u32(HANDLE h, u32 v) { return dg_wr(h, &v, 4); }
static int dg_wr_u64(HANDLE h, u64 v) { return dg_wr(h, &v, 8); }
static int dg_wr_str(HANDLE h, const char *s) {
    u64 n = dg_len(s);
    return dg_wr_u64(h, n) && (!n || dg_wr(h, s, (DWORD)n));
}

int gd_write_minimal_gguf(const wchar_t *path) {
    HANDLE h; u32 i; u64 off; float v;
    const char *arch_k = "general.architecture", *arch_v = "llama";
    const char *al_k = "general.alignment";
    const char *t0 = "token_embd.weight", *t1 = "output.weight";
    if (!path) return 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!dg_wr(h, "GGUF", 4) || !dg_wr_u32(h, 3) || !dg_wr_u64(h, 2) || !dg_wr_u64(h, 2)) { CloseHandle(h); return 0; }
    if (!dg_wr_str(h, arch_k) || !dg_wr_u32(h, 8) || !dg_wr_str(h, arch_v)) { CloseHandle(h); return 0; }
    if (!dg_wr_str(h, al_k) || !dg_wr_u32(h, 4) || !dg_wr_u32(h, 32)) { CloseHandle(h); return 0; }
    if (!dg_wr_str(h, t0) || !dg_wr_u32(h, 2) || !dg_wr_u64(h, 4) || !dg_wr_u64(h, 8) || !dg_wr_u32(h, 0) || !dg_wr_u64(h, 0)) { CloseHandle(h); return 0; }
    if (!dg_wr_str(h, t1) || !dg_wr_u32(h, 2) || !dg_wr_u64(h, 8) || !dg_wr_u64(h, 4) || !dg_wr_u32(h, 0) || !dg_wr_u64(h, 128)) { CloseHandle(h); return 0; }
    if (!dg_tell(h, &off)) { CloseHandle(h); return 0; }
    while (off % 32) { u8 z = 0; if (!dg_wr(h, &z, 1)) { CloseHandle(h); return 0; } off++; }
    for (i = 0; i < 32; i++) { v = (float)i * 0.01f; if (!dg_wr(h, &v, 4)) { CloseHandle(h); return 0; } }
    for (i = 0; i < 32; i++) { v = (float)(31 - i) * -0.02f; if (!dg_wr(h, &v, 4)) { CloseHandle(h); return 0; } }
    CloseHandle(h);
    return 1;
}

static int scrape_dir(const wchar_t *mind_root, const char *root, u32 depth, u32 *done, u32 *queued, char *last, u32 last_cap) {
    wchar_t *wroot, pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (!root || !root[0] || depth > 6) return 0;
    wroot = gv_wide(root);
    if (!wroot) return 0;
    {
        u32 i = 0;
        while (wroot[i] && i + 4 < MAX_PATH) { pat[i] = wroot[i]; i++; }
        pat[i++] = L'\\'; pat[i++] = L'*'; pat[i] = 0;
    }
    gv_free(wroot);
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char *name, path[GD_PATH], one[1024];
        u32 k = 0, p = 0;
        if (fd.cFileName[0] == L'.' && (fd.cFileName[1] == 0 || (fd.cFileName[1] == L'.' && fd.cFileName[2] == 0)))
            continue;
        name = gv_utf8(fd.cFileName);
        if (!name) continue;
        while (root[p] && p + 1 < GD_PATH) { path[p] = root[p]; p++; }
        if (p && path[p - 1] != '\\' && path[p - 1] != '/') path[p++] = '\\';
        while (name[k] && p + 1 < GD_PATH) path[p++] = name[k++];
        path[p] = 0;
        gv_free(name);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            scrape_dir(mind_root, path, depth + 1, done, queued, last, last_cap);
            continue;
        }
        one[0] = 0;
        if (gv3_digest_one(mind_root, path, one, sizeof one)) {
            if (hasi(one, "SOURCE_KIND=unresolved")) {
                if (queued) (*queued)++;
            } else {
                if (done) (*done)++;
                copy_cap(last, last_cap, one, gv_len(one));
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 1;
}

int gv3_digest_scrape(const wchar_t *mind_root, const char *root, char *out, u32 cap) {
    u32 n = 0, done = 0, queued = 0;
    char last[1024];
    if (out && cap) out[0] = 0;
    last[0] = 0;
    if (!root || !root[0]) return 0;
    if (mind_root) {
        gv3_intel_bind(mind_root);
        gv3_correct_bind(mind_root);
        gv3_acquire_bind(mind_root);
    }
    if (!scrape_dir(mind_root, root, 0, &done, &queued, last, sizeof last)) return 0;
    gv3_digest_reevaluate(mind_root, last, sizeof last);
    if (!done && !queued) return 0;
    put(out, cap, &n, "SOURCE_KIND=scrape\nSOURCE_ACCESS=READ_ONLY\nCONTINUOUS_DIGESTION=1\n");
    put(out, cap, &n, "SCRAPE_EXTRACTED=");
    {
        char t[16]; int ti = 15; u32 v = done; t[15] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(out, cap, &n, t + ti);
    }
    put(out, cap, &n, "\nSCRAPE_UNRESOLVED=");
    {
        char t[16]; int ti = 15; u32 v = queued; t[15] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(out, cap, &n, t + ti);
    }
    put(out, cap, &n, "\n");
    if (last[0]) put(out, cap, &n, last);
    return persist_sealed();
}

int gv3_digest_reevaluate(const wchar_t *mind_root, char *out, u32 cap) {
    wchar_t upath[MAX_PATH];
    char *text, *line, *cur, one[1024];
    u32 n = 0, got = 0, retried = 0, resolved = 0;
    if (out && cap) out[0] = 0;
    if (!mind_root) return 0;
    join_root_leaf(upath, MAX_PATH, mind_root, L"unresolved.acq");
    text = gv_read(upath, 1u << 20, &got);
    if (!text) return 0;
    cur = text;
    while ((line = gv_line(&cur)) != 0) {
        const char *p;
        if (!(line[0] == 'U' && line[1] == 'N' && line[2] == 'R')) continue;
        p = line;
        while (*p && *p != ' ') p++;
        while (*p == ' ') p++;
        if (p[0] == 'p' && p[1] == 'a' && p[2] == 't' && p[3] == 'h' && p[4] == ' ') p += 5;
        if (!p[0]) continue;
        retried++;
        one[0] = 0;
        if (gv3_digest_one(mind_root, p, one, sizeof one) && !hasi(one, "SOURCE_KIND=unresolved"))
            resolved++;
    }
    gv_free(text);
    put(out, cap, &n, "UNRESOLVED_REEVALUATION=1\nREEVALUATED=");
    {
        char t[16]; int ti = 15; u32 v = retried; t[15] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(out, cap, &n, t + ti);
    }
    put(out, cap, &n, "\nRESOLVED=");
    {
        char t[16]; int ti = 15; u32 v = resolved; t[15] = 0;
        do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
        put(out, cap, &n, t + ti);
    }
    put(out, cap, &n, "\n");
    if (!persist_sealed()) return 0;
    return retried != 0 || resolved != 0;
}

static void digest_parent(const wchar_t *path, wchar_t *root) {
    u32 i = 0, cut = 0;
    if (!root) return;
    root[0] = 0;
    if (!path) return;
    while (path[i] && i + 1 < MAX_PATH) { root[i] = path[i]; i++; }
    root[i] = 0;
    while (i) {
        i--;
        if (root[i] == L'\\' || root[i] == L'/') { cut = i; break; }
    }
    if (cut) root[cut] = 0;
}

static int digest_bind_root(const wchar_t *root) {
    if (!root || !root[0]) return 0;
    CreateDirectoryW(root, 0);
    gv3_intel_bind(root);
    gv3_correct_bind(root);
    return 1;
}

int Gv3_DigestLoadW(const wchar_t *ramf) {
    wchar_t root[MAX_PATH];
    digest_parent(ramf, root);
    return digest_bind_root(root) ? 0 : 1;
}

static u64 s_d1111_acq, s_d1111_reuse, s_d1111_base;
static u32 s_d1111_measured, s_d1111_demo;

static int bind_digest_stores(const wchar_t *root) {
    if (!root || !root[0]) return 0;
    return gv3_intel_bind(root) && gv3_correct_bind(root) && gv3_acquire_bind(root);
}

static void putu_rec(char *out, u32 cap, u32 *n, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    put(out, cap, n, t + i);
}

static void trim_copy(char *dst, u32 cap, const char *s, u32 n) {
    u32 i = 0, a = 0, b = n;
    if (!dst || !cap) return;
    dst[0] = 0;
    if (!s) return;
    while (a < b && gv_isspace((u8)s[a])) a++;
    while (b > a && gv_isspace((u8)s[b - 1])) b--;
    while (a < b && i + 1 < cap) dst[i++] = s[a++];
    dst[i] = 0;
}

static int ans_eq(const char *a, const char *b) {
    u32 na, nb;
    if (!a || !b) return 0;
    na = gv_len(a); nb = gv_len(b);
    if (na && a[na - 1] == '.') na--;
    if (nb && b[nb - 1] == '.') nb--;
    if (na != nb) return 0;
    return gv_same(a, b, na);
}

static int parse_tail_i64(const char *q, i64 *x) {
    u32 n, i, start;
    i64 v = 0;
    int neg = 0, saw = 0;
    if (!q || !x) return 0;
    n = gv_len(q);
    while (n && gv_isspace((u8)q[n - 1])) n--;
    if (!n) return 0;
    i = n;
    while (i && q[i - 1] >= '0' && q[i - 1] <= '9') i--;
    if (i == n) return 0;
    start = i;
    if (start && q[start - 1] == '-') { neg = 1; start--; }
    if (start && gv_isid((u8)q[start - 1])) return 0;
    for (i = neg ? start + 1 : start; i < n; i++) {
        i64 d = (i64)(q[i] - '0');
        if (v > (9223372036854775807LL - d) / 10) return 0;
        v = v * 10 + d;
        saw = 1;
    }
    if (!saw) return 0;
    *x = neg ? -v : v;
    return 1;
}

static void format_apply(char *out, u32 cap, const char *name, i64 x) {
    u32 n = 0, i = 0;
    char t[24]; int ti = 23;
    u64 v;
    int neg = 0;
    if (!out || !cap) return;
    out[0] = 0;
    if (!name) return;
    while (name[i] && n + 1 < cap) out[n++] = name[i++];
    if (n + 4 < cap) { out[n++] = ' '; out[n++] = 'o'; out[n++] = 'f'; out[n++] = ' '; }
    if (x < 0) { neg = 1; v = (u64)(-x); } else v = (u64)x;
    t[23] = 0;
    do { t[--ti] = (char)('0' + v % 10); v /= 10; } while (v);
    if (neg && n + 1 < cap) out[n++] = '-';
    while (t[ti] && n + 1 < cap) out[n++] = t[ti++];
    out[n] = 0;
}

static int answer_numeric(const char *a) {
    i64 v = 0;
    char tmp[32];
    u32 n;
    if (!a || !a[0]) return 0;
    n = gv_len(a);
    if (n >= sizeof tmp) return 0;
    gv_copy(tmp, a, n + 1);
    if (n && tmp[n - 1] == '.') tmp[n - 1] = 0;
    return parse_tail_i64(tmp, &v);
}

static void query_name(const char *q, char *name, u32 cap) {
    u32 i = 0;
    if (!name || !cap) return;
    name[0] = 0;
    if (!q) return;
    while (q[i] && gv_isspace((u8)q[i])) i++;
    {
        u32 n = 0;
        while (q[i] && gv_isid((u8)q[i]) && n + 1 < cap) name[n++] = q[i++];
        name[n] = 0;
    }
}

static int split_1111x_args(const char *args, char *path, u32 pcap, char *query, u32 qcap,
    char *hold, u32 hcap, u32 *nreuse) {
    const char *p, *s;
    u32 n = 8;
    if (!args || !path || !query || !hold || !nreuse) return 0;
    path[0] = 0; query[0] = 0; hold[0] = 0; *nreuse = 8;
    p = args;
    while (*p && gv_isspace((u8)*p)) p++;
    s = p;
    while (*p && *p != '|') p++;
    if (!*p) return 0;
    trim_copy(path, pcap, s, (u32)(p - s));
    p++;
    s = p;
    while (*p && *p != '|') p++;
    trim_copy(query, qcap, s, (u32)(p - s));
    if (*p == '|') {
        p++;
        s = p;
        while (*p && *p != '|') p++;
        trim_copy(hold, hcap, s, (u32)(p - s));
        if (*p == '|') {
            u64 v = 0;
            p++;
            while (*p && gv_isspace((u8)*p)) p++;
            if (*p && gv_u64(p, &v) && v) n = (u32)v;
        }
    }
    if (!hold[0]) trim_copy(hold, hcap, query, gv_len(query));
    if (n < 1) n = 1;
    if (n > 32) n = 32;
    *nreuse = n;
    return path[0] && query[0];
}

static void wipe_leaf(const wchar_t *root, const wchar_t *leaf) {
    wchar_t path[MAX_PATH];
    join_root_leaf(path, MAX_PATH, root, leaf);
    DeleteFileW(path);
}

static void wipe_digest_stores(const wchar_t *root) {
    wipe_leaf(root, L"intel.acq");
    wipe_leaf(root, L"skill.ramf");
    wipe_leaf(root, L"skills.acq");
    wipe_leaf(root, L"digest.chk");
    wipe_leaf(root, L"digest.1111x");
    wipe_leaf(root, L"unresolved.acq");
    wipe_leaf(root, L"correct.acq");
}

static int persist_1111x(const wchar_t *root, u64 acq, u64 reuse, u64 base, u64 mult, u32 demo) {
    wchar_t path[MAX_PATH];
    char rec[256];
    u32 n = 0;
    if (!root) return 0;
    join_root_leaf(path, MAX_PATH, root, L"digest.1111x");
    rec[0] = 0;
    put(rec, sizeof rec, &n, "ACQ_US="); putu_rec(rec, sizeof rec, &n, acq); put(rec, sizeof rec, &n, "\n");
    put(rec, sizeof rec, &n, "REUSE_US="); putu_rec(rec, sizeof rec, &n, reuse); put(rec, sizeof rec, &n, "\n");
    put(rec, sizeof rec, &n, "BASE_US="); putu_rec(rec, sizeof rec, &n, base); put(rec, sizeof rec, &n, "\n");
    put(rec, sizeof rec, &n, "MULTIPLIER="); putu_rec(rec, sizeof rec, &n, mult); put(rec, sizeof rec, &n, "\n");
    put(rec, sizeof rec, &n, "DEMONSTRATED="); put(rec, sizeof rec, &n, demo ? "1\n" : "0\n");
    {
        u32 oldn = 0;
        char *old = gv_read(path, 512, &oldn);
        if (!persist_room(n)) { gv_free(old); return 0; }
        if (!gv_write(path, rec, n)) { gv_free(old); return 0; }
        if (!persist_sealed()) {
            if (old && oldn) gv_write(path, old, oldn);
            else DeleteFileW(path);
            gv_free(old);
            return 0;
        }
        gv_free(old);
    }
    return 1;
}

u32 gv3_digest_1111x_demonstrated(void) {
    return s_d1111_demo;
}

void gv3_digest_1111x_load(const wchar_t *mind_root) {
    wchar_t path[MAX_PATH];
    char *text, *line, *cur;
    u32 n = 0;
    u64 acq = 0, reuse = 0, base = 0, demo = 0;
    if (s_d1111_measured) {
        gv3_telem_acq_cost(s_d1111_acq, s_d1111_reuse, s_d1111_base);
        return;
    }
    if (!mind_root) return;
    join_root_leaf(path, MAX_PATH, mind_root, L"digest.1111x");
    text = gv_read(path, 512, &n);
    if (!text) return;
    cur = text;
    while ((line = gv_line(&cur)) != 0) {
        if (gv_starts(line, "ACQ_US=")) gv_u64(line + 7, &acq);
        else if (gv_starts(line, "REUSE_US=")) gv_u64(line + 9, &reuse);
        else if (gv_starts(line, "BASE_US=")) gv_u64(line + 8, &base);
        else if (gv_starts(line, "DEMONSTRATED=")) gv_u64(line + 13, &demo);
    }
    gv_free(text);
    if (!reuse || !base) return;
    s_d1111_acq = acq; s_d1111_reuse = reuse; s_d1111_base = base;
    s_d1111_measured = 1; s_d1111_demo = 0;
    (void)demo;
    gv3_telem_acq_cost(acq, reuse, base);
}

int gv3_digest_1111x(const wchar_t *mind_root, const char *args, char *out, u32 cap) {
    char path[GD_PATH], query[160], hold[160], first[192], reuse_ans[192], hold_ans[192], rec[1024], name[48], spec[240], prov[64];
    wchar_t base_root[MAX_PATH];
    u32 n = 0, nreuse = 8, i, skill_hit = 0, hold_indep = 0, ok = 1, varying = 0, native_ok = 0;
    u64 t0, t1, acq_us = 0, first_us = 0, reuse_us = 0, base_us = 0, hold_us = 0, mult = 0, ratio_ge = 0;
    i64 x0 = 0;
    int gr;
    if (out && cap) out[0] = 0;
    s_d1111_measured = 0; s_d1111_demo = 0;
    s_d1111_acq = 0; s_d1111_reuse = 0; s_d1111_base = 0;
    if (!mind_root || !split_1111x_args(args, path, sizeof path, query, sizeof query, hold, sizeof hold, &nreuse)) {
        if (out && cap) copy_cap(out, cap, "digest-1111x needs PATH|QUERY|HOLDOUT|N\n", gv_len("digest-1111x needs PATH|QUERY|HOLDOUT|N\n"));
        return 0;
    }
    if (!bind_digest_stores(mind_root)) return 0;
    t0 = gv3_telem_now_us();
    rec[0] = 0;
    if (!gv3_digest_one(mind_root, path, rec, sizeof rec)) {
        if (out && cap) copy_cap(out, cap, "digestive acquisition failed\n", gv_len("digestive acquisition failed\n"));
        return 0;
    }
    t1 = gv3_telem_now_us();
    acq_us = (t1 >= t0) ? (t1 - t0) : 0;
    first[0] = 0;
    t0 = gv3_telem_now_us();
    gr = gv3_gurre_query(query, first, sizeof first);
    t1 = gv3_telem_now_us();
    first_us = (t1 >= t0) ? (t1 - t0) : 0;
    if (gr != GURRE_OK || !first[0]) {
        if (out && cap) copy_cap(out, cap, "first retained query did not reconstruct\n", gv_len("first retained query did not reconstruct\n"));
        return 0;
    }
    query_name(query, name, sizeof name);
    spec[0] = 0; prov[0] = 0;
    if (name[0] && gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, name, spec, sizeof spec, prov, sizeof prov) && spec[0])
        skill_hit = 1;
    varying = parse_tail_i64(query, &x0) && name[0];
    t0 = gv3_telem_now_us();
    for (i = 0; i < nreuse; i++) {
        char rq[160];
        reuse_ans[0] = 0;
        if (varying) format_apply(rq, sizeof rq, name, x0 + 1 + (i64)i);
        else trim_copy(rq, sizeof rq, query, gv_len(query));
        gr = gv3_gurre_query(rq, reuse_ans, sizeof reuse_ans);
        if (gr != GURRE_OK || !answer_numeric(reuse_ans)) { ok = 0; break; }
    }
    t1 = gv3_telem_now_us();
    reuse_us = (t1 >= t0) ? (t1 - t0) : 0;
    if (ok && varying) {
        char rq[160], native[96], why[96], skill_ans[192];
        format_apply(rq, sizeof rq, name, x0 + 1);
        skill_ans[0] = 0; native[0] = 0; why[0] = 0;
        if (gv3_gurre_query(rq, skill_ans, sizeof skill_ans) == GURRE_OK &&
            gv3_run(rq, native, sizeof native, why, sizeof why) && ans_eq(skill_ans, native))
            native_ok = 1;
        else ok = 0;
    }
    hold_ans[0] = 0;
    t0 = gv3_telem_now_us();
    gr = gv3_gurre_query(hold, hold_ans, sizeof hold_ans);
    t1 = gv3_telem_now_us();
    hold_us = (t1 >= t0) ? (t1 - t0) : 0;
    if (gr != GURRE_OK || !hold_ans[0]) ok = 0;
    hold_indep = !gv_eq(hold, query);
    {
        u32 k = 0;
        while (mind_root[k] && k + 12 < MAX_PATH) { base_root[k] = mind_root[k]; k++; }
        if (k && base_root[k - 1] != L'\\' && base_root[k - 1] != L'/' && k + 1 < MAX_PATH) base_root[k++] = L'\\';
        base_root[k++] = L'd'; base_root[k++] = L'1'; base_root[k++] = L'1'; base_root[k++] = L'1';
        base_root[k++] = L'1'; base_root[k++] = L'x'; base_root[k++] = L'b'; base_root[k++] = L'a';
        base_root[k++] = L's'; base_root[k++] = L'e'; base_root[k] = 0;
    }
    CreateDirectoryW(base_root, 0);
    t0 = gv3_telem_now_us();
    for (i = 0; i < nreuse; i++) {
        char bans[192];
        wipe_digest_stores(base_root);
        if (!bind_digest_stores(base_root)) { ok = 0; break; }
        rec[0] = 0;
        if (!gv3_digest_one(base_root, path, rec, sizeof rec)) { ok = 0; break; }
        bans[0] = 0;
        gr = gv3_gurre_query(query, bans, sizeof bans);
        if (gr != GURRE_OK || !ans_eq(bans, first)) { ok = 0; break; }
    }
    t1 = gv3_telem_now_us();
    base_us = (t1 >= t0) ? (t1 - t0) : 0;
    if (!bind_digest_stores(mind_root)) return 0;
    if (reuse_us && base_us) mult = base_us / reuse_us;
    s_d1111_acq = acq_us + first_us;
    s_d1111_reuse = reuse_us;
    s_d1111_base = base_us;
    s_d1111_measured = reuse_us && base_us ? 1 : 0;
    s_d1111_demo = 0;
    if (ok && hold_indep && skill_hit && varying && native_ok && reuse_us && base_us >= reuse_us * 1111ull)
        ratio_ge = 1;
    if (!persist_1111x(mind_root, s_d1111_acq, s_d1111_reuse, s_d1111_base, mult, 0)) return 0;
    gv3_telem_acq_cost(s_d1111_acq, s_d1111_reuse, s_d1111_base);
    n = 0;
    put(out, cap, &n, "DIGEST_1111X=MEASURED\n");
    put(out, cap, &n, "ACQUIRE_ONCE=1\n");
    put(out, cap, &n, "REUSE_WITHOUT_REDIGEST=1\n");
    put(out, cap, &n, "REUSE_VARYING_INPUT="); put(out, cap, &n, varying ? "1\n" : "0\n");
    put(out, cap, &n, "NATIVE_RECHECK="); put(out, cap, &n, native_ok ? "PASS\n" : "FAIL\n");
    put(out, cap, &n, "DIGEST_ACQUIRE_US="); putu_rec(out, cap, &n, acq_us); put(out, cap, &n, "\n");
    put(out, cap, &n, "FIRST_QUERY_US="); putu_rec(out, cap, &n, first_us); put(out, cap, &n, "\n");
    put(out, cap, &n, "ACQUISITION_TIME_US="); putu_rec(out, cap, &n, s_d1111_acq); put(out, cap, &n, "\n");
    put(out, cap, &n, "REUSE_COUNT="); putu_rec(out, cap, &n, nreuse); put(out, cap, &n, "\n");
    put(out, cap, &n, "REUSE_TIME_US="); putu_rec(out, cap, &n, reuse_us); put(out, cap, &n, "\n");
    put(out, cap, &n, "HOLDOUT_TIME_US="); putu_rec(out, cap, &n, hold_us); put(out, cap, &n, "\n");
    put(out, cap, &n, "BASELINE_REDIGEST_US="); putu_rec(out, cap, &n, base_us); put(out, cap, &n, "\n");
    put(out, cap, &n, "EFFICIENCY_MULTIPLIER=");
    if (mult) putu_rec(out, cap, &n, mult); else put(out, cap, &n, "UNMEASURED");
    put(out, cap, &n, "\nRETAINED_SKILL="); put(out, cap, &n, skill_hit ? "1\n" : "0\n");
    put(out, cap, &n, "HOLDOUT_INDEPENDENT="); put(out, cap, &n, hold_indep ? "1\n" : "0\n");
    put(out, cap, &n, "REUSE_ANSWER="); put(out, cap, &n, first); put(out, cap, &n, "\n");
    put(out, cap, &n, "HOLDOUT_ANSWER="); put(out, cap, &n, hold_ans); put(out, cap, &n, "\n");
    put(out, cap, &n, "CORRECTNESS="); put(out, cap, &n, ok ? "PASS\n" : "FAIL\n");
    put(out, cap, &n, "IN_PROCESS_RATIO_GE_1111="); put(out, cap, &n, ratio_ge ? "1\n" : "0\n");
    put(out, cap, &n, "1111X_DEMONSTRATED=0\n");
    put(out, cap, &n, "INDEPENDENT_1111X=NOT_CLAIMED\n");
    put(out, cap, &n, "1111X_CRITERION=BASELINE_GE_REUSE_X1111\n");
    return ok;
}

int Gv3_DigestLearnSourceW(const wchar_t *path, const wchar_t *save_ramf) {
    wchar_t root[MAX_PATH];
    char *utf, rec[1024];
    DWORD a;
    if (!path) return 1;
    if (save_ramf && save_ramf[0]) digest_parent(save_ramf, root);
    else if (!GetCurrentDirectoryW(MAX_PATH, root)) return 1;
    if (!digest_bind_root(root)) return 1;
    utf = gv_utf8(path);
    if (!utf) return 1;
    a = GetFileAttributesW(path);
    rec[0] = 0;
    if (a == INVALID_FILE_ATTRIBUTES) { gv_free(utf); return 1; }
    if (a & FILE_ATTRIBUTE_DIRECTORY) {
        int ok = gv3_digest_inventory(root, utf, rec, sizeof rec);
        gv_free(utf);
        return ok ? 0 : 1;
    }
    {
        int ok = gv3_digest_one(root, utf, rec, sizeof rec);
        gv_free(utf);
        return ok ? 0 : 1;
    }
}
