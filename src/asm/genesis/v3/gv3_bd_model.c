/* BD05 GGUF metadata extractor. Kernel32 only, no CRT.
   Parses magic, version, KV metadata, architecture, tokenizer keys, and
   the tensor table. Does not read tensor payloads. Weight ingestion is
   not model intelligence. Behavioral evidence stays NOT_RUN unless a
   separately validated evidence record is applied.
*/
#include "gv3_bd_model.h"

void *memset(void *d, int c, unsigned __int64 n);
void *memcpy(void *d, const void *s, unsigned __int64 n);
#pragma function(memset, memcpy)

void *memset(void *d, int c, unsigned __int64 n)
{
    unsigned char *p = (unsigned char *)d;
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}

void *memcpy(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *dd = (unsigned char *)d;
    const unsigned char *ss = (const unsigned char *)s;
    while (n--)
        *dd++ = *ss++;
    return d;
}

static void bd_zero(void *d, gv3_bd_u64 n)
{
    gv3_bd_u8 *p = (gv3_bd_u8 *)d;
    while (n--)
        *p++ = 0;
}

static gv3_bd_u32 bd_len(const char *s)
{
    gv3_bd_u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int bd_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int bd_ends(const char *s, const char *suf)
{
    gv3_bd_u32 n, m;
    if (!s || !suf)
        return 0;
    n = bd_len(s);
    m = bd_len(suf);
    return n >= m && bd_eq(s + n - m, suf);
}

static void bd_copy(char *d, gv3_bd_u32 cap, const char *s)
{
    gv3_bd_u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int bd_rd(HANDLE h, void *p, DWORD n)
{
    DWORD g = 0;
    return ReadFile(h, p, n, &g, 0) && g == n;
}

static int bd_u32(HANDLE h, gv3_bd_u32 *v)
{
    return bd_rd(h, v, 4);
}

static int bd_u64(HANDLE h, gv3_bd_u64 *v)
{
    return bd_rd(h, v, 8);
}

static int bd_skip(HANDLE h, gv3_bd_u64 n)
{
    LARGE_INTEGER d;
    d.QuadPart = (LONGLONG)n;
    return SetFilePointerEx(h, d, 0, FILE_CURRENT) != 0;
}

static int bd_tell(HANDLE h, gv3_bd_u64 *off)
{
    LARGE_INTEGER z, cur;
    z.QuadPart = 0;
    if (!off || !SetFilePointerEx(h, z, &cur, FILE_CURRENT))
        return 0;
    *off = (gv3_bd_u64)cur.QuadPart;
    return 1;
}

static int bd_str(HANDLE h, char *out, gv3_bd_u32 cap)
{
    gv3_bd_u64 n = 0;
    char tmp[256];
    gv3_bd_u32 copied = 0;
    if (!bd_u64(h, &n) || n > 16ull * 1024ull * 1024ull)
        return 0;
    if (out && cap)
        out[0] = 0;
    while (n) {
        DWORD chunk = n > sizeof tmp ? (DWORD)sizeof tmp : (DWORD)n;
        if (!bd_rd(h, tmp, chunk))
            return 0;
        if (out && cap && copied + 1u < cap) {
            gv3_bd_u32 i = 0;
            while (i < chunk && copied + 1u < cap) {
                out[copied++] = tmp[i++];
            }
            out[copied] = 0;
        }
        n -= chunk;
    }
    return 1;
}

static int bd_skip_val(HANDLE h, gv3_bd_u32 type);

static int bd_skip_array(HANDLE h)
{
    gv3_bd_u32 et = 0;
    gv3_bd_u64 n = 0, i;
    if (!bd_u32(h, &et) || !bd_u64(h, &n) || n > 100000000ull)
        return 0;
    for (i = 0; i < n; i++) {
        if (!bd_skip_val(h, et))
            return 0;
    }
    return 1;
}

static int bd_skip_val(HANDLE h, gv3_bd_u32 type)
{
    switch (type) {
    case 0:
    case 1:
    case 7:
        return bd_skip(h, 1);
    case 2:
    case 3:
        return bd_skip(h, 2);
    case 4:
    case 5:
    case 6:
        return bd_skip(h, 4);
    case 10:
    case 11:
    case 12:
        return bd_skip(h, 8);
    case 8:
        return bd_str(h, 0, 0);
    case 9:
        return bd_skip_array(h);
    default:
        return 0;
    }
}

static int bd_read_u64_num(HANDLE h, gv3_bd_u32 type, gv3_bd_u64 *out, int *got)
{
    gv3_bd_u32 u = 0;
    gv3_bd_u64 v = 0;
    gv3_bd_u8 b = 0;
    if (!out || !got)
        return 0;
    *got = 0;
    *out = 0;
    if (type == 4) {
        if (!bd_u32(h, &u))
            return 0;
        *out = u;
        *got = 1;
        return 1;
    }
    if (type == 5) {
        if (!bd_u32(h, &u))
            return 0;
        *out = (gv3_bd_u64)(gv3_bd_i64)(int)u;
        *got = 1;
        return 1;
    }
    if (type == 10 || type == 11) {
        if (!bd_u64(h, &v))
            return 0;
        *out = v;
        *got = 1;
        return 1;
    }
    if (type == 0 || type == 1 || type == 7) {
        if (!bd_rd(h, &b, 1))
            return 0;
        *out = b;
        *got = 1;
        return 1;
    }
    if (type == 2) {
        gv3_bd_u16 s = 0;
        if (!bd_rd(h, &s, 2))
            return 0;
        *out = s;
        *got = 1;
        return 1;
    }
    if (type == 3) {
        short s = 0;
        if (!bd_rd(h, &s, 2))
            return 0;
        *out = (gv3_bd_u64)(gv3_bd_i64)s;
        *got = 1;
        return 1;
    }
    return bd_skip_val(h, type);
}

static void bd_set_u32(gv3_bd_u32 *dst, gv3_bd_u64 v)
{
    if (dst && v <= 0xffffffffull)
        *dst = (gv3_bd_u32)v;
}

static int bd_key_is(const char *key, const char *a, const char *b)
{
    return bd_eq(key, a) || (b && bd_eq(key, b));
}

const char *gv3_bd_ggml_type(gv3_bd_u32 type)
{
    switch (type) {
    case 0: return "F32";
    case 1: return "F16";
    case 2: return "Q4_0";
    case 3: return "Q4_1";
    case 6: return "Q5_0";
    case 7: return "Q5_1";
    case 8: return "Q8_0";
    case 9: return "Q8_1";
    case 10: return "Q2_K";
    case 11: return "Q3_K";
    case 12: return "Q4_K";
    case 13: return "Q5_K";
    case 14: return "Q6_K";
    case 15: return "Q8_K";
    case 30: return "BF16";
    default: return "OTHER";
    }
}

const char *gv3_bd_file_type_name(gv3_bd_u32 file_type)
{
    switch (file_type) {
    case 0: return "F32";
    case 1: return "F16";
    case 2: return "Q4_0";
    case 3: return "Q4_1";
    case 7: return "Q8_0";
    case 8: return "Q5_0";
    case 9: return "Q5_1";
    case 10: return "Q2_K";
    case 11: return "Q3_K_S";
    case 12: return "Q3_K_M";
    case 13: return "Q3_K_L";
    case 14: return "Q4_K_S";
    case 15: return "Q4_K_M";
    case 16: return "Q5_K_S";
    case 17: return "Q5_K_M";
    case 18: return "Q6_K";
    default: return "UNKNOWN";
    }
}

static void bd_apply_num(Gv3BdModel *m, const char *key, gv3_bd_u64 num)
{
    if (bd_ends(key, ".block_count") || bd_ends(key, ".layer_count") ||
        bd_ends(key, ".num_hidden_layers") || bd_eq(key, "block_count"))
        bd_set_u32(&m->layers, num);
    else if (bd_ends(key, ".attention.head_count") || bd_eq(key, "attention.head_count") ||
             bd_ends(key, ".num_attention_heads"))
        bd_set_u32(&m->heads, num);
    else if (bd_ends(key, ".attention.head_count_kv") || bd_eq(key, "attention.head_count_kv") ||
             bd_ends(key, ".num_key_value_heads"))
        bd_set_u32(&m->kv_heads, num);
    else if (bd_ends(key, ".embedding_length") || bd_ends(key, ".hidden_size"))
        bd_set_u32(&m->embd, num);
    else if (bd_ends(key, ".context_length") || bd_ends(key, ".max_position_embeddings"))
        bd_set_u32(&m->ctx, num);
    else if (bd_ends(key, ".feed_forward_length") || bd_ends(key, ".intermediate_size"))
        bd_set_u32(&m->ffn, num);
    else if (bd_ends(key, ".expert_count") || bd_ends(key, ".num_experts"))
        bd_set_u32(&m->experts, num);
    else if (bd_ends(key, ".vocab_size") && !m->vocab)
        bd_set_u32(&m->vocab, num);
    else if (bd_eq(key, "general.file_type")) {
        bd_set_u32(&m->file_type, num);
        bd_copy(m->quant, GV3_BD_QUANT, gv3_bd_file_type_name(m->file_type));
    } else if (bd_eq(key, "general.alignment") && num)
        bd_set_u32(&m->alignment, num);
    else if (bd_eq(key, "tokenizer.ggml.bos_token_id")) {
        bd_set_u32(&m->bos_id, num);
        m->has_bos = 1;
    } else if (bd_eq(key, "tokenizer.ggml.eos_token_id")) {
        bd_set_u32(&m->eos_id, num);
        m->has_eos = 1;
    } else if (bd_eq(key, "tokenizer.ggml.unknown_token_id") ||
               bd_eq(key, "tokenizer.ggml.unk_token_id")) {
        bd_set_u32(&m->unk_id, num);
        m->has_unk = 1;
    } else if (bd_eq(key, "tokenizer.ggml.padding_token_id")) {
        bd_set_u32(&m->pad_id, num);
        m->has_pad = 1;
    } else if (bd_eq(key, "tokenizer.ggml.add_bos_token")) {
        m->add_bos = num ? 1u : 0u;
        m->has_add_bos = 1;
    } else if (bd_eq(key, "tokenizer.ggml.add_eos_token")) {
        m->add_eos = num ? 1u : 0u;
        m->has_add_eos = 1;
    } else if (bd_eq(key, "tokenizer.ggml.model_type"))
        bd_set_u32(&m->tokenizer_model_type, num);
}

int gv3_bd_model_extract(const wchar_t *path, Gv3BdModel *out)
{
    HANDLE h;
    LARGE_INTEGER sz;
    char magic[4];
    gv3_bd_u32 ver = 0, kv_i, i, d;
    gv3_bd_u64 nt = 0, nk = 0;
    gv3_bd_u32 npath = 0;

    if (!path || !out)
        return GV3_BD_INVALID;
    bd_zero(out, sizeof *out);
    while (path[npath] && npath + 1u < GV3_BD_PATH) {
        out->path[npath] = path[npath];
        npath++;
    }
    out->path[npath] = 0;

    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_BD_IO;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 24) {
        CloseHandle(h);
        return GV3_BD_CORRUPT;
    }
    out->bytes = (gv3_bd_u64)sz.QuadPart;
    if (!bd_rd(h, magic, 4) || magic[0] != 'G' || magic[1] != 'G' || magic[2] != 'U' || magic[3] != 'F') {
        CloseHandle(h);
        return GV3_BD_CORRUPT;
    }
    if (!bd_u32(h, &ver) || !bd_u64(h, &nt) || !bd_u64(h, &nk)) {
        CloseHandle(h);
        return GV3_BD_CORRUPT;
    }
    if (ver != 2 && ver != 3) {
        CloseHandle(h);
        return GV3_BD_UNSUPPORTED;
    }
    if (nt > 1000000ull || nk > 1000000ull) {
        CloseHandle(h);
        return GV3_BD_CORRUPT;
    }
    out->version = ver;
    out->tensors = (gv3_bd_u32)nt;
    out->kv = (gv3_bd_u32)nk;

    for (kv_i = 0; kv_i < (gv3_bd_u32)nk; kv_i++) {
        char key[96];
        gv3_bd_u32 type = 0;
        gv3_bd_u64 num = 0;
        int got = 0;
        if (!bd_str(h, key, sizeof key) || !key[0] || !bd_u32(h, &type)) {
            CloseHandle(h);
            return GV3_BD_CORRUPT;
        }
        if (type == 8) {
            char val[128];
            if (!bd_str(h, val, sizeof val)) {
                CloseHandle(h);
                return GV3_BD_CORRUPT;
            }
            if (bd_eq(key, "general.architecture"))
                bd_copy(out->architecture, GV3_BD_ARCH, val);
            else if (bd_eq(key, "general.name"))
                bd_copy(out->model_name, GV3_BD_NAME, val);
            else if (bd_key_is(key, "tokenizer.ggml.model", "tokenizer.model"))
                bd_copy(out->tokenizer, GV3_BD_TOK, val);
            else if (bd_eq(key, "tokenizer.ggml.pre"))
                bd_copy(out->tokenizer_pre, GV3_BD_TOK, val);
            else if (bd_eq(key, "tokenizer.chat_template"))
                bd_copy(out->chat_template, GV3_BD_TMPL, val);
            else if (bd_eq(key, "general.quantization_version") || bd_eq(key, "general.file_type"))
                bd_copy(out->quant, GV3_BD_QUANT, val);
        } else if (type == 9) {
            gv3_bd_u32 et = 0;
            gv3_bd_u64 n = 0, j;
            if (!bd_u32(h, &et) || !bd_u64(h, &n) || n > 100000000ull) {
                CloseHandle(h);
                return GV3_BD_CORRUPT;
            }
            if (bd_eq(key, "tokenizer.ggml.tokens")) {
                bd_set_u32(&out->token_count, n);
                if (!out->vocab)
                    bd_set_u32(&out->vocab, n);
            } else if (bd_eq(key, "tokenizer.ggml.merges"))
                bd_set_u32(&out->merge_count, n);
            else if (bd_eq(key, "tokenizer.ggml.token_type"))
                bd_set_u32(&out->token_type_count, n);
            for (j = 0; j < n; j++) {
                if (!bd_skip_val(h, et)) {
                    CloseHandle(h);
                    return GV3_BD_CORRUPT;
                }
            }
        } else if (bd_read_u64_num(h, type, &num, &got)) {
            if (got)
                bd_apply_num(out, key, num);
        } else {
            CloseHandle(h);
            return GV3_BD_CORRUPT;
        }
    }

    out->kept = nt < GV3_BD_TENSOR_KEEP ? (gv3_bd_u32)nt : GV3_BD_TENSOR_KEEP;
    for (i = 0; i < (gv3_bd_u32)nt; i++) {
        char name[GV3_BD_NAME];
        gv3_bd_u32 nd = 0, typ = 0;
        gv3_bd_u64 dim = 0, off = 0;
        if (!bd_str(h, name, sizeof name) || !name[0] || !bd_u32(h, &nd) || nd == 0 || nd > 8) {
            CloseHandle(h);
            return GV3_BD_CORRUPT;
        }
        if (i < out->kept) {
            bd_copy(out->tensor[i].name, GV3_BD_NAME, name);
            out->tensor[i].nd = nd;
        }
        for (d = 0; d < nd; d++) {
            if (!bd_u64(h, &dim) || !dim) {
                CloseHandle(h);
                return GV3_BD_CORRUPT;
            }
            if (i < out->kept)
                out->tensor[i].ne[d] = dim;
        }
        if (!bd_u32(h, &typ) || !bd_u64(h, &off)) {
            CloseHandle(h);
            return GV3_BD_CORRUPT;
        }
        if (i < out->kept) {
            out->tensor[i].typ = typ;
            out->tensor[i].offset = off;
        }
        if (!out->quant[0])
            bd_copy(out->quant, GV3_BD_QUANT, gv3_bd_ggml_type(typ));
    }

    if (!bd_tell(h, &out->table_end)) {
        CloseHandle(h);
        return GV3_BD_CORRUPT;
    }
    CloseHandle(h);

    if (!out->alignment)
        out->alignment = 32;
    if (out->alignment < 8 || (out->alignment & (out->alignment - 1u)))
        return GV3_BD_CORRUPT;
    out->data_offset = (out->table_end + (gv3_bd_u64)out->alignment - 1ull) &
                       ~((gv3_bd_u64)out->alignment - 1ull);
    out->header_only = 1;
    out->weights_loaded = 0;
    out->intelligence_acquired = 0;
    out->behavioral_evidence = GV3_BD_BEHAVIOR_NOT_RUN;
    out->metadata_extracted = 1;
    out->table_parsed = 1;
    out->architecture_extracted = out->architecture[0] ? 1u : 0u;
    out->tokenizer_extracted = (out->tokenizer[0] || out->token_count || out->has_bos ||
                                out->has_eos || out->tokenizer_model_type) ? 1u : 0u;
    return GV3_BD_OK;
}

int gv3_bd_model_apply_behavior(Gv3BdModel *m, const Gv3BdBehaviorEvidence *ev)
{
    if (!m)
        return GV3_BD_INVALID;
    m->behavioral_evidence = GV3_BD_BEHAVIOR_NOT_RUN;
    m->intelligence_acquired = 0;
    if (!ev)
        return GV3_BD_OK;
    if (!ev->independently_validated)
        return GV3_BD_OK;
    if (!ev->source[0])
        return GV3_BD_INVALID;
    if (m->layers && ev->observed_layers && m->layers != ev->observed_layers)
        return GV3_BD_CORRUPT;
    if (m->heads && ev->observed_heads && m->heads != ev->observed_heads)
        return GV3_BD_CORRUPT;
    m->behavioral_evidence = GV3_BD_BEHAVIOR_VALIDATED;
    return GV3_BD_OK;
}

static int bd_cat(char *d, gv3_bd_u32 cap, gv3_bd_u32 *n, const char *s)
{
    if (!d || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1u >= cap)
            return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}

static int bd_cat_u64(char *d, gv3_bd_u32 cap, gv3_bd_u32 *n, gv3_bd_u64 v)
{
    char t[24];
    gv3_bd_u32 i = 23;
    t[23] = 0;
    if (!v)
        t[--i] = '0';
    else {
        while (v) {
            t[--i] = (char)('0' + (v % 10ull));
            v /= 10ull;
        }
    }
    return bd_cat(d, cap, n, t + i);
}

static int bd_kv(char *d, gv3_bd_u32 cap, gv3_bd_u32 *n, const char *k, const char *v)
{
    return bd_cat(d, cap, n, k) && bd_cat(d, cap, n, "=") &&
           bd_cat(d, cap, n, v ? v : "") && bd_cat(d, cap, n, "\n");
}

static int bd_kn(char *d, gv3_bd_u32 cap, gv3_bd_u32 *n, const char *k, gv3_bd_u64 v)
{
    return bd_cat(d, cap, n, k) && bd_cat(d, cap, n, "=") &&
           bd_cat_u64(d, cap, n, v) && bd_cat(d, cap, n, "\n");
}

gv3_bd_u32 gv3_bd_model_receipt(const Gv3BdModel *m, char *out, gv3_bd_u32 cap)
{
    gv3_bd_u32 n = 0;
    if (!m || !out || cap < 64)
        return 0;
    out[0] = 0;
    if (!bd_kn(out, cap, &n, "GGUF_VERSION", m->version) ||
        !bd_kn(out, cap, &n, "GGUF_BYTES", m->bytes) ||
        !bd_kn(out, cap, &n, "GGUF_KV", m->kv) ||
        !bd_kn(out, cap, &n, "GGUF_TENSORS", m->tensors) ||
        !bd_kn(out, cap, &n, "ALIGNMENT", m->alignment) ||
        !bd_kn(out, cap, &n, "TABLE_END", m->table_end) ||
        !bd_kn(out, cap, &n, "DATA_OFFSET", m->data_offset) ||
        !bd_kv(out, cap, &n, "ARCHITECTURE", m->architecture[0] ? m->architecture : "unknown") ||
        !bd_kv(out, cap, &n, "MODEL_NAME", m->model_name[0] ? m->model_name : "unnamed") ||
        !bd_kv(out, cap, &n, "TOKENIZER", m->tokenizer[0] ? m->tokenizer : "unknown") ||
        !bd_kv(out, cap, &n, "TOKENIZER_PRE", m->tokenizer_pre[0] ? m->tokenizer_pre : "unknown") ||
        !bd_kn(out, cap, &n, "TOKENIZER_MODEL_TYPE", m->tokenizer_model_type) ||
        !bd_kn(out, cap, &n, "TOKEN_COUNT", m->token_count) ||
        !bd_kn(out, cap, &n, "MERGE_COUNT", m->merge_count) ||
        !bd_kn(out, cap, &n, "LAYERS", m->layers) ||
        !bd_kn(out, cap, &n, "HEADS", m->heads) ||
        !bd_kn(out, cap, &n, "KV_HEADS", m->kv_heads) ||
        !bd_kn(out, cap, &n, "EMBEDDING", m->embd) ||
        !bd_kn(out, cap, &n, "CONTEXT", m->ctx) ||
        !bd_kn(out, cap, &n, "FFN", m->ffn) ||
        !bd_kn(out, cap, &n, "VOCAB", m->vocab) ||
        !bd_kn(out, cap, &n, "EXPERTS", m->experts) ||
        !bd_kv(out, cap, &n, "QUANT", m->quant[0] ? m->quant : "unknown") ||
        !bd_kn(out, cap, &n, "HEADER_ONLY", m->header_only) ||
        !bd_kn(out, cap, &n, "WEIGHTS_LOADED", m->weights_loaded) ||
        !bd_kn(out, cap, &n, "INTELLIGENCE_ACQUIRED", m->intelligence_acquired) ||
        !bd_kv(out, cap, &n, "BEHAVIORAL_EVIDENCE",
               m->behavioral_evidence == GV3_BD_BEHAVIOR_VALIDATED ? "VALIDATED" : "NOT_RUN") ||
        !bd_kn(out, cap, &n, "GGUF_WEIGHT_INGESTION_IS_NOT_INTELLIGENCE", 1))
        return 0;
    return n;
}
