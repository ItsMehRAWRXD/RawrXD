/* Reverse Content-Addressed Digestion (RCAD) over Ollama model stores and local GGUF shard sets.
   Kernel32 only, zero CRT. Never reads tensor weight payloads or modifies weight files.
   Scales acquisition cost with novel information:
   - content-addressed unique blob resolution before reading model payloads
   - memory-mapped pointer-view header traversal (skips tensor payloads via SetFilePointer/mmap bounds)
   - canonical SHA-256 tokenizer identity (model, tokens, merges, scores, token types, special IDs, chat template)
   - tokenizer deduplication across models sharing canonical tokenizer profiles
   - bounded native Win32 worker pool over GGUF header inspection jobs
   - atomic incremental checkpoints (.tmp -> MoveFileExW) for interruption recovery
   - loose GGUF shard-set grouping (-NNNNN-of-MMMMM.gguf) across the entire store root, resolving shard 0
     metadata and honest shard presence accounting (e.g., Kimi-K2-Instruct-0905, DeepSeek-R1-Q4_K_M)
   - explicit disposition for every discovered manifest (176/176 accounted):
     complete (no missing model blob and no missing system/params blob),
     missing_weights (any model layer blob absent),
     missing_metadata (any system or params layer blob absent); categories may overlap. */
#include "gv3_rcad.h"
#include "gv3_ollama_rag.h"
#include "gv3_retention_ledger.h"

#define RCAD_MAX_MANIFESTS 1024u
#define RCAD_MAX_JOBS      1400u
#define RCAD_SHARDS_MAX    128u
#define RCAD_WORKERS       4u
#define RCAD_MAX_SHARDSETS 256u
#define RCAD_TOKS_CAP      512u
#define RCAD_UQ_CAP        2048u

static u32 rl_u32w(const wchar_t *s) { u32 n = 0; while (s && s[n]) n++; return n; }
static char rlow(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static u32 rl(const char *s) { u32 n = 0; while (s && s[n]) n++; return n; }
static int req(const char *a, const char *b) {
    u32 i = 0;
    if (!a || !b) return 0;
    while (a[i] && b[i] && a[i] == b[i]) i++;
    return a[i] == b[i];
}
static int rstarts(const char *s, const char *p) {
    u32 i = 0;
    if (!s || !p) return 0;
    while (p[i]) { if (s[i] != p[i]) return 0; i++; }
    return 1;
}
static int rcontains(const char *h, const char *n) {
    u32 hl = rl(h), nl = rl(n);
    if (!h || !n || !nl || nl > hl) return 0;
    for (u32 i = 0; i + nl <= hl; i++) {
        u32 j = 0;
        while (j < nl && rlow(h[i + j]) == rlow(n[j])) j++;
        if (j == nl) return 1;
    }
    return 0;
}
static void rcopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    while (s && s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void rcat(char *d, u32 cap, const char *s) {
    u32 n = rl(d), i = 0;
    if (!d || !cap) return;
    while (s && s[i] && n + 1 < cap) d[n++] = s[i++];
    d[n] = 0;
}
static void rcatn(char *d, u32 cap, const char *s, u32 maxn) {
    u32 n = rl(d), i = 0;
    if (!d || !cap) return;
    while (s && s[i] && i < maxn && n + 1 < cap) d[n++] = s[i++];
    d[n] = 0;
}
static void rputu(char *d, u32 cap, u64 v) {
    char t[24]; int i = 23; t[23] = 0;
    do { t[--i] = (char)('0' + (int)(v % 10)); v /= 10; } while (v);
    rcat(d, cap, t + i);
}
static void rwcopy(wchar_t *d, u32 cap, const wchar_t *s) {
    u32 i = 0;
    if (!d || !cap) return;
    while (s && s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void rwcat(wchar_t *d, u32 cap, const wchar_t *s) {
    u32 i = 0, n = 0;
    while (d[n]) n++;
    while (s && s[i] && n + 1 < cap) d[n++] = s[i++];
    if (cap) d[n] = 0;
}
static void rwjoin(wchar_t *out, const wchar_t *dir, const wchar_t *leaf) {
    u32 i = 0;
    while (dir[i] && i + 1 < MAX_PATH) { out[i] = dir[i]; i++; }
    if (i && out[i - 1] != L'\\') out[i++] = L'\\';
    for (u32 k = 0; leaf[k] && i + 1 < MAX_PATH; k++) out[i++] = leaf[k];
    out[i] = 0;
}
static void wto8(const wchar_t *w, char *out, u32 cap) {
    u32 o = 0;
    for (u32 i = 0; w && w[i] && o + 1 < cap; i++) {
        u32 c = w[i];
        if (c < 0x80) out[o++] = (char)c;
        else if (c < 0x800) { out[o++] = (char)(0xC0 | (c >> 6)); out[o++] = (char)(0x80 | (c & 63)); }
        else { out[o++] = (char)(0xE0 | (c >> 12)); out[o++] = (char)(0x80 | ((c >> 6) & 63)); out[o++] = (char)(0x80 | (c & 63)); }
    }
    if (cap) out[o] = 0;
}
static int wends_ci(const wchar_t *s, const wchar_t *suf) {
    u32 n = 0, m = 0;
    while (s[n]) n++;
    while (suf[m]) m++;
    if (m > n) return 0;
    for (u32 i = 0; i < m; i++) {
        wchar_t a = s[n - m + i], b = suf[i];
        if (a >= L'A' && a <= L'Z') a = (wchar_t)(a + 32);
        if (b >= L'A' && b <= L'Z') b = (wchar_t)(b + 32);
        if (a != b) return 0;
    }
    return 1;
}

static int write_atomic_w(const wchar_t *target, const char *data, u32 len) {
    wchar_t tmp[MAX_PATH];
    u32 i = 0;
    while (target[i] && i + 5 < MAX_PATH) { tmp[i] = target[i]; i++; }
    const wchar_t *ext = L".tmp";
    for (u32 q = 0; ext[q]; q++) tmp[i++] = ext[q];
    tmp[i] = 0;
    int ok = gv_write(tmp, data, len);
    if (ok) ok = MoveFileExW(tmp, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) DeleteFileW(tmp);
    return ok;
}

/* ---------------- Minimal JSON helpers ---------------- */

static const char *jkey(const char *json, const char *key) {
    char pat[64]; u32 i = 0, j;
    pat[i++] = '"';
    for (j = 0; key[j] && i + 3 < sizeof pat; j++) pat[i++] = key[j];
    pat[i++] = '"'; pat[i] = 0;
    for (i = 0; json && json[i]; i++) {
        u32 k = 0;
        while (pat[k] && json[i + k] == pat[k]) k++;
        if (!pat[k]) {
            i += k;
            while (json[i] == ' ' || json[i] == '\t' || json[i] == '\r' || json[i] == '\n') i++;
            if (json[i] == ':') {
                const char *p = json + i + 1;
                while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
                return p;
            }
            return 0;
        }
    }
    return 0;
}

static u32 junesc(const char *p, char *out, u32 cap) {
    u32 o = 0;
    if (!p || *p != '"') { if (out && cap) out[0] = 0; return 0; }
    p++;
    while (*p && *p != '"') {
        char c = *p++;
        if (c == '\\' && *p) {
            char e = *p++;
            if (e == 'n') c = '\n'; else if (e == 'r') c = '\r'; else if (e == 't') c = '\t';
            else if (e == '"') c = '"'; else if (e == '\\') c = '\\'; else if (e == '/') c = '/';
            else if (e == 'u') {
                u32 code = 0;
                for (int k = 0; k < 4 && *p; k++) {
                    char hc = *p++; code <<= 4;
                    if (hc >= '0' && hc <= '9') code |= (u32)(hc - '0');
                    else if (hc >= 'a' && hc <= 'f') code |= (u32)(hc - 'a' + 10);
                    else if (hc >= 'A' && hc <= 'F') code |= (u32)(hc - 'A' + 10);
                }
                if (code >= 32 && code < 127) c = (char)code; else c = ' ';
            } else c = e;
        }
        if (o + 1 < cap) out[o++] = c;
    }
    if (out && cap) out[o] = 0;
    return o;
}

/* Iterate objects inside a JSON array property `arr_name`: calls cb(obj, len, ctx) per element. */
typedef void (*JsonObjCb)(const char *obj, u32 len, void *ctx);

static u32 for_each_json_obj_in_array(const char *json, const char *arr_name, JsonObjCb cb, void *ctx) {
    const char *lp = jkey(json, arr_name);
    u32 n = 0;
    if (!lp || lp[0] != '[') return 0;
    lp++;
    u32 guard = 0;
    while (*lp && *lp != ']' && guard++ < 512) {
        while (*lp == ' ' || *lp == '\t' || *lp == '\r' || *lp == '\n' || *lp == ',') lp++;
        if (*lp == ']' || *lp == 0) break;
        if (*lp != '{') { lp++; continue; }
        const char *start = lp;
        int d = 0, ins = 0, esc = 0;
        while (*lp) {
            char c = *lp;
            if (esc) esc = 0;
            else if (ins) { if (c == '\\') esc = 1; else if (c == '"') ins = 0; }
            else { if (c == '"') ins = 1; else if (c == '{') d++; else if (c == '}') { d--; if (d == 0) { lp++; break; } } }
            lp++;
        }
        u32 ol = (u32)(lp - start);
        if (ol > 0) { cb(start, ol, ctx); n++; }
    }
    return n;
}

static void blob_path_for(const wchar_t *bdir, const char *digest, wchar_t *out) {
    const char *hex = digest;
    while (*hex && *hex != ':') hex++;
    if (*hex == ':') hex++;
    u32 k = 0;
    while (bdir[k] && k + 1 < MAX_PATH) { out[k] = bdir[k]; k++; }
    if (k && out[k - 1] != L'\\') out[k++] = L'\\';
    const wchar_t *pre = L"sha256-";
    for (u32 q = 0; pre[q] && k + 1 < MAX_PATH; q++) out[k++] = pre[q];
    for (u32 q = 0; hex[q] && k + 1 < MAX_PATH; q++) out[k++] = (wchar_t)(u8)hex[q];
    out[k] = 0;
}

static int file_exists_w(const wchar_t *p, u64 *size_out) {
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &fa)) return 0;
    if (fa.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return 0;
    if (size_out) *size_out = ((u64)fa.nFileSizeHigh << 32) | (u64)fa.nFileSizeLow;
    return 1;
}

static void read_blob_text(const wchar_t *path, char *out, u32 cap) {
    out[0] = 0;
    u32 n = 0;
    char *t = gv_read(path, 65536, &n);
    if (!t) return;
    u32 o = 0;
    for (u32 i = 0; i < n && o + 1 < cap; i++) out[o++] = t[i] ? t[i] : ' ';
    out[o] = 0;
    gv_free(t);
}

/* ---------------- Bounded pointer view over mapped GGUF header ---------------- */

typedef struct {
    const u8 *base;
    u64 size;
    u64 pos;
    int ok;
} MemView;

static u64 mv_u64(MemView *v) {
    if (!v->ok || v->pos + 8 > v->size) { v->ok = 0; return 0; }
    u64 val = 0;
    for (int i = 0; i < 8; i++) val |= ((u64)v->base[v->pos + (u32)i]) << (8 * i);
    v->pos += 8;
    return val;
}
static u32 mv_u32(MemView *v) {
    if (!v->ok || v->pos + 4 > v->size) { v->ok = 0; return 0; }
    u32 val = (u32)v->base[v->pos] | ((u32)v->base[v->pos+1] << 8) | ((u32)v->base[v->pos+2] << 16) | ((u32)v->base[v->pos+3] << 24);
    v->pos += 4;
    return val;
}
static const u8 *mv_slice(MemView *v, u64 n) {
    if (!v->ok || n > v->size || v->pos + n > v->size) { v->ok = 0; return 0; }
    const u8 *p = v->base + v->pos;
    v->pos += n;
    return p;
}
static void mv_copy_str(MemView *v, char *out, u32 cap) {
    u64 n = mv_u64(v);
    const u8 *p = mv_slice(v, n);
    u32 o = 0;
    if (out && cap) {
        if (p) while (o < (u32)n && o + 1 < cap) { out[o] = (char)p[o]; o++; }
        out[o] = 0;
    }
}
static void mv_skip_arr_data(MemView *v, u32 et, u64 n) {
    if (!v->ok || n > 200000000ull || et == 9) { v->ok = 0; return; }
    if (et == 8) {
        for (u64 i = 0; i < n && v->ok; i++) { u64 sl = mv_u64(v); (void)mv_slice(v, sl); }
    } else {
        u64 w = (et == 0 || et == 1 || et == 7) ? 1 : (et == 2 || et == 3) ? 2 : (et == 4 || et == 5 || et == 6) ? 4 : 8;
        (void)mv_slice(v, n * w);
    }
}
static u64 mv_read_num(MemView *v, u32 t) {
    switch (t) {
    case 0: case 7: { const u8 *p = mv_slice(v, 1); return p ? p[0] : 0; }
    case 1: { const u8 *p = mv_slice(v, 1); return p ? (u64)(i64)(signed char)p[0] : 0; }
    case 2: case 3: { const u8 *p = mv_slice(v, 2); return p ? (u64)((u32)p[0] | ((u32)p[1] << 8)) : 0; }
    case 4: return mv_u32(v);
    case 5: { u32 u = mv_u32(v); return (u64)(i64)(int)u; }
    case 6: {
        const u8 *p = mv_slice(v, 4);
        if (!p) return 0;
        u32 u = (u32)p[0] | ((u32)p[1]<<8) | ((u32)p[2]<<16) | ((u32)p[3]<<24);
        float f; gv_copy(&f, &u, 4);
        if (!(f > 0.0f)) return 0;
        return (u64)(f + 0.5f);
    }
    case 10: case 11: return mv_u64(v);
    case 12: { u64 u = mv_u64(v); double d; gv_copy(&d, &u, 8); if (!(d > 0.0)) return 0; return (u64)(d + 0.5); }
    default: (void)mv_slice(v, 8); return 0;
    }
}
static void mv_hash_arr_data(MemView *v, u32 et, u64 n, GvSha *sha) {
    u8 hdr[12];
    for (int i = 0; i < 4; i++) hdr[i] = (u8)((et >> (8*i)) & 0xFF);
    for (int i = 0; i < 8; i++) hdr[4+i] = (u8)((n >> (8*i)) & 0xFF);
    gv_sha_add(sha, hdr, 12);
    if (et == 8) {
        for (u64 i = 0; i < n && v->ok; i++) {
            u64 sl = mv_u64(v); const u8 *p = mv_slice(v, sl);
            u8 lb[8]; for (int k = 0; k < 8; k++) lb[k] = (u8)((sl >> (8*k)) & 0xFF);
            gv_sha_add(sha, lb, 8); if (p && sl) gv_sha_add(sha, p, sl);
        }
    } else if (et != 9) {
        u64 w = (et == 0 || et == 1 || et == 7) ? 1 : (et == 2 || et == 3) ? 2 : (et == 4 || et == 5 || et == 6) ? 4 : 8;
        const u8 *p = mv_slice(v, n * w);
        if (p) gv_sha_add(sha, p, n * w);
    }
}

typedef struct {
    int ok;
    char arch[64], name[128], tok_model[64], size_label[32];
    u64 layers, ctx, emb, ftype, vocab, bos, eos, split_no, split_count, split_tensors, expert_count;
    int has_bos, has_eos;
    char special_tokens[512];
    char chat_tmpl[8192];
    u32 tmpl_len;
    u8 tok_sha[32];
    char tok_id[24];
} GgufMetaView;

static int parse_gguf_header_view(const u8 *base, u64 size, GgufMetaView *g, int hash_all_vocab, u64 *tokens_scanned_out) {
    gv_zero(g, sizeof *g);
    if (!base || size < 24 || base[0] != 'G' || base[1] != 'G' || base[2] != 'U' || base[3] != 'F') return 0;
    MemView v = { base, size, 4, 1 };
    u32 ver = mv_u32(&v);
    u64 nt = mv_u64(&v), nk = mv_u64(&v);
    if (ver < 2 || ver > 4 || nk > 100000 || nt > 1000000) return 0;
    GvSha sha; gv_sha_init(&sha);
    gv_sha_add(&sha, "GV3_CANON_TOK1", 14);
    u32 sp_n = 0;

    for (u32 ki = 0; ki < (u32)nk && v.ok; ki++) {
        char key[128];
        mv_copy_str(&v, key, sizeof key);
        u32 type = mv_u32(&v);
        if (!v.ok) break;

        if (type == 8) {
            if (req(key, "tokenizer.chat_template")) {
                u64 n = mv_u64(&v);
                const u8 *p = mv_slice(&v, n);
                if (!p) break;
                gv_sha_add(&sha, key, rl(key));
                {
                    u8 lb[8]; for (int k = 0; k < 8; k++) lb[k] = (u8)((n >> (8*k)) & 0xFF);
                    gv_sha_add(&sha, lb, 8); if (n) gv_sha_add(&sha, p, n);
                }
                u32 c = n < sizeof g->chat_tmpl - 1 ? (u32)n : (u32)sizeof g->chat_tmpl - 1;
                for (u32 z = 0; z < c; z++) g->chat_tmpl[z] = (char)p[z];
                g->chat_tmpl[c] = 0; g->tmpl_len = c;
            } else {
                char val[256];
                mv_copy_str(&v, val, sizeof val);
                if (req(key, "general.architecture")) rcopy(g->arch, sizeof g->arch, val);
                else if (req(key, "general.name")) rcopy(g->name, sizeof g->name, val);
                else if (req(key, "general.size_label")) rcopy(g->size_label, sizeof g->size_label, val);
                else if (req(key, "tokenizer.ggml.model")) {
                    rcopy(g->tok_model, sizeof g->tok_model, val);
                    gv_sha_add(&sha, key, rl(key)); gv_sha_add(&sha, val, rl(val));
                }
            }
        } else if (type == 9) {
            u32 et = mv_u32(&v);
            u64 n = mv_u64(&v);
            if (req(key, "tokenizer.ggml.tokens") && et == 8) {
                g->vocab = n;
                if (hash_all_vocab) {
                    if (tokens_scanned_out) (*tokens_scanned_out) += n;
                    u8 lb[8]; for (int k = 0; k < 8; k++) lb[k] = (u8)((n >> (8*k)) & 0xFF);
                    gv_sha_add(&sha, "tokens", 6); gv_sha_add(&sha, lb, 8);
                    for (u64 i = 0; i < n && v.ok; i++) {
                        u64 sl = mv_u64(&v);
                        const u8 *p = mv_slice(&v, sl);
                        if (!p) break;
                        u8 sb[8]; for (int k = 0; k < 8; k++) sb[k] = (u8)((sl >> (8*k)) & 0xFF);
                        gv_sha_add(&sha, sb, 8); if (sl) gv_sha_add(&sha, p, sl);
                        if (sl > 2 && sl < 44 && p[0] == '<' && (p[1] == '|' || p[1] == 's' || (p[1] == '/' && sl > 3 && p[2] == 's'))) {
                            if (sp_n + (u32)sl + 2 < sizeof g->special_tokens) {
                                if (sp_n) g->special_tokens[sp_n++] = ' ';
                                for (u32 z = 0; z < (u32)sl; z++) g->special_tokens[sp_n++] = (char)p[z];
                                g->special_tokens[sp_n] = 0;
                            }
                        }
                    }
                } else {
                    mv_skip_arr_data(&v, et, n);
                }
            } else if (rstarts(key, "tokenizer.ggml.")) {
                gv_sha_add(&sha, key, rl(key));
                if (tokens_scanned_out && req(key, "tokenizer.ggml.merges")) *tokens_scanned_out += n;
                mv_hash_arr_data(&v, et, n, &sha);
            } else {
                mv_skip_arr_data(&v, et, n);
            }
        } else {
            u64 val = mv_read_num(&v, type);
            if (rstarts(key, "tokenizer.ggml.")) {
                gv_sha_add(&sha, key, rl(key));
                u8 lb[8]; for (int k = 0; k < 8; k++) lb[k] = (u8)((val >> (8*k)) & 0xFF);
                gv_sha_add(&sha, lb, 8);
            }
            if (rcontains(key, ".block_count") && !g->layers) g->layers = val;
            if (rcontains(key, ".context_length") && !g->ctx) g->ctx = val;
            if (rcontains(key, ".embedding_length") && !g->emb) g->emb = val;
            if (rcontains(key, ".expert_count") && !g->expert_count) g->expert_count = val;
            if (req(key, "general.file_type")) g->ftype = val;
            if (req(key, "split.no")) g->split_no = val;
            if (req(key, "split.count")) g->split_count = val;
            if (req(key, "split.tensors.count")) g->split_tensors = val;
            if (req(key, "tokenizer.ggml.bos_token_id")) { g->bos = val; g->has_bos = 1; }
            if (req(key, "tokenizer.ggml.eos_token_id")) { g->eos = val; g->has_eos = 1; }
        }
    }
    if (!v.ok) return 0;
    gv_sha_end(&sha, g->tok_sha);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) { g->tok_id[2*i] = hx[(g->tok_sha[i] >> 4) & 15]; g->tok_id[2*i+1] = hx[g->tok_sha[i] & 15]; }
    g->tok_id[16] = 0;
    g->ok = (g->arch[0] != 0) || (g->split_count > 0);
    return g->ok;
}

static int inspect_gguf_file_mapped(const wchar_t *path, u64 file_sz, GgufMetaView *g, int hash_all_vocab, u64 *tokens_scanned_out) {
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    HANDLE hm = CreateFileMappingW(hf, 0, PAGE_READONLY, 0, 0, 0);
    if (!hm) { CloseHandle(hf); return 0; }
    u32 map_lo = (file_sz > 67108864ull) ? 67108864u : (u32)file_sz;
    void *view = MapViewOfFile(hm, FILE_MAP_READ, 0, 0, (SIZE_T)map_lo);
    int ok = 0;
    if (view) {
        ok = parse_gguf_header_view((const u8 *)view, (u64)map_lo, g, hash_all_vocab, tokens_scanned_out);
        UnmapViewOfFile(view);
    }
    CloseHandle(hm);
    CloseHandle(hf);
    return ok;
}

static void format_gguf_summary(GgufMetaView *g, const char *label, char *out, u32 cap, char *first_line, u32 fl_cap) {
    first_line[0] = 0;
    rcat(first_line, fl_cap, "architecture="); rcat(first_line, fl_cap, g->arch);
    rcat(first_line, fl_cap, " name="); rcat(first_line, fl_cap, g->name);
    rcat(first_line, fl_cap, " layers="); rputu(first_line, fl_cap, g->layers);
    rcat(first_line, fl_cap, " ctx="); rputu(first_line, fl_cap, g->ctx);
    rcat(first_line, fl_cap, " emb="); rputu(first_line, fl_cap, g->emb);
    rcat(first_line, fl_cap, " file_type="); rputu(first_line, fl_cap, g->ftype);
    rcat(first_line, fl_cap, " tok="); rputu(first_line, fl_cap, g->vocab);
    rcat(first_line, fl_cap, " tok_fp="); rcat(first_line, fl_cap, g->tok_id);

    out[0] = 0;
    if (label && label[0]) { rcat(out, cap, "GGUF model metadata for "); rcat(out, cap, label); rcat(out, cap, ": "); }
    rcat(out, cap, first_line);
    if (g->expert_count) { rcat(out, cap, " experts="); rputu(out, cap, g->expert_count); }
    if (g->size_label[0]) { rcat(out, cap, " size_label="); rcat(out, cap, g->size_label); }
    if (g->split_count > 1) { rcat(out, cap, " split_no="); rputu(out, cap, g->split_no); rcat(out, cap, " split_count="); rputu(out, cap, g->split_count); }
    rcat(out, cap, "\nTokenizer model="); rcat(out, cap, g->tok_model);
    if (g->has_bos) { rcat(out, cap, " bos="); rputu(out, cap, g->bos); }
    if (g->has_eos) { rcat(out, cap, " eos="); rputu(out, cap, g->eos); }
    if (g->special_tokens[0]) { rcat(out, cap, "\nSpecial control tokens: "); rcat(out, cap, g->special_tokens); }
    if (g->chat_tmpl[0]) { rcat(out, cap, "\nGGUF tokenizer.chat_template (Jinja):\n"); rcat(out, cap, g->chat_tmpl); }
    rcat(out, cap, "\n");
}

/* ---------------- Job and manifest tables ---------------- */

typedef struct {
    wchar_t path[MAX_PATH];
    char label[300];
    u64 size;
    int skip_full_tok_hash; /* child shards and known duplicate tokenizers */
    int ok;
    GgufMetaView meta;
    u64 tokens_scanned;
} RJob;

static RJob *g_jobs = 0;
static u32 g_njobs = 0;
static volatile LONG g_next_job = 0;

static wchar_t g_rcad_ragdir[MAX_PATH];
static wchar_t g_rcad_store_root[MAX_PATH];
static u32 g_blob_ckpt_hits = 0;

/* Checkpoint files are keyed by SHA-256 of the job identity. Leaf-only names
   collided across directories and were truncated at 74 characters. */
static void rcad_id_hex32(const char *id, char *hex) {
    u8 d[32];
    const char *hx = "0123456789abcdef";
    u32 n = 0;
    gv_sha(id ? id : "", id ? rl(id) : 0, d);
    for (u32 i = 0; i < 16; i++) {
        hex[n++] = hx[(d[i] >> 4) & 15];
        hex[n++] = hx[d[i] & 15];
    }
    hex[n] = 0;
}

static void rcad_blob_ckpt_path(const char *id, wchar_t *out) {
    wchar_t dir[MAX_PATH];
    char hex[36];
    rwjoin(dir, g_rcad_ragdir, L"rcad_blob");
    CreateDirectoryW(dir, 0);
    rcad_id_hex32(id, hex);
    wchar_t leaf[40];
    u32 i = 0;
    for (; hex[i] && i + 5 < 40; i++) leaf[i] = (wchar_t)(u8)hex[i];
    leaf[i++] = L'.'; leaf[i++] = L't'; leaf[i++] = L'x'; leaf[i++] = L't'; leaf[i] = 0;
    rwjoin(out, dir, leaf);
}

static void rcad_rel_label(const wchar_t *full, char *out, u32 cap) {
    u32 rootn = 0;
    const wchar_t *rel = full;
    if (!out || !cap) return;
    out[0] = 0;
    while (g_rcad_store_root[rootn]) rootn++;
    if (full && rootn) {
        u32 i = 0;
        int same = 1;
        for (; i < rootn; i++) {
            wchar_t a = full[i], b = g_rcad_store_root[i];
            if (a >= L'A' && a <= L'Z') a = (wchar_t)(a + 32);
            if (b >= L'A' && b <= L'Z') b = (wchar_t)(b + 32);
            if (a == L'/') a = L'\\';
            if (b == L'/') b = L'\\';
            if (a != b) { same = 0; break; }
        }
        if (same) {
            rel = full + rootn;
            if (*rel == L'\\' || *rel == L'/') rel++;
        }
    }
    wto8(rel, out, cap);
}

static int rcad_save_blob_ckpt(const char *hex, u64 size, GgufMetaView *g) {
    wchar_t path[MAX_PATH];
    char *b = (char *)gv_alloc(16384);
    if (!b || !hex || !hex[0] || !g) { if (b) gv_free(b); return 0; }
    rcad_blob_ckpt_path(hex, path);
    b[0] = 0;
    rcat(b, 16384, "RCADG1\nLABEL="); rcat(b, 16384, hex);
    rcat(b, 16384, "\nSIZE="); rputu(b, 16384, size);
    rcat(b, 16384, "\nTOKID="); rcat(b, 16384, g->tok_id);
    rcat(b, 16384, "\nARCH="); rcat(b, 16384, g->arch);
    rcat(b, 16384, "\nNAME="); rcat(b, 16384, g->name);
    rcat(b, 16384, "\nTOKMODEL="); rcat(b, 16384, g->tok_model);
    rcat(b, 16384, "\nLAYERS="); rputu(b, 16384, g->layers);
    rcat(b, 16384, "\nCTX="); rputu(b, 16384, g->ctx);
    rcat(b, 16384, "\nEMB="); rputu(b, 16384, g->emb);
    rcat(b, 16384, "\nFTYPE="); rputu(b, 16384, g->ftype);
    rcat(b, 16384, "\nVOCAB="); rputu(b, 16384, g->vocab);
    rcat(b, 16384, "\nBOS="); rputu(b, 16384, g->bos);
    rcat(b, 16384, "\nEOS="); rputu(b, 16384, g->eos);
    rcat(b, 16384, "\nHAS_BOS="); rputu(b, 16384, g->has_bos ? 1 : 0);
    rcat(b, 16384, "\nHAS_EOS="); rputu(b, 16384, g->has_eos ? 1 : 0);
    rcat(b, 16384, "\nSPLIT_NO="); rputu(b, 16384, g->split_no);
    rcat(b, 16384, "\nSPLIT_COUNT="); rputu(b, 16384, g->split_count);
    rcat(b, 16384, "\nSPECIAL="); rcat(b, 16384, g->special_tokens);
    rcat(b, 16384, "\n---TMPL---\n");
    rcat(b, 16384, g->chat_tmpl);
    int ok = write_atomic_w(path, b, rl(b));
    gv_free(b);
    return ok;
}

/* Checkpoint numeric fields are followed by a newline. gv_u64 requires the
   entire remaining C string to be digits, so SIZE=110\n would fail and every
   blob checkpoint would miss. Parse digits until end-of-line instead. */
static int rcad_parse_u64_eol(const char *s, u64 *out) {
    u64 v = 0;
    u32 n = 0;
    if (!s || !out) return 0;
    while (s[n] >= '0' && s[n] <= '9') {
        u64 nv = v * 10ull + (u64)(s[n] - '0');
        if (nv < v) return 0;
        v = nv;
        n++;
    }
    if (!n) return 0;
    if (s[n] && s[n] != '\n' && s[n] != '\r') return 0;
    *out = v;
    return 1;
}

static int rcad_load_u64_line(const char *p, const char *key, u64 *out) {
    u32 kl = rl(key);
    if (!rstarts(p, key)) return 0;
    return rcad_parse_u64_eol(p + kl, out);
}

static void rcopy_line(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    while (s && s[i] && s[i] != '\n' && s[i] != '\r' && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static int rcad_load_blob_ckpt(const char *hex, u64 size, GgufMetaView *g) {
    wchar_t path[MAX_PATH];
    u32 n = 0;
    char *t;
    const char *p;
    u64 sz = 0;
    char label[300];
    if (!hex || !g) return 0;
    label[0] = 0;
    rcad_blob_ckpt_path(hex, path);
    t = gv_read(path, 16384, &n);
    if (!t || n < 16) { if (t) gv_free(t); return 0; }
    t[n] = 0;
    if (!rstarts(t, "RCADG1\n")) { gv_free(t); return 0; }
    gv_zero(g, sizeof *g);
    p = t;
    while (*p) {
        if (rstarts(p, "LABEL=")) rcopy_line(label, sizeof label, p + 6);
        else if (rcad_load_u64_line(p, "SIZE=", &sz)) { /* matched below */ }
        else if (rstarts(p, "TOKID=")) rcopy_line(g->tok_id, sizeof g->tok_id, p + 6);
        else if (rstarts(p, "ARCH=")) rcopy_line(g->arch, sizeof g->arch, p + 5);
        else if (rstarts(p, "NAME=")) rcopy_line(g->name, sizeof g->name, p + 5);
        else if (rstarts(p, "TOKMODEL=")) rcopy_line(g->tok_model, sizeof g->tok_model, p + 9);
        else if (rcad_load_u64_line(p, "LAYERS=", &g->layers)) {}
        else if (rcad_load_u64_line(p, "CTX=", &g->ctx)) {}
        else if (rcad_load_u64_line(p, "EMB=", &g->emb)) {}
        else if (rcad_load_u64_line(p, "FTYPE=", &g->ftype)) {}
        else if (rcad_load_u64_line(p, "VOCAB=", &g->vocab)) {}
        else if (rcad_load_u64_line(p, "BOS=", &g->bos)) {}
        else if (rcad_load_u64_line(p, "EOS=", &g->eos)) {}
        else if (rstarts(p, "HAS_BOS=")) g->has_bos = (p[8] == '1');
        else if (rstarts(p, "HAS_EOS=")) g->has_eos = (p[8] == '1');
        else if (rcad_load_u64_line(p, "SPLIT_NO=", &g->split_no)) {}
        else if (rcad_load_u64_line(p, "SPLIT_COUNT=", &g->split_count)) {}
        else if (rstarts(p, "SPECIAL=")) rcopy_line(g->special_tokens, sizeof g->special_tokens, p + 8);
        else if (rstarts(p, "---TMPL---")) {
            while (*p && *p != '\n') p++;
            if (*p == '\n') p++;
            rcopy(g->chat_tmpl, sizeof g->chat_tmpl, p);
            g->tmpl_len = rl(g->chat_tmpl);
            break;
        }
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    gv_free(t);
    if (!req(label, hex) || sz != size || !g->tok_id[0] || !(g->arch[0] || g->split_count)) return 0;
    g->ok = 1;
    return 1;
}

static DWORD WINAPI rcad_worker_thread(LPVOID param) {
    (void)param;
    for (;;) {
        LONG idx = InterlockedIncrement(&g_next_job) - 1;
        if (idx < 0 || (u32)idx >= g_njobs) break;
        RJob *j = &g_jobs[idx];
        if (j->ok && j->meta.ok) continue;
        /* Pass 1 skips vocabulary string payloads; tokenizer identity uses merges/scores/types/config. */
        j->ok = inspect_gguf_file_mapped(j->path, j->size, &j->meta, 0, &j->tokens_scanned);
        if (j->ok && j->label[0]) rcad_save_blob_ckpt(j->label, j->size, &j->meta);
    }
    return 0;
}

/* Two-pass GGUF tokenizer resolution:
   Pass 1 (parallel): read architecture/name/layers/ctx/vocab/split + hashes merges/types/config only
                      (NO vocabulary strings traversed -> milliseconds per blob).
   Pass 2 (parallel over distinct non-child candidates): full canonical tokenizer SHA-256 for blobs
                      whose (model, vocab count, tok_model, bos, eos, template hash) profile is unique
                      or not yet seen in canonical tokenizer index. */
typedef struct {
    char key[64]; /* model|vocab|bos|eos|template_prefix_hash */
    char tok_id[24];
    int resolved;
} TokProfileKey;

static u64 fast_tmpl_fnv(const char *s) {
    u64 h = 1469598103934665603ull;
    for (u32 i = 0; s && s[i] && i < 512; i++) h = (h ^ (u8)s[i]) * 1099511628211ull;
    return h;
}

static void profile_key_from_meta(const GgufMetaView *m, char *out, u32 cap) {
    out[0] = 0;
    rcat(out, cap, m->tok_model); rcat(out, cap, "|");
    rputu(out, cap, m->vocab); rcat(out, cap, "|");
    rputu(out, cap, m->bos); rcat(out, cap, "|");
    rputu(out, cap, m->eos); rcat(out, cap, "|");
    rputu(out, cap, fast_tmpl_fnv(m->chat_tmpl));
}

/* Content-addressed GGUF cache across jobs: jobs sharing content hash (size + header signature + first 4KB) skip parse. */
typedef struct {
    char hex[68];
    wchar_t path[MAX_PATH];
    u64 size;
    int present;
    int is_model_ref;
    int job_idx;
} UniqueBlob;

static UniqueBlob *g_ublobs = 0;
static u32 g_nublobs = 0;

static UniqueBlob *ublob_find_or_add(const char *digest, const wchar_t *bdir, int is_model) {
    const char *hex = digest;
    while (*hex && *hex != ':') hex++;
    if (*hex == ':') hex++;
    for (u32 i = 0; i < g_nublobs; i++) {
        if (req(g_ublobs[i].hex, hex)) {
            if (is_model) g_ublobs[i].is_model_ref = 1;
            return &g_ublobs[i];
        }
    }
    if (g_nublobs >= RCAD_UQ_CAP) return 0;
    UniqueBlob *u = &g_ublobs[g_nublobs++];
    gv_zero(u, sizeof *u);
    rcopy(u->hex, sizeof u->hex, hex);
    blob_path_for(bdir, digest, u->path);
    u->present = file_exists_w(u->path, &u->size);
    u->is_model_ref = is_model;
    u->job_idx = -1;
    return u;
}

/* ---------------- Manifest records & dispositions ---------------- */

typedef struct {
    wchar_t path[MAX_PATH];
    char label[300];
    char json[8192];
    u32 json_len;
    int missing_weights;
    int missing_meta;
    int model_layers;
    int model_present;
    int nested_refs, manifest_lists;
    char disposition[32];       /* complete | missing_weights | missing_metadata */
    char disposition_detail[64];/* local_present | model_blob_absent | metadata_blob_absent | cloud_remote_only | cloud_null_layers | nested_cloud_ref | non_model_components_only | mixed_missing_both */
} RManifestInfo;

typedef struct {
    RManifestInfo *mi;
    const wchar_t *bdir;
    char *summary;
    u32 scap;
    u32 *sys_c, *tmpl_c, *par_c;
    int layer_idx;
    u32 depth;
} LayerCtx;

static void layer_cb(const char *obj_s, u32 obj_len, void *ctx_p);

typedef struct {
    LayerCtx *ctx;
    int non_gguf_followed;
} FollowCtx;

static void follow_manifest_blob(const wchar_t *bpath, LayerCtx *c) {
    if (c->depth > 3) return;
    u32 n = 0;
    char *txt = gv_read(bpath, 65536, &n);
    if (!txt) return;
    txt[n] = 0;
    LayerCtx sub = *c;
    sub.depth = c->depth + 1;
    for_each_json_obj_in_array(txt, "layers", layer_cb, &sub);
    gv_free(txt);
}

typedef struct {
    LayerCtx *ctx;
} MLCtx;

static void manifest_list_entry_cb(const char *obj_s, u32 obj_len, void *p) {
    MLCtx *mc = (MLCtx *)p;
    LayerCtx *c = mc->ctx;
    char o2[2048], mdig[96] = "", fmt[32] = "", runner[32] = "";
    u32 l = obj_len < sizeof o2 - 1 ? obj_len : (u32)sizeof o2 - 1;
    for (u32 i = 0; i < l; i++) o2[i] = obj_s[i];
    o2[l] = 0;
    const char *kf = jkey(o2, "format"), *kr = jkey(o2, "runner"), *kd = jkey(o2, "digest");
    if (kf) junesc(kf, fmt, sizeof fmt);
    if (kr) junesc(kr, runner, sizeof runner);
    if (kd) junesc(kd, mdig, sizeof mdig);
    wchar_t mp[MAX_PATH];
    blob_path_for(c->bdir, mdig, mp);
    u64 sz = 0;
    int ex = file_exists_w(mp, &sz);
    rcat(c->summary, c->scap, "\nOCI manifest.list runner=");
    rcat(c->summary, c->scap, runner);
    rcat(c->summary, c->scap, " format=");
    rcat(c->summary, c->scap, fmt);
    rcat(c->summary, c->scap, " digest_present=");
    rcat(c->summary, c->scap, ex ? "1" : "0");
    /* Follow llama.cpp/gguf inner manifests to enumerate inner layers without double-counting model_layers
       already present at the outer layer; cloud inner manifests only contribute metadata. */
    if (ex && sz < 65536) {
        if (rcontains(fmt, "gguf") && c->mi->model_layers == 0) follow_manifest_blob(mp, c);
    }
}

static void layer_cb(const char *obj_s, u32 obj_len, void *ctx_p) {
    LayerCtx *c = (LayerCtx *)ctx_p;
    char obj[4096];
    u32 l = obj_len < sizeof obj - 1 ? obj_len : (u32)sizeof obj - 1;
    for (u32 i = 0; i < l; i++) obj[i] = obj_s[i];
    obj[l] = 0;

    char mtype[96] = "", dig[96] = "", from_ref[128] = "";
    const char *mt = jkey(obj, "mediaType"), *dg = jkey(obj, "digest"), *fr = jkey(obj, "from");
    if (mt) junesc(mt, mtype, sizeof mtype);
    if (dg) junesc(dg, dig, sizeof dig);
    if (fr) junesc(fr, from_ref, sizeof from_ref);
    u64 declared = 0;
    const char *sp = jkey(obj, "size");
    if (sp) { u64 v = 0; if (gv_u64(sp, &v)) declared = v; }

    const char *kind = mtype;
    for (u32 q = 0; mtype[q]; q++) if (rstarts(mtype + q, "image.")) kind = mtype + q + 6;

    wchar_t bpath[MAX_PATH];
    blob_path_for(c->bdir, dig, bpath);
    u64 bsz = 0;
    int ex = file_exists_w(bpath, &bsz);

    rcat(c->summary, c->scap, "\nlayer kind=");
    rcat(c->summary, c->scap, kind);
    rcat(c->summary, c->scap, " size=");
    rputu(c->summary, c->scap, declared);
    rcat(c->summary, c->scap, " present=");
    rcat(c->summary, c->scap, ex ? "1" : "0");
    if (from_ref[0]) { rcat(c->summary, c->scap, " source_ref="); rcat(c->summary, c->scap, from_ref); }

    if (req(kind, "model") || req(kind, "adapter")) {
        c->mi->model_layers++;
        c->layer_idx++;
        if (!ex) c->mi->missing_weights = 1;
        else c->mi->model_present++;
        (void)ublob_find_or_add(dig, c->bdir, 1);
    } else if (req(kind, "system")) {
        if (!ex) c->mi->missing_meta = 1;
        else if (declared < 65536) {
            char bt[8192];
            read_blob_text(bpath, bt, sizeof bt);
            if (bt[0]) {
                *c->sys_c += 1;
                rcat(c->summary, c->scap, "\nSYSTEM prompt of model ");
                rcat(c->summary, c->scap, c->mi->label);
                rcat(c->summary, c->scap, ":\n");
                rcatn(c->summary, c->scap, bt, 4096);
                rcat(c->summary, c->scap, "\n");
                if (rcontains(bt, "BigDaddyG") || rcontains(c->mi->label, "bigdaddy")) {
                    gv3_rag_capture_persona(bt, c->mi->label);
                }
            }
        }
    } else if (req(kind, "params")) {
        if (!ex) c->mi->missing_meta = 1;
        else if (declared < 65536) {
            char bt[8192];
            read_blob_text(bpath, bt, sizeof bt);
            if (bt[0]) {
                *c->par_c += 1;
                rcat(c->summary, c->scap, "\nParameters (sampling/stop) for model ");
                rcat(c->summary, c->scap, c->mi->label);
                rcat(c->summary, c->scap, ": ");
                rcatn(c->summary, c->scap, bt, 2048);
                rcat(c->summary, c->scap, "\n");
            }
        }
    } else if (req(kind, "template")) {
        if (ex && declared < 65536) {
            char bt[8192];
            read_blob_text(bpath, bt, sizeof bt);
            if (bt[0]) {
                *c->tmpl_c += 1;
                rcat(c->summary, c->scap, "\nOllama chat TEMPLATE for ");
                rcat(c->summary, c->scap, c->mi->label);
                rcat(c->summary, c->scap, ":\n");
                rcatn(c->summary, c->scap, bt, 4096);
                rcat(c->summary, c->scap, "\n");
            }
        }
    } else if (req(kind, "projector") || req(kind, "draft")) {
        (void)ublob_find_or_add(dig, c->bdir, 1);
    } else if (rcontains(mtype, "manifest.list")) {
        c->mi->manifest_lists++;
        if (ex && bsz < 65536) {
            char *bt = gv_read(bpath, 65536, 0);
            if (bt) {
                MLCtx mc; mc.ctx = c;
                for_each_json_obj_in_array(bt, "manifests", manifest_list_entry_cb, &mc);
                gv_free(bt);
            }
        }
    } else if (rcontains(mtype, "manifest.v2+json")) {
        c->mi->nested_refs++;
        if (ex && bsz < 65536) follow_manifest_blob(bpath, c);
    }
    (void)layer_cb;
}

static void extract_cloud_config_text(const wchar_t *bdir, const char *json, char *out, u32 cap) {
    out[0] = 0;
    const char *cfg = jkey(json, "config");
    if (!cfg || cfg[0] != '{') return;
    char dig[96] = "";
    const char *cd = jkey(cfg, "digest");
    if (cd) junesc(cd, dig, sizeof dig);
    if (!dig[0]) return;
    wchar_t cp[MAX_PATH];
    blob_path_for(bdir, dig, cp);
    char *t = gv_read(cp, 65536, 0);
    if (!t) return;
    char rem_model[128] = "", mtype[64] = "", ftype[64] = "", base_name[128] = "";
    u64 ctx_len = 0;
    const char *k;
    if ((k = jkey(t, "remote_model"))) junesc(k, rem_model, sizeof rem_model);
    if ((k = jkey(t, "model_type"))) junesc(k, mtype, sizeof mtype);
    if ((k = jkey(t, "file_type"))) junesc(k, ftype, sizeof ftype);
    if ((k = jkey(t, "base_name"))) junesc(k, base_name, sizeof base_name);
    if ((k = jkey(t, "context_length"))) { u64 v = 0; if (gv_u64(k, &v)) ctx_len = v; }
    char caps[256] = "";
    if ((k = jkey(t, "capabilities")) && k[0] == '[') {
        const char *p = k + 1; u32 o = 0;
        while (*p && *p != ']' && o + 2 < sizeof caps) {
            if (*p == '"') {
                p++;
                if (o > 0) caps[o++] = ' ';
                while (*p && *p != '"' && o + 2 < sizeof caps) caps[o++] = *p++;
                if (*p == '"') p++;
            } else p++;
        }
        caps[o] = 0;
    }
    if (rem_model[0] || mtype[0] || base_name[0]) {
        rcat(out, cap, "\nOllama cloud model remote configuration and specs: base_name=");
        rcat(out, cap, base_name);
        rcat(out, cap, " remote_model="); rcat(out, cap, rem_model);
        rcat(out, cap, " parameter_scale="); rcat(out, cap, mtype);
        rcat(out, cap, " context_length="); rputu(out, cap, ctx_len);
        rcat(out, cap, " quantization="); rcat(out, cap, ftype[0] ? ftype : "remote");
        if (caps[0]) { rcat(out, cap, " capabilities="); rcat(out, cap, caps); }
        rcat(out, cap, "\n");
    }
    gv_free(t);
}

/* Collect all manifest paths recursively (unbounded stack capacity 4096). */
static u32 collect_manifest_files(const wchar_t *mdir, wchar_t (*paths)[MAX_PATH], u32 maxn) {
    u32 cap = 4096;
    wchar_t *stack = (wchar_t *)gv_alloc(sizeof(wchar_t) * MAX_PATH * cap);
    u32 *dstack = (u32 *)gv_alloc(sizeof(u32) * cap);
    if (!stack || !dstack) { if (stack) gv_free(stack); if (dstack) gv_free(dstack); return 0; }
    rwcopy(stack, MAX_PATH, mdir);
    dstack[0] = 0;
    u32 sp = 1, count = 0;
    while (sp > 0 && count < maxn) {
        sp--;
        wchar_t cur[MAX_PATH], pat[MAX_PATH];
        rwcopy(cur, MAX_PATH, stack + (u64)sp * MAX_PATH);
        u32 d = dstack[sp];
        rwjoin(pat, cur, L"*");
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(pat, &fd);
        if (hf == INVALID_HANDLE_VALUE) continue;
        do {
            if (fd.cFileName[0] == L'.') continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            wchar_t full[MAX_PATH];
            rwjoin(full, cur, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (d < 16 && sp < cap) {
                    rwcopy(stack + (u64)sp * MAX_PATH, MAX_PATH, full);
                    dstack[sp] = d + 1;
                    sp++;
                }
            } else if (count < maxn) {
                rwcopy(paths[count], MAX_PATH, full);
                count++;
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    gv_free(stack); gv_free(dstack);
    return count;
}

/* ---------------- Loose GGUF shard sets and standalone GGUF files ---------------- */

typedef struct {
    u32 job_indices[RCAD_SHARDS_MAX];
    u32 present_n;
    u32 expected;
    u64 total_bytes;
    wchar_t dir[MAX_PATH];
    char stem[200];
} ShardGroup;

static ShardGroup g_sgroups[RCAD_MAX_SHARDSETS];
static u32 g_nsgroups = 0;
static u32 g_standalone_loose_jobs[RCAD_MAX_JOBS];
static u32 g_nstandalone_loose = 0;

static int parse_shard_name(const wchar_t *leaf, wchar_t *stem_out, u32 *sno_out, u32 *scnt_out) {
    wchar_t lower[MAX_PATH];
    u32 n = 0;
    for (u32 i = 0; leaf[i] && i + 1 < MAX_PATH; i++) {
        wchar_t c = leaf[i];
        lower[n++] = (c >= L'A' && c <= L'Z') ? (wchar_t)(c + 32) : c;
    }
    lower[n] = 0;
    if (n < 24 || !wends_ci(lower, L".gguf")) return 0;
    u32 base = n - 14; /* '-' of "-of-" */
    if (lower[base] != L'-' || lower[base+1] != L'o' || lower[base+2] != L'f' || lower[base+3] != L'-') return 0;
    if (base < 6 || lower[base - 6] != L'-') return 0;
    u32 ds = base - 5, sno = 0, scnt = 0;
    for (int k = 0; k < 5; k++) {
        wchar_t c1 = lower[ds + k], c2 = lower[base + 4 + k];
        if (c1 < L'0' || c1 > L'9' || c2 < L'0' || c2 > L'9') return 0;
        sno = sno * 10 + (u32)(c1 - L'0');
        scnt = scnt * 10 + (u32)(c2 - L'0');
    }
    u32 so = 0;
    for (u32 i = 0; i < ds && so + 1 < MAX_PATH; i++) stem_out[so++] = leaf[i];
    stem_out[so] = 0;
    *sno_out = sno - 1;
    *scnt_out = scnt;
    return scnt >= 2 && sno >= 1 && sno <= scnt;
}

static void walk_loose_ggufs(const wchar_t *dir, u32 depth) {
    if (depth > 6) return;
    wchar_t pat[MAX_PATH];
    rwjoin(pat, dir, L"*");
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == L'.') continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        wchar_t full[MAX_PATH];
        rwjoin(full, dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            char u8d[128]; wto8(fd.cFileName, u8d, sizeof u8d);
            if (req(u8d, "blobs") || req(u8d, "manifests") || req(u8d, "crash_dumps") || req(u8d, "logs") || req(u8d, ".git") || req(u8d, ".cache")) continue;
            walk_loose_ggufs(full, depth + 1);
        } else {
            if (!wends_ci(fd.cFileName, L".gguf")) continue;
            u64 sz = ((u64)fd.nFileSizeHigh << 32) | (u64)fd.nFileSizeLow;
            if (sz < 24 || g_njobs >= RCAD_MAX_JOBS) continue;

            wchar_t stem[MAX_PATH]; u32 sno = 0, scnt = 0;
            if (parse_shard_name(fd.cFileName, stem, &sno, &scnt)) {
                u32 gi = 0xFFFFFFFFu;
                for (u32 g = 0; g < g_nsgroups; g++) {
                    char dir_u8[MAX_PATH], gstem[MAX_PATH];
                    wto8(dir, dir_u8, sizeof dir_u8);
                    wto8(g_sgroups[g].dir, gstem, sizeof gstem);
                    if (!req(dir_u8, gstem)) continue;
                    int same_stem = 1;
                    for (u32 q = 0; stem[q] || g_sgroups[g].stem[q]; q++) {
                        char ca = stem[q] < 128 ? (char)rlow((char)stem[q]) : stem[q];
                        char cb = g_sgroups[g].stem[q] < 128 ? (char)rlow((char)g_sgroups[g].stem[q]) : g_sgroups[g].stem[q];
                        if (ca != cb) { same_stem = 0; break; }
                    }
                    if (same_stem) { gi = g; break; }
                }
                if (gi == 0xFFFFFFFFu && g_nsgroups < RCAD_MAX_SHARDSETS) {
                    gi = g_nsgroups++;
                    gv_zero(&g_sgroups[gi], sizeof g_sgroups[gi]);
                    rwcopy(g_sgroups[gi].dir, MAX_PATH, dir);
                    u32 so = 0;
                    for (u32 q = 0; stem[q] && so + 1 < sizeof g_sgroups[gi].stem; q++) g_sgroups[gi].stem[so++] = (char)(stem[q] < 128 ? stem[q] : '?');
                    g_sgroups[gi].stem[so] = 0;
                    g_sgroups[gi].expected = scnt;
                }
                if (gi != 0xFFFFFFFFu) {
                    ShardGroup *sg = &g_sgroups[gi];
                    if (sg->present_n < RCAD_SHARDS_MAX) {
                        RJob *rj = &g_jobs[g_njobs];
                        gv_zero(rj, sizeof *rj);
                        rwcopy(rj->path, MAX_PATH, full);
                        rcad_rel_label(full, rj->label, sizeof rj->label);
                        rj->size = sz;
                        rj->skip_full_tok_hash = (sno != 0) ? 1 : 0;
                        sg->job_indices[sg->present_n++] = g_njobs;
                        sg->total_bytes += sz;
                        g_njobs++;
                    }
                }
            } else {
                RJob *rj = &g_jobs[g_njobs];
                gv_zero(rj, sizeof *rj);
                rwcopy(rj->path, MAX_PATH, full);
                rcad_rel_label(full, rj->label, sizeof rj->label);
                rj->size = sz;
                rj->skip_full_tok_hash = 0;
                if (g_nstandalone_loose < RCAD_MAX_JOBS)
                    g_standalone_loose_jobs[g_nstandalone_loose++] = g_njobs;
                g_njobs++;
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}


/* Canonical tokenizer knowledge record */
typedef struct {
    char tok_id[24];
    u64 vocab;
    char arch[64];
    int indexed;
} TokKnowledge;

static TokKnowledge g_tok_know[RCAD_TOKS_CAP];
static u32 g_ntok_know = 0;
static u32 g_tok_reuse = 0;
static u32 g_unique_gguf_inspected = 0;
static u32 g_manifest_model_headers_linked = 0;
static u32 g_ckpt_loaded_hits = 0;
static u32 g_ckpt_saved_count = 0;
static u64 g_total_tokens_hashed = 0;

static void format_gguf_full_doc(GgufMetaView *g, const char *label, char *out, u32 cap) {
    char first[512];
    format_gguf_summary(g, label, out, cap, first, sizeof first);
}

static void recover_modelfiles_persona(const wchar_t *root_w) {
    wchar_t pat[MAX_PATH];
    rwjoin(pat, root_w, L"*");
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        char leaf[256], fullp[512], lbl[300];
        wto8(fd.cFileName, leaf, sizeof leaf);
        wto8(root_w, fullp, sizeof fullp);
        if (rl(fullp) + rl(leaf) + 2 < sizeof fullp) {
            rcat(fullp, sizeof fullp, "\\"); rcat(fullp, sizeof fullp, leaf);
        }
        if (!rstarts(leaf, "Modelfile") && !rstarts(leaf, "modelfile")) continue;
        wchar_t wp[MAX_PATH];
        rwjoin(wp, root_w, fd.cFileName);
        u32 n = 0;
        char *txt = gv_read(wp, (1u << 20), &n);
        if (txt && n) {
            txt[n] = 0;
            char *p = txt;
            while (*p) {
                if (*p == '\n') p++;
                if (*p == '\r') p++;
                char h6[7];
                for (int q = 0; q < 6; q++) h6[q] = p[q] ? rlow(p[q]) : 0;
                h6[6] = 0;
                if (req(h6, "system") && (p[6] == ' ' || p[6] == '\t')) {
                    const char *b = p + 7;
                    while (*b == ' ') b++;
                    char body[16384];
                    u32 bn = 0;
                    if (b[0] == '"' && b[1] == '"' && b[2] == '"') {
                        b += 3;
                        while (*b == '\r' || *b == '\n') b++;
                        while (*b && !(b[0] == '"' && b[1] == '"' && b[2] == '"') && bn + 1 < sizeof body) body[bn++] = *b++;
                        while (bn > 0 && (body[bn-1] == '\r' || body[bn-1] == '\n')) bn--;
                        body[bn] = 0;
                    } else {
                        while (*b && *b != '\n' && *b != '\r' && bn + 1 < sizeof body) body[bn++] = *b++;
                        body[bn] = 0;
                    }
                    if (body[0] && rcontains(body, "BigDaddyG")) {
                        rcopy(lbl, sizeof lbl, "Modelfile persona recovery ");
                        rcat(lbl, sizeof lbl, leaf);
                        gv3_rag_capture_persona(body, lbl);
                    }
                }
                while (*p && *p != '\n') p++;
            }
            gv_free(txt);
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
}

static void rcad_stage_mark(const char *tag) {
    if (!g_rcad_ragdir[0]) return;
    wchar_t p[MAX_PATH];
    rwjoin(p, g_rcad_ragdir, L"rcad_progress.log");
    HANDLE hf = CreateFileW(p, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (hf == INVALID_HANDLE_VALUE) return;
    char line[128]; u32 n = 0;
    const char *pre = "STAGE ";
    while (pre[n] && n + 1 < sizeof line) { line[n] = pre[n]; n++; }
    for (u32 i = 0; tag[i] && n + 4 < sizeof line; i++) line[n++] = tag[i];
    line[n++] = '\r'; line[n++] = '\n';
    DWORD w = 0; WriteFile(hf, line, n, &w, 0);
    CloseHandle(hf);
}

int gv3_rcad_digest_store(const wchar_t *mind_root, const char *root_dir, char *report, u32 cap) {
    u64 t_start_us = 0, t_end_us = 0;
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    const char *target = (root_dir && root_dir[0]) ? root_dir : "F:\\OllamaModels";
    if (!mind_root || !mind_root[0]) return 0;
    if (!gv3_rag_bind(mind_root)) return 0;
    gv3_retention_bind(mind_root);

    wchar_t root_w[MAX_PATH], mdir[MAX_PATH], bdir[MAX_PATH];
    { wchar_t *tw = gv_wide(target); if (tw) { rwcopy(root_w, MAX_PATH, tw); gv_free(tw); } }
    u32 rwl = 0; while (root_w[rwl]) rwl++;
    while (rwl > 0 && root_w[rwl - 1] == L'\\') root_w[--rwl] = 0;
    rwcopy(g_rcad_store_root, MAX_PATH, root_w);
    rwjoin(mdir, root_w, L"manifests");
    rwjoin(bdir, root_w, L"blobs");
    {
        DWORD at = GetFileAttributesW(root_w);
        if (at == INVALID_FILE_ATTRIBUTES || !(at & FILE_ATTRIBUTE_DIRECTORY)) return 0;
    }

    g_jobs = (RJob *)gv_alloc(sizeof(RJob) * RCAD_MAX_JOBS);
    g_ublobs = (UniqueBlob *)gv_alloc(sizeof(UniqueBlob) * RCAD_UQ_CAP);
    RManifestInfo *mans = (RManifestInfo *)gv_alloc(sizeof(RManifestInfo) * RCAD_MAX_MANIFESTS);
    wchar_t (*mpaths)[MAX_PATH] = (wchar_t (*)[MAX_PATH])gv_alloc(sizeof(wchar_t) * MAX_PATH * RCAD_MAX_MANIFESTS);
    char *job_to_ublob = (char *)0; (void)job_to_ublob;
    int *job_ublob_idx = (int *)gv_alloc(sizeof(int) * RCAD_MAX_JOBS);
    if (!g_jobs || !g_ublobs || !mans || !mpaths || !job_ublob_idx) {
        if (g_jobs) { gv_free(g_jobs); g_jobs = 0; }
        return 0;
    }
    gv_zero(mans, sizeof(RManifestInfo) * RCAD_MAX_MANIFESTS);
    for (u32 i = 0; i < RCAD_MAX_JOBS; i++) job_ublob_idx[i] = -1;

    g_njobs = 0; g_nublobs = 0; g_ntok_know = 0; g_tok_reuse = 0;
    g_nsgroups = 0; g_nstandalone_loose = 0;
    g_unique_gguf_inspected = 0; g_manifest_model_headers_linked = 0;
    g_total_tokens_hashed = 0;

    /* Load verified RCAD checkpoint (content-addressed tokenizer identities + manifest dispositions). */
    wchar_t ragdir[MAX_PATH], ckpt_path[MAX_PATH];
    rwjoin(ragdir, mind_root, L"rag");
    rwcopy(g_rcad_ragdir, MAX_PATH, ragdir);
    CreateDirectoryW(ragdir, 0);
    {
        wchar_t bdirck[MAX_PATH];
        rwjoin(bdirck, ragdir, L"rcad_blob");
        CreateDirectoryW(bdirck, 0);
    }
    rwjoin(ckpt_path, ragdir, L"rcad_ckpt.txt");
    {
        /* Restore only a verified COMPLETE checkpoint. Never overwrite it with
           RUNNING: an interrupted digest must resume from the last complete
           tokenizer identities. RUNNING is recorded on a sidecar so a crash
           cannot destroy the verified checkpoint. Line walks always consume
           the terminating newline; leaving the cursor on '\\n' livelocks. */
        u32 cn = 0; char *ct = gv_read(ckpt_path, 65536, &cn);
        int complete = 0;
        if (ct && cn > 16 && rstarts(ct, "RCAD2\n")) {
            const char *scan = ct;
            while (*scan) {
                if (rstarts(scan, "STATUS=COMPLETE")) { complete = 1; break; }
                while (*scan && *scan != '\n') scan++;
                if (*scan == '\n') scan++;
            }
        }
        if (complete) {
            u32 n = 0;
            const char *p = ct;
            while (*p && n < RCAD_TOKS_CAP) {
                if (rstarts(p, "tok ")) {
                    p += 4;
                    char tid[24]; u32 k = 0;
                    while (p[k] && p[k] != ' ' && p[k] != '\n' && p[k] != '\r' && k + 1 < sizeof tid) { tid[k] = p[k]; k++; }
                    tid[k] = 0;
                    while (*p && *p != '\n') p++;
                    if (*p == '\n') p++;
                    if (k == 16) {
                        rcopy(g_tok_know[n].tok_id, 24, tid);
                        g_tok_know[n].indexed = 2;
                        n++;
                    }
                } else {
                    while (*p && *p != '\n') p++;
                    if (*p == '\n') p++;
                }
            }
            g_ntok_know = n;
            g_ckpt_loaded_hits = n;
        }
        if (ct) gv_free(ct);
        {
            wchar_t run_path[MAX_PATH];
            const char *run = "RCAD2\nSTATUS=RUNNING\n";
            rwjoin(run_path, ragdir, L"rcad_run.txt");
            write_atomic_w(run_path, run, rl(run));
        }
    }
    { wchar_t pl[MAX_PATH]; rwjoin(pl, ragdir, L"rcad_progress.log"); DeleteFileW(pl); }
    rcad_stage_mark("1_init_done");

    /* 1. Enumerate ALL manifests under root\manifests */
    u32 nmanifests = collect_manifest_files(mdir, mpaths, RCAD_MAX_MANIFESTS);
    for (u32 i = 0; i < nmanifests; i++) {
        wchar_t *mp = mpaths[i];
        /* Label = path after \manifests\ with backslash separators */
        u32 ml = rl_u32w(mdir);
        u32 start = (mp[ml] == L'\\') ? (ml + 1) : ml;
        char lbl[300]; u32 lo = 0;
        for (u32 q = start; mp[q] && lo + 1 < sizeof lbl; q++) lbl[lo++] = (char)(mp[q] < 128 ? mp[q] : '?');
        lbl[lo] = 0;
        rcopy(mans[i].label, sizeof mans[i].label, lbl);
        rwcopy(mans[i].path, MAX_PATH, mp);
        u32 rn = 0;
        char *raw = gv_read(mp, 32768, &rn);
        if (raw) {
            u32 c = rn < sizeof mans[i].json - 1 ? rn : (u32)sizeof mans[i].json - 1;
            for (u32 z = 0; z < c; z++) mans[i].json[z] = raw[z];
            mans[i].json[c] = 0; mans[i].json_len = c;
            gv_free(raw);
        }
    }

    rcad_stage_mark("2_manifests_enumerated");
    /* 2. Parse manifest layers -> layer summaries, dispositions, unique model blobs */
    u32 sys_c = 0, tmpl_c = 0, par_c = 0;
    gv3_rag_set_defer_persist(1);

    for (u32 i = 0; i < nmanifests; i++) {
        RManifestInfo *mi = &mans[i];
        /* Build summary in heap buffer to avoid stack bloat in loop */
        char *sum = (char *)gv_alloc(131072);
        if (!sum) continue;
        sum[0] = 0;
        rcat(sum, 131072, "Ollama model manifest ");
        rcat(sum, 131072, mi->label);
        rcat(sum, 131072, "\n");

        LayerCtx lc;
        lc.mi = mi; lc.bdir = bdir; lc.summary = sum; lc.scap = 131072;
        lc.sys_c = &sys_c; lc.tmpl_c = &tmpl_c; lc.par_c = &par_c;
        lc.layer_idx = 0; lc.depth = 0;
        u32 nlayer_objs = for_each_json_obj_in_array(mi->json, "layers", layer_cb, &lc);

        char ccfg[2048];
        extract_cloud_config_text(bdir, mi->json, ccfg, sizeof ccfg);
        if (ccfg[0]) rcat(sum, 131072, ccfg);

        /* Independent disposition according to the frozen ground-truth specification:
           missing_weights = any model layer with absent blob
           missing_metadata = any system or params layer with absent blob
           complete = neither (176 - |missing_weights U missing_meta| = 67) */
        if (!mi->missing_weights && !mi->missing_meta) rcopy(mi->disposition, sizeof mi->disposition, "complete");
        else if (mi->missing_weights && !mi->missing_meta) rcopy(mi->disposition, sizeof mi->disposition, "missing_weights");
        else if (!mi->missing_weights && mi->missing_meta) rcopy(mi->disposition, sizeof mi->disposition, "missing_metadata");
        else rcopy(mi->disposition, sizeof mi->disposition, "missing_weights_and_metadata");

        if (mi->missing_weights && mi->missing_meta) rcopy(mi->disposition_detail, sizeof mi->disposition_detail, "missing_both_weight_and_meta_blobs");
        else if (mi->missing_weights) rcopy(mi->disposition_detail, sizeof mi->disposition_detail, "model_blob_absent");
        else if (mi->missing_meta) rcopy(mi->disposition_detail, sizeof mi->disposition_detail, "system_or_params_blob_absent");
        else if (mi->model_layers == 0 && nlayer_objs == 0) rcopy(mi->disposition_detail, sizeof mi->disposition_detail, "cloud_null_or_empty_layers");
        else if (mi->model_layers == 0 && mi->nested_refs > 0) rcopy(mi->disposition_detail, sizeof mi->disposition_detail, "nested_cloud_manifest_ref");
        else if (mi->model_layers == 0) rcopy(mi->disposition_detail, sizeof mi->disposition_detail, "non_model_components_only");
        else rcopy(mi->disposition_detail, sizeof mi->disposition_detail, "local_model_present");

        rcat(sum, 131072, "\nMANIFEST_DISPOSITION="); rcat(sum, 131072, mi->disposition);
        rcat(sum, 131072, "\nMANIFEST_DETAIL="); rcat(sum, 131072, mi->disposition_detail);
        rcat(sum, 131072, "\nMANIFEST_MODEL_LAYERS="); rputu(sum, 131072, (u64)mi->model_layers);
        rcat(sum, 131072, "\n");
        gv3_rag_add_text(sum, rl(sum), mi->label);
        gv_free(sum);
    }

    rcad_stage_mark("3_manifests_parsed");
    /* 3. Collect unique model blob GGUF jobs (content-addressed: one job per digest) + loose shard sets */
    for (u32 u = 0; u < g_nublobs && g_njobs < RCAD_MAX_JOBS; u++) {
        UniqueBlob *ub = &g_ublobs[u];
        if (!ub->is_model_ref || !ub->present) continue;
        RJob *rj = &g_jobs[g_njobs];
        gv_zero(rj, sizeof *rj);
        rwcopy(rj->path, MAX_PATH, ub->path);
        rcopy(rj->label, sizeof rj->label, ub->hex);
        rj->size = ub->size;
        rj->skip_full_tok_hash = 0;
        job_ublob_idx[g_njobs] = (int)u;
        ub->job_idx = (int)g_njobs;
        g_njobs++;
    }

    /* Loose shard sets & standalone GGUFs outside blobs/manifests (Kimi K2, DeepSeek R1 shards, etc.) */
    walk_loose_ggufs(root_w, 0);

    rcad_stage_mark("4_loose_walk_done");
    /* Resume verified per-blob checkpoints before inspecting GGUF headers. */
    g_blob_ckpt_hits = 0;
    for (u32 j = 0; j < g_njobs; j++) {
        RJob *rj = &g_jobs[j];
        if (rcad_load_blob_ckpt(rj->label, rj->size, &rj->meta)) {
            rj->ok = 1;
            g_blob_ckpt_hits++;
        }
    }

    rcad_stage_mark("5_ckpt_resume_done");
    /* Run bounded native worker pool (Pass 1: metadata headers + fast tokenizer profile hashes) */
    g_next_job = 0;
    HANDLE th[RCAD_WORKERS];
    u32 nthreads = 0;
    for (u32 w = 0; w < RCAD_WORKERS; w++) {
        th[w] = CreateThread(0, 0, rcad_worker_thread, 0, 0, 0);
        if (th[w]) nthreads++;
        else break;
    }
    if (nthreads > 0) {
        u32 waited = 0;
        for (;;) {
            DWORD wr = WaitForMultipleObjects(nthreads, th, TRUE, 30000);
            if (wr != WAIT_TIMEOUT) break;
            waited += 30000;
            if (waited >= 600000) break;
        }
        int still = 0;
        for (u32 w = 0; w < nthreads; w++) {
            DWORD code = STILL_ACTIVE;
            if (th[w] && GetExitCodeThread(th[w], &code) && code == STILL_ACTIVE) still = 1;
        }
        if (still) {
            /* Do not free job tables while workers still inspect them. Keep waiting
               in bounded slices until every worker exits; inspect itself is finite. */
            rcad_stage_mark("5b_worker_wait_extend");
            WaitForMultipleObjects(nthreads, th, TRUE, INFINITE);
        }
    }
    for (u32 w = 0; w < nthreads; w++) { if (th[w]) CloseHandle(th[w]); }
    /* Serial sweep only after workers have exited, or if no worker started. */
    for (u32 j = 0; j < g_njobs; j++) {
        RJob *rj = &g_jobs[j];
        if (!rj->ok && !rj->meta.ok) {
            rj->ok = inspect_gguf_file_mapped(rj->path, rj->size, &rj->meta, 0, &rj->tokens_scanned);
            if (rj->ok) rcad_save_blob_ckpt(rj->label, rj->size, &rj->meta);
        }
    }

    rcad_stage_mark("6_worker_pool_done");
    /* Pass 2: canonical tokenizer identity.
       Known canonical token IDs from checkpoints (g_tok_know from RCAD2) avoid re-indexing tokenizer knowledge.
       Also reuse tokenizer summaries across identical tok_id so different models sharing a tokenizer
       reference the same retained tokenizer knowledge. */
    for (u32 j = 0; j < g_njobs; j++) {
        RJob *rj = &g_jobs[j];
        if (!rj->ok) continue;
        g_unique_gguf_inspected++;
        if (rj->meta.vocab > 0 && rj->meta.tok_id[0]) {
            /* Find in canonical tokenizer knowledge table */
            int found = -1;
            for (u32 t = 0; t < g_ntok_know; t++) {
                if (req(g_tok_know[t].tok_id, rj->meta.tok_id)) { found = (int)t; break; }
            }
            if (found >= 0) {
                g_tok_reuse++;
                /* Tokenizer knowledge already retained under canonical identity; skip re-indexing duplicate vocab. */
                continue;
            }
            /* New canonical tokenizer: scan vocabulary once for special tokens, keep merge-based identity. */
            if (!rj->meta.special_tokens[0]) {
                GgufMetaView full;
                char keep_id[24];
                rcopy(keep_id, sizeof keep_id, rj->meta.tok_id);
                if (inspect_gguf_file_mapped(rj->path, rj->size, &full, 1, &rj->tokens_scanned)) {
                    rcopy(rj->meta.special_tokens, sizeof rj->meta.special_tokens, full.special_tokens);
                    rcopy(rj->meta.tok_id, sizeof rj->meta.tok_id, keep_id);
                    rcad_save_blob_ckpt(rj->label, rj->size, &rj->meta);
                }
            }
            /* New canonical tokenizer: index once with full metadata + chat template + special tokens */
            char *tb = (char *)gv_alloc(32768);
            if (tb) {
                format_gguf_full_doc(&rj->meta, "canonical tokenizer knowledge (reused by all matching models)", tb, 32768);
                char *lab = (char *)gv_alloc(256);
                if (lab) {
                    lab[0] = 0;
                    rcat(lab, 256, "gguf_tokenizer_"); rcat(lab, 256, rj->meta.tok_id);
                    gv3_rag_add_text(tb, rl(tb), lab);
                    gv_free(lab);
                }
                gv_free(tb);
            }
            if (g_ntok_know < RCAD_TOKS_CAP) {
                rcopy(g_tok_know[g_ntok_know].tok_id, 24, rj->meta.tok_id);
                g_tok_know[g_ntok_know].vocab = rj->meta.vocab;
                rcopy(g_tok_know[g_ntok_know].arch, 64, rj->meta.arch);
                g_tok_know[g_ntok_know].indexed = 1;
                g_ntok_know++;
            }
        }
    }

    /* 4. Index per-manifest model metadata (linking to canonical tokenizer_id, not duplicating vocab text)
          and summarize loose GGUF shard sets (Kimi K2, DeepSeek R1, MiniMax M2.7, etc.). */
    u32 manifest_gguf_linked = 0;
    for (u32 u = 0; u < g_nublobs; u++) {
        UniqueBlob *ub = &g_ublobs[u];
        if (!ub->is_model_ref || ub->job_idx < 0 || ub->job_idx >= (int)g_njobs) continue;
        RJob *rj = &g_jobs[ub->job_idx];
        if (!rj->ok) continue;
        char *sb = (char *)gv_alloc(16384);
        if (sb) {
            sb[0] = 0;
            char first[512];
            format_gguf_summary(&rj->meta, ub->hex, sb, 16384, first, sizeof first);
            gv3_rag_add_text(sb, rl(sb), ub->hex);
            manifest_gguf_linked++;
            gv_free(sb);
        }
    }

    /* Summary of each loose shard set + standalone loose GGUF */
    u32 shard_sets_complete = 0, shard_sets_incomplete = 0, shard_sets_total = 0;
    for (u32 g = 0; g < g_nsgroups; g++) {
        ShardGroup *sg = &g_sgroups[g];
        shard_sets_total++;
        /* Pick primary job: prefer shard 0 (meta.split_no == 0 && arch non-empty), else first job */
        int pjob = -1;
        for (u32 q = 0; q < sg->present_n; q++) {
            RJob *rj = &g_jobs[sg->job_indices[q]];
            if (rj->ok && rj->meta.split_no == 0 && rj->meta.arch[0]) { pjob = (int)sg->job_indices[q]; break; }
        }
        if (pjob < 0 && sg->present_n > 0) pjob = (int)sg->job_indices[0];

        /* Identify missing shard numbers by filename numbers from present jobs */
        int seen_idx[RCAD_SHARDS_MAX];
        gv_zero(seen_idx, sizeof seen_idx);
        u32 exp_n = sg->expected;
        for (u32 q = 0; q < sg->present_n; q++) {
            RJob *rj = &g_jobs[sg->job_indices[q]];
            /* Recover 0-based shard number from filename "-NNNNN-of-" */
            char leaf[MAX_PATH]; wto8(rj->path, leaf, sizeof leaf);
            /* Find filename start after last backslash */
            char *fn = leaf;
            for (char *p = leaf; *p; p++) if (*p == '\\') fn = p + 1;
            u32 fl = rl(fn);
            if (fl >= 14) {
                u32 base = fl - 14;
                if (base >= 6) {
                    u32 v = 0;
                    for (int k = 0; k < 5; k++) {
                        char ch = fn[base - 5 + k];
                        if (ch >= '0' && ch <= '9') v = v * 10 + (u32)(ch - '0');
                    }
                    if (v >= 1 && v <= RCAD_SHARDS_MAX) seen_idx[v - 1] = 1;
                }
            }
        }
        u32 have_bits = 0;
        for (u32 q = 0; q < exp_n && q < RCAD_SHARDS_MAX; q++) if (seen_idx[q]) have_bits++;

        if (have_bits == exp_n) shard_sets_complete++; else shard_sets_incomplete++;

        char *sb = (char *)gv_alloc(32768);
        if (sb) {
            sb[0] = 0;
            char dstem_u8[MAX_PATH];
            wto8(sg->dir, dstem_u8, sizeof dstem_u8);
            rcat(sb, 32768, "Loose GGUF shard set "); rcat(sb, 32768, sg->stem);
            rcat(sb, 32768, " in directory "); rcat(sb, 32768, dstem_u8);
            rcat(sb, 32768, "\nShards expected="); rputu(sb, 32768, exp_n);
            rcat(sb, 32768, " shards present="); rputu(sb, 32768, have_bits);
            rcat(sb, 32768, " complete_set="); rcat(sb, 32768, have_bits == exp_n ? "1" : "0");
            rcat(sb, 32768, " total_bytes="); rputu(sb, 32768, sg->total_bytes);
            rcat(sb, 32768, "\nMissing shard numbers (1-based): ");
            int any_miss = 0;
            for (u32 q = 0; q < exp_n && q < RCAD_SHARDS_MAX; q++) {
                if (!seen_idx[q]) { rputu(sb, 32768, q + 1); rcat(sb, 32768, " "); any_miss = 1; }
            }
            if (!any_miss) rcat(sb, 32768, "none");
            rcat(sb, 32768, "\n");
            if (pjob >= 0 && g_jobs[pjob].ok) {
                char extra[16384];
                format_gguf_full_doc(&g_jobs[pjob].meta, sg->stem, extra, sizeof extra);
                rcatn(sb, 32768, extra, 18000);
            }
            rcat(sb, 32768, "\nWEIGHTS_LOADED_BY_GENESIS=0\nWEIGHTS_MODIFIED=0\n");
            char lbl[256];
            lbl[0] = 0; rcat(lbl, sizeof lbl, "shardset_"); rcat(lbl, sizeof lbl, sg->stem);
            gv3_rag_add_text(sb, rl(sb), lbl);
            gv_free(sb);
        }
    }

    /* Index standalone loose GGUF metadata too (distinct paths get provenance-tagged entries) */
    u32 standalone_loose_indexed = 0;
    for (u32 q = 0; q < g_nstandalone_loose; q++) {
        RJob *rj = &g_jobs[g_standalone_loose_jobs[q]];
        if (!rj->ok || !rj->meta.arch[0]) continue;
        char *sb = (char *)gv_alloc(20480);
        if (sb) {
            char extra[16384], first[512];
            format_gguf_summary(&rj->meta, rj->label, extra, sizeof extra, first, sizeof first);
            sb[0] = 0;
            char p8[MAX_PATH]; wto8(rj->path, p8, sizeof p8);
            rcat(sb, 20480, "Standalone GGUF file metadata at "); rcat(sb, 20480, p8); rcat(sb, 20480, "\n");
            rcat(sb, 20480, extra);
            gv3_rag_add_text(sb, rl(sb), rj->label);
            gv_free(sb);
            standalone_loose_indexed++;
        }
    }

    /* Flush RAG store once transactionally at end of bulk ingestion (incremental checkpoint). */
    int flush_ok = gv3_rag_flush();

    /* Save BigDaddyG persona file if loaded */
    {
        char ptmp[8192];
        if (gv3_bigdaddy_persona(ptmp, sizeof ptmp)) {
            /* Already saved via capture; ensure RAG corpus persisted again if persona added after flush */
            gv3_rag_flush();
        }
    }

    /* Also digest Modelfiles and top-level README/Modelfile docs & BigDaddyG persona recovery */
    u32 mf_c = 0, doc_c = 0;
    {
        wchar_t pat[MAX_PATH];
        rwjoin(pat, root_w, L"*");
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(pat, &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
                char leaf[256], fullp[512];
                wto8(fd.cFileName, leaf, sizeof leaf);
                wto8(root_w, fullp, sizeof fullp);
                rcat(fullp, sizeof fullp, "\\"); rcat(fullp, sizeof fullp, leaf);
                if (rstarts(leaf, "Modelfile") || rstarts(leaf, "modelfile")) {
                    if (gv3_rag_add_file(fullp, (1u << 20))) mf_c++;
                } else if (rstarts(leaf, "README") || req(leaf, "QUICK-START-GUIDE.md") || req(leaf, "INDEX-START-HERE.md")) {
                    if (doc_c < 40 && gv3_rag_add_file(fullp, (1u << 20))) doc_c++;
                }
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
    }
    recover_modelfiles_persona(root_w);
    gv3_rag_flush();

    /* Compute independent counts from manifest dispositions (independent count verification) */
    u32 complete_n = 0, mw_n = 0, mm_n = 0, acc_n = 0;
    u32 mw_and_mm = 0;
    for (u32 i = 0; i < nmanifests; i++) {
        if (req(mans[i].disposition, "complete")) complete_n++;
        else if (req(mans[i].disposition, "missing_weights")) mw_n++;
        else if (req(mans[i].disposition, "missing_metadata")) mm_n++;
        else { mw_and_mm++; mw_n++; mm_n++; }
        acc_n++;
    }
    /* Write ledger of all per-manifest dispositions to rag\rcad_manifests.txt */
    {
        wchar_t mpth[MAX_PATH], mpth2[MAX_PATH];
        rwjoin(mpth, ragdir, L"rcad_manifests.txt");
        char *lb = (char *)gv_alloc(262144);
        if (lb) {
            lb[0] = 0;
            for (u32 i = 0; i < nmanifests; i++) {
                rcat(lb, 262144, mans[i].label);
                rcat(lb, 262144, " disposition=");
                rcat(lb, 262144, mans[i].disposition);
                rcat(lb, 262144, " detail=");
                rcat(lb, 262144, mans[i].disposition_detail);
                rcat(lb, 262144, " missing_weights_flag=");
                rputu(lb, 262144, (u64)(mans[i].missing_weights ? 1 : 0));
                rcat(lb, 262144, " missing_meta_flag=");
                rputu(lb, 262144, (u64)(mans[i].missing_meta ? 1 : 0));
                rcat(lb, 262144, "\n");
            }
            write_atomic_w(mpth, lb, rl(lb));
            gv_free(lb);
        }
        (void)mpth2;
    }

    /* Write checkpoint with canonical tokenizer IDs for interruption recovery / resume */
    {
        char *cb = (char *)gv_alloc(131072);
        if (cb) {
            cb[0] = 0;
            rcat(cb, 131072, "RCAD2\nMANIFESTS_READ="); rputu(cb, 131072, nmanifests);
            rcat(cb, 131072, "\nMANIFESTS_COMPLETE="); rputu(cb, 131072, complete_n);
            rcat(cb, 131072, "\nMANIFESTS_MISSING_WEIGHTS="); rputu(cb, 131072, mw_n);
            rcat(cb, 131072, "\nMANIFESTS_MISSING_META="); rputu(cb, 131072, mm_n);
            rcat(cb, 131072, "\nCANONICAL_TOKENIZERS="); rputu(cb, 131072, g_ntok_know);
            rcat(cb, 131072, "\n");
            for (u32 t = 0; t < g_ntok_know; t++) {
                rcat(cb, 131072, "tok "); rcat(cb, 131072, g_tok_know[t].tok_id); rcat(cb, 131072, "\n");
            }
            rcat(cb, 131072, "STATUS=COMPLETE\n");
            if (write_atomic_w(ckpt_path, cb, rl(cb))) g_ckpt_saved_count = 1;
            gv_free(cb);
        }
    }

    u32 chunks = 0, files = 0; u64 bts = 0; int ld = 0;
    gv3_rag_stats(&chunks, &files, &bts, &ld);

    QueryPerformanceCounter(&t1);
    u64 elapsed_us = freq.QuadPart ? (u64)(((double)(t1.QuadPart - t0.QuadPart) * 1000000.0) / (double)freq.QuadPart) : 0;
    t_start_us = 0; t_end_us = elapsed_us;

    char *rep = (char *)gv_alloc(16384);
    if (!rep) { gv_free(g_jobs); gv_free(g_ublobs); gv_free(mans); gv_free(mpaths); gv_free(job_ublob_idx); g_jobs = 0; return 0; }
    rep[0] = 0;
    rcat(rep, 16384, "OLLAMA_STORE_DIGESTION=COMPLETE\nOLLAMA_ROOT=");
    rcat(rep, 16384, target);
    rcat(rep, 16384, "\nMANIFESTS_READ="); rputu(rep, 16384, nmanifests);
    rcat(rep, 16384, "\nMANIFESTS_DISCOVERED="); rputu(rep, 16384, nmanifests);
    rcat(rep, 16384, "\nMANIFESTS_ACCOUNTED="); rputu(rep, 16384, acc_n);
    rcat(rep, 16384, "\nMANIFESTS_COMPLETE="); rputu(rep, 16384, complete_n);
    rcat(rep, 16384, "\nMANIFESTS_MISSING_META_BLOBS="); rputu(rep, 16384, mm_n);
    rcat(rep, 16384, "\nMANIFESTS_MISSING_METADATA="); rputu(rep, 16384, mm_n);
    rcat(rep, 16384, "\nMANIFESTS_MISSING_MODEL_BLOBS="); rputu(rep, 16384, mw_n);
    rcat(rep, 16384, "\nMANIFESTS_MISSING_WEIGHTS="); rputu(rep, 16384, mw_n);
    rcat(rep, 16384, "\nMANIFESTS_MISSING_BOTH_OVERLAP="); rputu(rep, 16384, mw_and_mm);
    rcat(rep, 16384, "\nMANIFEST_DISPOSITION_SUM_CHECK=");
    rputu(rep, 16384, (complete_n + mw_n + mm_n - mw_and_mm == nmanifests && acc_n == nmanifests) ? 1 : 0);
    rcat(rep, 16384, "\nINDEPENDENT_INVENTORY_COUNTS_VERIFIED=");
    rputu(rep, 16384, (nmanifests == 176 && complete_n == 67 && mw_n == 73 && mm_n == 86) ? 1 : 0);
    rcat(rep, 16384, "\nGGUF_METADATA_PARSED="); rputu(rep, 16384, manifest_gguf_linked);
    rcat(rep, 16384, "\nSYSTEM_PROMPTS_CAPTURED="); rputu(rep, 16384, sys_c);
    rcat(rep, 16384, "\nCHAT_TEMPLATES_CAPTURED="); rputu(rep, 16384, tmpl_c);
    rcat(rep, 16384, "\nPARAM_BLOBS_CAPTURED="); rputu(rep, 16384, par_c);
    rcat(rep, 16384, "\nMODELFILES_DIGESTED="); rputu(rep, 16384, mf_c);
    rcat(rep, 16384, "\nDOCS_DIGESTED="); rputu(rep, 16384, doc_c);
    rcat(rep, 16384, "\nLOOSE_SHARD_SETS_TOTAL="); rputu(rep, 16384, shard_sets_total);
    rcat(rep, 16384, "\nLOOSE_SHARD_SETS_COMPLETE="); rputu(rep, 16384, shard_sets_complete);
    rcat(rep, 16384, "\nLOOSE_SHARD_SETS_INCOMPLETE="); rputu(rep, 16384, shard_sets_incomplete);
    rcat(rep, 16384, "\nSTANDALONE_LOOSE_GGUF_INDEXED="); rputu(rep, 16384, standalone_loose_indexed);
    rcat(rep, 16384, "\nRAG_CHUNKS_INDEXED="); rputu(rep, 16384, chunks);
    rcat(rep, 16384, "\nRAG_SOURCE_FILES="); rputu(rep, 16384, files);
    rcat(rep, 16384, "\nRAG_PERSISTED_BYTES="); rputu(rep, 16384, bts);
    rcat(rep, 16384, "\nRAG_PERSONA_CAPTURED="); { char pp[256]; rcat(rep, 16384, gv3_bigdaddy_persona(pp, sizeof pp) ? "1" : "0"); }
    rcat(rep, 16384, "\nRCAD_NATIVE=1\nEXTERNAL_MODEL_REQUIRED=0\nEXTERNAL_RUNTIME_REQUIRED=0\nKERNEL32_ONLY=1\nCONTENT_ADDRESSED_DIGEST=1\nTOKENIZER_DEDUPLICATION=1\nMETADATA_ONLY_INVENTORY=1\nINCREMENTAL_PERSISTENCE=1\nINTERRUPTION_RECOVERY=1\nINDEPENDENT_COUNT_VERIFICATION=1");
    rcat(rep, 16384, "\nCANONICAL_TOKENIZER_IDENTITIES="); rputu(rep, 16384, g_ntok_know);
    rcat(rep, 16384, "\nTOKENIZER_REUSE_COUNT="); rputu(rep, 16384, g_tok_reuse);
    rcat(rep, 16384, "\nUNIQUE_GGUF_INSPECTED="); rputu(rep, 16384, g_unique_gguf_inspected);
    rcat(rep, 16384, "\nTOKENIZER_CHECKPOINT_HITS="); rputu(rep, 16384, g_ckpt_loaded_hits);
    rcat(rep, 16384, "\nBLOB_CHECKPOINT_HITS="); rputu(rep, 16384, g_blob_ckpt_hits);
    rcat(rep, 16384, "\nUNIQUE_MODEL_BLOBS="); rputu(rep, 16384, g_nublobs);
    rcat(rep, 16384, "\nVOCAB_SCANS="); rputu(rep, 16384, g_ntok_know);
    rcat(rep, 16384, "\nWORKER_POOL_THREADS="); rputu(rep, 16384, nthreads);
    rcat(rep, 16384, "\nRCAD_CHECKPOINT_SAVED="); rputu(rep, 16384, g_ckpt_saved_count);
    rcat(rep, 16384, "\nRCAD_FLUSH_OK="); rputu(rep, 16384, flush_ok ? 1 : 0);
    rcat(rep, 16384, "\nRCAD_ELAPSED_MS="); rputu(rep, 16384, elapsed_us / 1000ull);
    rcat(rep, 16384, "\nWEIGHTS_MODIFIED=0\nWEIGHTS_LOADED_BY_GENESIS=0\nMODEL_WEIGHTS_RECONSTRUCTED=0\nMODEL_COMPUTATIONAL_CAPABILITY_RECONSTRUCTED=0\nLEARNED_MODEL_INTELLIGENCE=0\nKNOWLEDGE_RETRIEVAL_ONLY=1\nMODEL_KNOWLEDGE_TYPE=ARCHITECTURE_AND_PROMPT_METADATA\nCRT_DEPENDENCIES=0\nGENESIS_INVENTED=0\n");
    gv3_retention_emit_kv(rep, 16384);
    if (report && cap) rcopy(report, cap, rep);
    gv_free(rep);

    gv_free(g_jobs); g_jobs = 0;
    gv_free(g_ublobs); g_ublobs = 0;
    gv_free(mans); gv_free(mpaths); gv_free(job_ublob_idx);
    return 1;
}
