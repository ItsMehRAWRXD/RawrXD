/* Incremental token context: ingest once, index, restore, retrieve without rescan.
   Each calling thread owns an independent bound root/session index. Kernel32 TLS. */
#include "gv3_context.h"

#define CTX_WORD 48
#define CTX_BYTEMAX (96ull << 20)
#define CTX_FACT0 64
#define CTX_TERM0 256
#define CTX_SESSN 95

typedef struct { char name[CTX_WORD]; i64 value; u64 pos; } CtxFact;
typedef struct { char word[CTX_WORD]; u64 first, last, count; u32 used; } CtxTerm;

typedef struct {
    wchar_t root[MAX_PATH], text[MAX_PATH], idx[MAX_PATH];
    char session[CTX_SESSN + 1];
    u64 tokens, bytes, load_us, query_us, idx_bytes;
    u32 nf, fcap, tbuck, rescans, hits, index_ready, bound;
    CtxFact *fact;
    CtxTerm *term;
} CtxSess;

static volatile LONG g_tls_boot;
static DWORD g_tls = TLS_OUT_OF_INDEXES;
static volatile LONG64 g_freq;

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int tokch(char c) {
    c = lowc(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}
static void copy(char *d, u32 cap, const char *s) {
    u32 i = 0; if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; } d[i] = 0;
}
static int eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (lowc(*a) != lowc(*b)) return 0; a++; b++; }
    return !*a && !*b;
}
static u32 hashw(const char *s) {
    u32 h = 2166136261u;
    while (s && *s) { h ^= (u8)lowc(*s++); h *= 16777619u; }
    return h;
}
static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}
static void putu(char *out, u32 cap, u32 *n, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    put(out, cap, n, t + i);
}
static void puti(char *out, u32 cap, u32 *n, i64 v) {
    if (v < 0) { put(out, cap, n, "-"); putu(out, cap, n, (u64)(-v)); }
    else putu(out, cap, n, (u64)v);
}
static int parse_i(const char *s, i64 *out) {
    i64 v = 0; int any = 0, neg = 0;
    if (!s || !out) return 0;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') { any = 1; v = v * 10 + (*s - '0'); s++; }
    if (!any || *s) return 0;
    *out = neg ? -v : v; return 1;
}
static int parse_u(const char *s, u64 *out) {
    u64 v = 0; int any = 0;
    if (!s || !out || *s == '-') return 0;
    while (*s >= '0' && *s <= '9') { any = 1; v = v * 10 + (u64)(*s - '0'); s++; }
    if (!any || *s) return 0;
    *out = v; return 1;
}
static u64 file_bytes(const wchar_t *path) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    LARGE_INTEGER sz;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return (u64)sz.QuadPart;
}
static u64 now_us(void) {
    LARGE_INTEGER v, f;
    if (!g_freq) {
        if (QueryPerformanceFrequency(&f) && f.QuadPart)
            InterlockedCompareExchange64(&g_freq, (LONG64)f.QuadPart, 0);
    }
    QueryPerformanceCounter(&v);
    return g_freq ? ((u64)v.QuadPart * 1000000ull) / (u64)g_freq : 0;
}

static int ctx_boot(void) {
    LONG prev = InterlockedCompareExchange(&g_tls_boot, 1, 0);
    if (prev == 0) {
        DWORD slot = TlsAlloc();
        g_tls = slot;
        InterlockedExchange(&g_tls_boot, slot == TLS_OUT_OF_INDEXES ? 3 : 2);
        return slot != TLS_OUT_OF_INDEXES;
    }
    while (g_tls_boot == 1) Sleep(0);
    return g_tls_boot == 2;
}

static CtxSess *ctx(void) {
    CtxSess *c;
    if (!ctx_boot()) return 0;
    c = (CtxSess *)TlsGetValue(g_tls);
    if (c) return c;
    c = (CtxSess *)gv_alloc(sizeof(CtxSess));
    if (!c) return 0;
    gv_zero(c, sizeof(CtxSess));
    if (!TlsSetValue(g_tls, c)) { gv_free(c); return 0; }
    return c;
}

static void drop_mem(CtxSess *c) {
    if (!c) return;
    c->nf = 0; c->tokens = 0; c->bytes = 0; c->idx_bytes = 0; c->index_ready = 0;
    if (c->term && c->tbuck) gv_zero(c->term, (u64)c->tbuck * sizeof(CtxTerm));
}

static int paths(CtxSess *c, const char *session) {
    u32 i = 0, j, slen = 0;
    if (!c) return 0;
    while (c->root[i] && i + 1 < MAX_PATH) i++;
    if (!c->root[0] || c->root[i]) return 0;
    if (session) while (session[slen]) slen++;
    if (i + 1 + 4 + slen + 4 >= MAX_PATH) return 0;
    {
        u32 p = 0;
        while (c->root[p]) { c->text[p] = c->root[p]; c->idx[p] = c->root[p]; p++; }
        c->text[p] = L'\\'; c->idx[p] = L'\\'; p++;
        {
            const wchar_t *a = L"ctx_";
            for (j = 0; a[j]; j++) { c->text[p] = a[j]; c->idx[p] = a[j]; p++; }
        }
        if (session) for (j = 0; session[j]; j++) {
            wchar_t ch = (wchar_t)(u8)session[j];
            c->text[p] = ch; c->idx[p] = ch; p++;
        }
        c->text[p] = L'.'; c->text[p + 1] = L't'; c->text[p + 2] = L'x'; c->text[p + 3] = L't'; c->text[p + 4] = 0;
        c->idx[p] = L'.'; c->idx[p + 1] = L'i'; c->idx[p + 2] = L'd'; c->idx[p + 3] = L'x'; c->idx[p + 4] = 0;
    }
    copy(c->session, CTX_SESSN + 1, session ? session : "");
    return 1;
}

static int grow_facts(CtxSess *c) {
    u32 ncap;
    CtxFact *n;
    if (!c) return 0;
    if (c->fcap > 0x7FFFFFFFu) return 0;
    ncap = c->fcap ? c->fcap * 2 : CTX_FACT0;
    if (ncap < c->fcap) return 0;
    n = (CtxFact *)gv_alloc((u64)ncap * sizeof(CtxFact));
    if (!n) return 0;
    gv_zero(n, (u64)ncap * sizeof(CtxFact));
    if (c->fact) { gv_copy(n, c->fact, (u64)c->nf * sizeof(CtxFact)); gv_free(c->fact); }
    c->fact = n; c->fcap = ncap; return 1;
}
static int grow_terms(CtxSess *c, u32 need) {
    u32 ncap, i, ocap;
    CtxTerm *old, *n;
    if (!c) return 0;
    ncap = c->tbuck ? c->tbuck : CTX_TERM0;
    old = c->term;
    ocap = c->tbuck;
    if (need > 0x3FFFFFFFu) return 0;
    while (ncap < need * 2) {
        if (ncap > 0x7FFFFFFFu) return 0;
        ncap *= 2;
    }
    n = (CtxTerm *)gv_alloc((u64)ncap * sizeof(CtxTerm));
    if (!n) return 0;
    gv_zero(n, (u64)ncap * sizeof(CtxTerm));
    c->term = n; c->tbuck = ncap;
    if (old) {
        for (i = 0; i < ocap; i++) if (old[i].used) {
            u32 h = hashw(old[i].word) % c->tbuck, s;
            for (s = 0; s < c->tbuck; s++) {
                CtxTerm *t = &c->term[(h + s) % c->tbuck];
                if (!t->used) { *t = old[i]; break; }
            }
        }
        gv_free(old);
    }
    return 1;
}
static CtxTerm *term_slot(CtxSess *c, const char *word, int create) {
    u32 h, s, used = 0;
    if (!c) return 0;
    if (!c->tbuck && !grow_terms(c, CTX_TERM0)) return 0;
    for (s = 0; s < c->tbuck; s++) if (c->term[s].used) used++;
    if (create && used * 2 >= c->tbuck && !grow_terms(c, c->tbuck + 1)) return 0;
    h = hashw(word) % c->tbuck;
    for (s = 0; s < c->tbuck; s++) {
        CtxTerm *t = &c->term[(h + s) % c->tbuck];
        if (t->used && eq(t->word, word)) return t;
        if (!t->used) {
            if (!create) return 0;
            t->used = 1; copy(t->word, CTX_WORD, word); t->first = t->last = t->count = 0;
            return t;
        }
    }
    return 0;
}
static int add_fact(CtxSess *c, const char *name, i64 value, u64 pos) {
    u32 i;
    if (!c) return 0;
    for (i = 0; i < c->nf; i++) if (eq(c->fact[i].name, name)) { c->fact[i].value = value; c->fact[i].pos = pos; return 1; }
    if (c->nf >= c->fcap && !grow_facts(c)) return 0;
    copy(c->fact[c->nf].name, CTX_WORD, name);
    c->fact[c->nf].value = value; c->fact[c->nf].pos = pos; c->nf++;
    return 1;
}

static int scan_text(CtxSess *c, const char *text, u64 bytes, int reset) {
    u64 i = 0, tok; char word[CTX_WORD], prev[CTX_WORD], prev2[CTX_WORD];
    u32 k; i64 v; CtxTerm *tm;
    if (!c || !text) return 0;
    tok = reset ? 0 : c->tokens;
    if (reset) drop_mem(c);
    prev[0] = prev2[0] = 0;
    while (i < bytes) {
        while (i < bytes && !tokch(text[i])) i++;
        if (i >= bytes) break;
        k = 0;
        while (i < bytes && tokch(text[i]) && k + 1 < CTX_WORD) word[k++] = lowc(text[i++]);
        while (i < bytes && tokch(text[i])) i++;
        word[k] = 0;
        if (tok == 0xFFFFFFFFFFFFFFFFull) return 0;
        tok++;
        tm = term_slot(c, word, 1);
        if (!tm) return 0;
        if (!tm->count) tm->first = tok; tm->last = tok; tm->count++;
        if (eq(prev, "is") && prev2[0] && parse_i(word, &v) && !add_fact(c, prev2, v, tok)) return 0;
        copy(prev2, CTX_WORD, prev); copy(prev, CTX_WORD, word);
    }
    c->tokens = tok; c->bytes += bytes; c->index_ready = 1;
    return 1;
}

static int persist_idx(CtxSess *c) {
    u32 i, used = 0, n = 0, cap;
    char *buf;
    int ok;
    u64 need;
    if (!c || !c->idx[0]) return 0;
    for (i = 0; i < c->tbuck; i++) if (c->term && c->term[i].used) used++;
    need = 128ull + (u64)c->nf * 96ull + (u64)used * 96ull;
    if (need > 0xFFFFFFFFull) return 0;
    cap = (u32)need;
    buf = (char *)gv_alloc(cap);
    if (!buf) return 0;
    buf[0] = 0;
    put(buf, cap, &n, "CTX1\ntokens "); putu(buf, cap, &n, c->tokens); put(buf, cap, &n, "\nbytes ");
    putu(buf, cap, &n, c->bytes); put(buf, cap, &n, "\n");
    for (i = 0; i < c->nf; i++) {
        put(buf, cap, &n, "fact "); put(buf, cap, &n, c->fact[i].name); put(buf, cap, &n, " ");
        puti(buf, cap, &n, c->fact[i].value); put(buf, cap, &n, " "); putu(buf, cap, &n, c->fact[i].pos);
        put(buf, cap, &n, "\n");
    }
    for (i = 0; i < c->tbuck; i++) if (c->term && c->term[i].used) {
        put(buf, cap, &n, "term "); put(buf, cap, &n, c->term[i].word); put(buf, cap, &n, " ");
        putu(buf, cap, &n, c->term[i].first); put(buf, cap, &n, " "); putu(buf, cap, &n, c->term[i].last);
        put(buf, cap, &n, " "); putu(buf, cap, &n, c->term[i].count); put(buf, cap, &n, "\n");
    }
    ok = n && n + 1 < cap && gv_write(c->idx, buf, n);
    gv_free(buf);
    c->idx_bytes = ok ? file_bytes(c->idx) : 0;
    return ok;
}

static char *read_all(const wchar_t *path, u64 *bytes) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    LARGE_INTEGER sz; char *b; DWORD got = 0;
    if (bytes) *bytes = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || (u64)sz.QuadPart > CTX_BYTEMAX) { CloseHandle(h); return 0; }
    b = (char *)gv_alloc((u64)sz.QuadPart + 1);
    if (!b || !ReadFile(h, b, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart) { gv_free(b); CloseHandle(h); return 0; }
    CloseHandle(h); b[got] = 0; if (bytes) *bytes = got; return b;
}

static int restore_idx(CtxSess *c) {
    u32 n = 0; char *text, *cur, *line;
    if (!c || !c->idx[0]) return 0;
    text = read_all(c->idx, 0);
    if (!text) {
        HANDLE h = CreateFileW(c->idx, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
        LARGE_INTEGER sz;
        if (h == INVALID_HANDLE_VALUE) return 0;
        if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 32 * 1024 * 1024) { CloseHandle(h); return 0; }
        text = (char *)gv_alloc((u64)sz.QuadPart + 1);
        if (!text || !ReadFile(h, text, (DWORD)sz.QuadPart, &n, 0)) { gv_free(text); CloseHandle(h); return 0; }
        CloseHandle(h); text[n] = 0;
    }
    drop_mem(c);
    cur = text;
    line = gv_line(&cur);
    if (!line || !eq(line, "CTX1")) { gv_free(text); drop_mem(c); return 0; }
    while ((line = gv_line(&cur)) != 0) {
        if (gv_starts(line, "tokens ")) {
            if (!parse_u(line + 7, &c->tokens)) { gv_free(text); drop_mem(c); return 0; }
        } else if (gv_starts(line, "bytes ")) {
            if (!parse_u(line + 6, &c->bytes)) { gv_free(text); drop_mem(c); return 0; }
        } else if (gv_starts(line, "fact ")) {
            char *t[4]; int k = gv_split(line + 5, t, 4, "");
            i64 v = 0; u64 pos = 0;
            if (k != 3 || !t[0][0] || !parse_i(t[1], &v) || !parse_u(t[2], &pos) || !add_fact(c, t[0], v, pos)) {
                gv_free(text); drop_mem(c); return 0;
            }
        } else if (gv_starts(line, "term ")) {
            char *t[5]; int k = gv_split(line + 5, t, 5, "");
            CtxTerm *tm; u64 first = 0, last = 0, count = 0;
            if (k != 4 || !parse_u(t[1], &first) || !parse_u(t[2], &last) || !parse_u(t[3], &count) ||
                (tm = term_slot(c, t[0], 1)) == 0) {
                gv_free(text); drop_mem(c); return 0;
            }
            tm->first = first; tm->last = last; tm->count = count;
        } else {
            gv_free(text); drop_mem(c); return 0;
        }
    }
    gv_free(text);
    if (!c->tokens) { drop_mem(c); return 0; }
    c->idx_bytes = file_bytes(c->idx);
    c->index_ready = 1;
    return 1;
}

int gv3_context_bind(const wchar_t *root, const char *session) {
    CtxSess *c;
    u32 i = 0, slen = 0;
    const char *sid;
    if (!root || !root[0]) return 0;
    c = ctx();
    if (!c) return 0;
    while (root[i] && i + 1 < MAX_PATH) { c->root[i] = root[i]; i++; }
    if (root[i]) { drop_mem(c); c->bound = 0; c->root[0] = 0; c->text[0] = 0; c->idx[0] = 0; return 0; }
    c->root[i] = 0;
    sid = session && session[0] ? session : "default";
    while (sid[slen]) slen++;
    if (slen > CTX_SESSN) { drop_mem(c); c->bound = 0; return 0; }
    if (!paths(c, sid)) { drop_mem(c); c->bound = 0; return 0; }
    c->rescans = 0; c->hits = 0; c->bound = 1;
    drop_mem(c);
    restore_idx(c);
    return 1;
}

static int load_path(const char *path, int reset, char *why, u32 cap) {
    CtxSess *c;
    wchar_t *w; char *text; u64 bytes = 0, t0 = now_us();
    if (why && cap) why[0] = 0;
    c = ctx();
    if (!c) { if (why && cap) copy(why, cap, "context session is unavailable"); return 0; }
    w = path && path[0] ? gv_wide(path) : 0;
    if (!w) { if (why && cap) copy(why, cap, "context path is missing"); return 0; }
    text = read_all(w, &bytes); gv_free(w);
    if (!text) { if (why && cap) copy(why, cap, "the context document could not be read"); return 0; }
    if (!reset && c->tokens >= GV3_CONTEXT_TARGET) {
        gv_free(text); if (why && cap) copy(why, cap, "the context token window is exhausted"); return 0;
    }
    if (!scan_text(c, text, bytes, reset)) {
        gv_free(text);
        if (!reset) restore_idx(c); else drop_mem(c);
        if (why && cap) copy(why, cap, "the context index capacity is exhausted");
        return 0;
    }
    if (c->tokens > GV3_CONTEXT_TARGET) {
        gv_free(text);
        if (!reset) restore_idx(c); else drop_mem(c);
        if (why && cap) copy(why, cap, "the context exceeds 2097152 tokens");
        return 0;
    }
    if (reset) gv_write(c->text, text, (u32)bytes);
    else {
        u64 oldn = 0; char *old = read_all(c->text, &oldn);
        if (old) {
            char *cat = (char *)gv_alloc(oldn + bytes + 2);
            if (cat) {
                gv_copy(cat, old, oldn); cat[oldn] = '\n'; gv_copy(cat + oldn + 1, text, bytes);
                gv_write(c->text, cat, (u32)(oldn + bytes + 1)); gv_free(cat);
            }
            gv_free(old);
        } else gv_write(c->text, text, (u32)bytes);
    }
    gv_free(text);
    if (!persist_idx(c)) {
        if (why && cap) copy(why, cap, "the context index could not be persisted");
        return 0;
    }
    c->load_us = now_us() - t0;
    return 1;
}

int gv3_context_load(const char *path, char *why, u32 cap) { return load_path(path, 1, why, cap); }
int gv3_context_append(const char *path, char *why, u32 cap) { return load_path(path, 0, why, cap); }
u64 gv3_context_tokens(void) { CtxSess *c = ctx(); return c ? c->tokens : 0; }
u64 gv3_context_bytes(void) { CtxSess *c = ctx(); return c ? c->bytes : 0; }
u32 gv3_context_facts(void) { CtxSess *c = ctx(); return c ? c->nf : 0; }
u64 gv3_context_load_us(void) { CtxSess *c = ctx(); return c ? c->load_us : 0; }
u64 gv3_context_query_us(void) { CtxSess *c = ctx(); return c ? c->query_us : 0; }
u32 gv3_context_rescans(void) { CtxSess *c = ctx(); return c ? c->rescans : 0; }
u32 gv3_context_index_hits(void) { CtxSess *c = ctx(); return c ? c->hits : 0; }
u64 gv3_context_index_bytes(void) {
    CtxSess *c = ctx();
    if (!c) return 0;
    return c->idx_bytes ? c->idx_bytes : file_bytes(c->idx);
}

int gv3_context_recall(const char *query, char *out, u32 cap) {
    CtxSess *c; CtxTerm *tm; u32 n = 0; u64 t0 = now_us();
    char word[CTX_WORD]; u32 k = 0; const char *p = query;
    if (!out || cap < 16) return 0;
    out[0] = 0;
    c = ctx();
    if (!c) return 0;
    if (!c->index_ready) restore_idx(c);
    while (p && *p && !tokch(*p)) p++;
    while (p && *p && tokch(*p) && k + 1 < CTX_WORD) word[k++] = lowc(*p++);
    word[k] = 0;
    tm = word[0] ? term_slot(c, word, 0) : 0;
    if (!tm) {
        put(out, cap, &n, "hits 0\nCONTEXT_RESCAN=0\n");
        c->query_us = now_us() - t0;
        return 0;
    }
    c->hits++;
    put(out, cap, &n, "hit "); put(out, cap, &n, tm->word);
    put(out, cap, &n, " first "); putu(out, cap, &n, tm->first);
    put(out, cap, &n, " last "); putu(out, cap, &n, tm->last);
    put(out, cap, &n, " count "); putu(out, cap, &n, tm->count); put(out, cap, &n, "\n");
    put(out, cap, &n, "CONTEXT_RESCAN=0\nINDEX_REUSE=1\n");
    c->query_us = now_us() - t0;
    return 1;
}

int gv3_context_ask(const char *question, char *answer, u32 acap, char *why, u32 wcap) {
    CtxSess *c;
    char tok[16][CTX_WORD]; u32 n = 0, i, k, want_sum = 0, m = 0; const char *p = question;
    CtxFact *a = 0, *b = 0; u64 t0 = now_us();
    if (answer && acap) answer[0] = 0;
    if (why && wcap) why[0] = 0;
    c = ctx();
    if (!c) {
        if (why && wcap) copy(why, wcap, "context session is unavailable");
        return 0;
    }
    if (!c->index_ready) restore_idx(c);
    if (!question) return 0;
    while (*p && n < 16) {
        while (*p && !tokch(*p)) p++;
        if (!*p) break;
        k = 0; while (*p && tokch(*p) && k + 1 < CTX_WORD) tok[n][k++] = lowc(*p++);
        while (*p && tokch(*p)) p++;
        tok[n][k] = 0;
        if (eq(tok[n], "sum") || eq(tok[n], "plus") || eq(tok[n], "add") || eq(tok[n], "total")) want_sum = 1;
        n++;
    }
    for (i = 0; i < n; i++) {
        u32 f;
        for (f = 0; f < c->nf; f++) if (eq(c->fact[f].name, tok[i])) {
            if (!a) a = &c->fact[f];
            else if (!b && !eq(c->fact[f].name, a->name)) b = &c->fact[f];
            c->hits++;
        }
    }
    if (want_sum && a && b) { puti(answer, acap, &m, a->value + b->value); c->query_us = now_us() - t0; return 1; }
    if (a && !want_sum) { puti(answer, acap, &m, a->value); c->query_us = now_us() - t0; return 1; }
    c->query_us = now_us() - t0;
    if (why && wcap) copy(why, wcap, "the question is not settled by the restored context index");
    return 0;
}

u32 gv3_context_status(char *out, u32 cap) {
    CtxSess *c;
    u32 n = 0;
    if (!out || cap < 32) return 0;
    out[0] = 0;
    c = ctx();
    if (!c) return 0;
    put(out, cap, &n, "CONTEXT_WINDOW_TOKENS_TARGET="); putu(out, cap, &n, GV3_CONTEXT_TARGET); put(out, cap, &n, "\n");
    put(out, cap, &n, "CONTEXT_TOKENS_INGESTED="); putu(out, cap, &n, c->tokens); put(out, cap, &n, "\n");
    put(out, cap, &n, "CONTEXT_BYTES_INGESTED="); putu(out, cap, &n, c->bytes); put(out, cap, &n, "\n");
    put(out, cap, &n, "CONTEXT_FACTS="); putu(out, cap, &n, c->nf); put(out, cap, &n, "\n");
    put(out, cap, &n, "CONTEXT_INDEX_BYTES="); putu(out, cap, &n, gv3_context_index_bytes()); put(out, cap, &n, "\n");
    put(out, cap, &n, "CONTEXT_TOKENIZER=genesis-alnum\n");
    put(out, cap, &n, "CONTEXT_ALLOCATION=DYNAMIC\n");
    put(out, cap, &n, c->index_ready ? "CONTEXT_INDEX=READY\n" : "CONTEXT_INDEX=EMPTY\n");
    put(out, cap, &n, "CONTEXT_LOAD_US="); putu(out, cap, &n, c->load_us); put(out, cap, &n, "\n");
    put(out, cap, &n, "CONTEXT_QUERY_US="); putu(out, cap, &n, c->query_us); put(out, cap, &n, "\n");
    put(out, cap, &n, "CONTEXT_RESCANS="); putu(out, cap, &n, c->rescans); put(out, cap, &n, "\n");
    put(out, cap, &n, "CONTEXT_INDEX_HITS="); putu(out, cap, &n, c->hits); put(out, cap, &n, "\n");
    put(out, cap, &n, c->tokens >= GV3_CONTEXT_TARGET ? "CONTEXT_CAPACITY=REACHED\n" : "CONTEXT_CAPACITY=SHORT\n");
    put(out, cap, &n, "RECORDS_NE_TOKENS=1\n");
    put(out, cap, &n, "RETAINED_INTELLIGENCE_BYTES_TARGET=52428800\n");
    put(out, cap, &n, "1111X=NOT_DEMONSTRATED\nFRONTIER_PERFORMANCE=UNMEASURED\n");
    return n;
}
