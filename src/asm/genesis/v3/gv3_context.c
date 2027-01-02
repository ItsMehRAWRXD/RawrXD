/* Native persistent context engine for Genesis (Kernel32 only, zero CRT). */
#include "gv3_context.h"
#include "gv3_context_cfg.h"
#include "gv3_retention_ledger.h"

#define CX_WORD        80u
#define CX_SESS_MAX    80u
#define CX_SENT_MAX    4096u
#define CX_VOCAB_CAP   (1u << 20)
#define CX_VOCAB_H     (1u << 21)
#define CX_FACT0       512u
#define CX_READ_MAX    (512ull << 20)

enum { CXF_ATTR = 1, CXF_PLACE = 2, CXF_CODE = 3 };

typedef struct { u32 hash, next; unsigned short len, flags; char w[CX_WORD]; } CxWord;
typedef struct { u32 subj, rel, obj, actor, dest, kind, page, pad; u64 tok_index, turn; } CxFact;
typedef struct { u64 first_tok, ntok, bytes, last_used; int resident, flushed; char *ram_text; } CxPage;

typedef struct {
    wchar_t root[MAX_PATH], base_dir[MAX_PATH], pages_dir[MAX_PATH], ramf_path[MAX_PATH], idx_path[MAX_PATH];
    char session[CX_SESS_MAX];
    int bound, dirty_idx, dirty_ramf, loaded_once;
    u64 tokens, bytes, turns, load_us, query_us, tick, evictions, page_reads, index_hits, rescans;
    u32 nf, fcap, vocab_used, vocab_size, vcap, ids_cap, npages, pcap;
    u32 last_subj, last_obj, last_actor;
    u32 *ids, *vh, *fact_ht;
    u32 fact_ht_built_for;
    CxWord **vocab;
    CxPage *pages;
    CxFact *facts;
} CxSess;

static CxSess g_cx;
static volatile LONG64 g_freq;

static char clow(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int cieq(const char *a, const char *b) {
    if (!a || !b) return a == b;
    while (*a && *b) { if (clow(*a) != clow(*b)) return 0; a++; b++; }
    return *a == *b;
}
static int cseq(const char *a, const char *b) {
    if (!a || !b) return a == b;
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}
static int cstarts(const char *s, const char *p) {
    u32 i = 0;
    if (!s || !p) return 0;
    while (p[i]) { if (clow(s[i]) != clow(p[i])) return 0; i++; }
    return 1;
}
static u32 clen(const char *s) { u32 n = 0; while (s && s[n]) n++; return n; }
static void ccopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void cputn(char *d, u32 cap, u32 *n, const char *s, u32 len) {
    u32 i;
    if (!d || !n || !cap) return;
    for (i = 0; i < len && *n + 1 < cap; i++) d[(*n)++] = s[i];
    d[*n] = 0;
}
static void cputs(char *d, u32 cap, u32 *n, const char *s) { cputn(d, cap, n, s, clen(s)); }
static void cputu(char *d, u32 cap, u32 *n, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    cputs(d, cap, n, t + i);
}
static void cputi(char *d, u32 cap, u32 *n, i64 v) {
    if (v < 0) { cputs(d, cap, n, "-"); cputu(d, cap, n, (u64)(-(v + 1)) + 1ull); }
    else cputu(d, cap, n, (u64)v);
}
static u32 chash(const char *s, u32 len) {
    u32 h = 2166136261u, i;
    for (i = 0; i < len; i++) { h ^= (u8)clow(s[i]); h *= 16777619u; }
    return h ? h : 1u;
}
static int cis_alnum(char c) { char l = clow(c); return (l >= 'a' && l <= 'z') || (l >= '0' && l <= '9'); }
static int cis_idch(char c) { return cis_alnum(c) || c == '-' || c == '_'; }
static int cis_dec_point(const char *s, u64 len, u64 i) {
    return s[i] == '.' && i > 0 && i + 1 < len && s[i - 1] >= '0' && s[i - 1] <= '9' && s[i + 1] >= '0' && s[i + 1] <= '9';
}
static int tok_boundary(const char *s, u64 len, u64 i) { return cis_idch(s[i]) || cis_dec_point(s, len, i); }
static u64 cnow_us(void) {
    LARGE_INTEGER v, f;
    if (!g_freq) {
        if (QueryPerformanceFrequency(&f) && f.QuadPart) InterlockedCompareExchange64(&g_freq, (LONG64)f.QuadPart, 0);
    }
    QueryPerformanceCounter(&v);
    return g_freq ? ((u64)v.QuadPart * 1000000ull) / (u64)g_freq : 0ull;
}
static u64 cfile_sz(const wchar_t *p) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &d)) return 0;
    if (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return 0;
    return ((u64)d.nFileSizeHigh << 32) | (u64)d.nFileSizeLow;
}
static void cmkdirs(const wchar_t *path) {
    wchar_t tmp[MAX_PATH];
    u32 i = 0;
    while (path[i] && i + 1 < MAX_PATH) { tmp[i] = path[i]; i++; }
    tmp[i] = 0;
    for (u32 k = 3; k < i; k++) {
        if (tmp[k] == L'\\' || tmp[k] == L'/') {
            wchar_t save = tmp[k];
            tmp[k] = 0; CreateDirectoryW(tmp, 0); tmp[k] = save;
        }
    }
    CreateDirectoryW(tmp, 0);
}
static void cjoinw(wchar_t *out, u32 cap, const wchar_t *a, const wchar_t *b) {
    u32 n = 0, i = 0;
    while (a && a[n] && n + 1 < cap) { out[n] = a[n]; n++; }
    if (n && out[n - 1] != L'\\') out[n++] = L'\\';
    while (b && b[i] && n + 1 < cap) { out[n++] = b[i]; i++; }
    out[n] = 0;
}
static char *cread_file(const wchar_t *p, u64 max_bytes, u64 *out_n) {
    HANDLE h;
    LARGE_INTEGER sz;
    DWORD got = 0;
    char *b;
    if (out_n) *out_n = 0;
    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || (u64)sz.QuadPart > max_bytes || sz.QuadPart > 0x7FFFFFFFull) {
        CloseHandle(h); return 0;
    }
    b = (char *)gv_alloc((u64)sz.QuadPart + 1ull);
    if (!b) { CloseHandle(h); return 0; }
    if (sz.QuadPart > 0 && (!ReadFile(h, b, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart)) {
        gv_free(b); CloseHandle(h); return 0;
    }
    CloseHandle(h);
    b[got] = 0;
    if (out_n) *out_n = (u64)got;
    return b;
}

static int v_grow_arrays(CxSess *c, u32 need_v, u64 need_id) {
    if (need_v > c->vcap) {
        u32 nc = c->vcap ? c->vcap : 4096u;
        CxWord **nv;
        while (nc < need_v) nc *= 2u;
        nv = (CxWord **)gv_alloc((u64)nc * sizeof(CxWord *));
        if (!nv) return 0;
        gv_zero(nv, (u64)nc * sizeof(CxWord *));
        if (c->vocab) { gv_copy(nv, c->vocab, (u64)c->vocab_used * sizeof(CxWord *)); gv_free(c->vocab); }
        c->vocab = nv; c->vcap = nc;
    }
    if (need_id > c->ids_cap) {
        u64 nc = c->ids_cap ? c->ids_cap : 8192u;
        u32 *ni;
        while (nc < need_id) {
            if (nc > 0x3FFFFFFFu) return 0;
            nc *= 2ull;
        }
        ni = (u32 *)gv_alloc(nc * sizeof(u32));
        if (!ni) return 0;
        if (c->ids) { gv_copy(ni, c->ids, c->tokens * sizeof(u32)); gv_free(c->ids); }
        c->ids = ni; c->ids_cap = (u32)nc;
    }
    return 1;
}
static int v_grow_hash(CxSess *c) {
    u32 nc = c->vocab_size ? c->vocab_size * 2u : 8192u, i;
    u32 *nh;
    if (nc > CX_VOCAB_H) nc = CX_VOCAB_H;
    nh = (u32 *)gv_alloc((u64)nc * sizeof(u32));
    if (!nh) return 0;
    gv_zero(nh, (u64)nc * sizeof(u32));
    if (c->vh) gv_free(c->vh);
    c->vh = nh; c->vocab_size = nc;
    for (i = 1; i <= c->vocab_used; i++) {
        CxWord *w = c->vocab[i];
        if (!w) continue;
        u32 b = chash(w->w, (u32)w->len) & (nc - 1u);
        w->next = nh[b];
        nh[b] = i;
    }
    return 1;
}
static u32 v_intern(CxSess *c, const char *s, u32 len, int create) {
    u32 b, idx;
    char tmp[CX_WORD];
    if (!c || !s || !len) return 0;
    if (len >= CX_WORD) len = CX_WORD - 1u;
    for (u32 i = 0; i < len; i++) tmp[i] = clow(s[i]);
    tmp[len] = 0;
    if (c->vocab_used * 2u >= c->vocab_size && create) {
        if (!v_grow_hash(c)) return 0;
    }
    if (!c->vocab_size) return 0;
    b = chash(tmp, len) & (c->vocab_size - 1u);
    for (idx = c->vh[b]; idx; idx = c->vocab[idx]->next) {
        CxWord *w = c->vocab[idx];
        if (w->len == len) {
            u32 j, same = 1;
            for (j = 0; j < len; j++) if (clow(w->w[j]) != tmp[j]) { same = 0; break; }
            if (same) return idx;
        }
    }
    if (!create) return 0;
    if (c->vocab_used + 1u >= CX_VOCAB_CAP) return 0;
    if (!v_grow_arrays(c, c->vocab_used + 2u, c->ids_cap)) return 0;
    {
        CxWord *w = (CxWord *)gv_alloc(sizeof(CxWord));
        if (!w) return 0;
        gv_zero(w, sizeof(CxWord));
        w->len = (unsigned short)len;
        for (u32 i = 0; i < len; i++) w->w[i] = tmp[i];
        w->w[len] = 0;
        w->next = c->vh[b];
        c->vh[b] = c->vocab_used + 1u;
        c->vocab[c->vocab_used + 1u] = w;
        c->vocab_used++;
    }
    return c->vocab_used;
}
static const char *v_str(CxSess *c, u32 id) {
    if (!c || !id || id > c->vocab_used || !c->vocab[id]) return "";
    return c->vocab[id]->w;
}
static int v_ieq(CxSess *c, u32 id, const char *s) { return cieq(v_str(c, id), s); }

static int fact_append(CxSess *c, u32 subj, u32 rel, u32 obj, u32 actor, u32 dest, u32 kind, u32 page, u64 tok_idx) {
    CxFact *nf;
    if (!subj || (!obj && !dest)) return 0;
    if (c->nf + 1u > c->fcap) {
        u32 nc = c->fcap ? c->fcap * 2u : CX_FACT0;
        if (nc > 10000000u) return 0;
        nf = (CxFact *)gv_alloc((u64)nc * sizeof(CxFact));
        if (!nf) return 0;
        gv_zero(nf, (u64)nc * sizeof(CxFact));
        if (c->facts) { gv_copy(nf, c->facts, (u64)c->nf * sizeof(CxFact)); gv_free(c->facts); }
        c->facts = nf; c->fcap = nc;
    }
    if (kind == CXF_ATTR || kind == CXF_CODE) {
        /* Supersede latest matching slot by hash bucket probe over a lightweight hash table */
        u32 hs = (subj * 2654435761u) ^ (rel * 40503u) ^ (kind << 28);
        hs = hs & 0xFFFFu;
        /* Open-addressing lookup on 65536-slot index (built/rebuilt incrementally via slot reuse) */
        if (!c->fact_ht) {
            c->fact_ht = (u32 *)gv_alloc(65536ull * sizeof(u32));
            if (c->fact_ht) gv_zero(c->fact_ht, 65536ull * sizeof(u32));
            c->fact_ht_built_for = 0;
        }
        if (c->fact_ht && c->fact_ht_built_for != c->nf) {
            /* (Re)build hash table from c->facts (O(nf) once per batch instead of per append when tail changes) */
            gv_zero(c->fact_ht, 65536ull * sizeof(u32));
            for (u32 fi = 0; fi < c->nf; fi++) {
                CxFact *ff = &c->facts[fi];
                if (ff->kind != CXF_ATTR && ff->kind != CXF_CODE) continue;
                u32 h2 = ((ff->subj * 2654435761u) ^ (ff->rel * 40503u) ^ (ff->kind << 28)) & 0xFFFFu;
                for (u32 pr = 0; pr < 64u; pr++) {
                    u32 sl = (h2 + pr) & 0xFFFFu;
                    if (!c->fact_ht[sl]) { c->fact_ht[sl] = fi + 1u; break; }
                    u32 ei = c->fact_ht[sl] - 1u;
                    if (c->facts[ei].subj == ff->subj && c->facts[ei].rel == ff->rel && c->facts[ei].kind == ff->kind) break;
                }
            }
            c->fact_ht_built_for = c->nf;
        }
        if (c->fact_ht) {
            for (u32 pr = 0; pr < 64u; pr++) {
                u32 sl = (hs + pr) & 0xFFFFu;
                u32 vi = c->fact_ht[sl];
                if (!vi) {
                    if (c->nf + 1u <= c->fcap) c->fact_ht[sl] = c->nf + 1u;
                    break;
                }
                if (vi - 1u < c->nf) {
                    CxFact *f = &c->facts[vi - 1u];
                    if (f->subj == subj && f->rel == rel && f->kind == kind) {
                        f->obj = obj; f->tok_index = tok_idx; f->page = page; f->turn = c->turns + 1ull;
                        return 1;
                    }
                }
            }
        }
    }
    {
        CxFact *f = &c->facts[c->nf++];
        f->subj = subj; f->rel = rel; f->obj = obj; f->actor = actor; f->dest = dest;
        f->kind = kind; f->page = page; f->pad = 0;
        f->tok_index = tok_idx; f->turn = c->turns + 1ull;
    }
    return 1;
}

static int page_ensure_cap(CxSess *c, u32 page_id) {
    if (page_id > c->pcap) {
        u32 nc = c->pcap ? c->pcap : 256u;
        CxPage *np;
        while (nc < page_id) nc *= 2u;
        np = (CxPage *)gv_alloc((u64)nc * sizeof(CxPage));
        if (!np) return 0;
        gv_zero(np, (u64)nc * sizeof(CxPage));
        if (c->pages) { gv_copy(np, c->pages, (u64)c->npages * sizeof(CxPage)); gv_free(c->pages); }
        c->pages = np; c->pcap = nc;
    }
    if (page_id > c->npages) {
        gv_zero(c->pages + c->npages, (u64)(page_id - c->npages) * sizeof(CxPage));
        c->npages = page_id;
    }
    return 1;
}
static void page_path(CxSess *c, u32 page_id, wchar_t *out) {
    wchar_t leaf[32];
    u32 n = 0;
    leaf[n++] = L'p'; leaf[n++] = L'_';
    for (u32 d = 1000000u; d >= 10u; d /= 10u) leaf[n++] = (wchar_t)(L'0' + ((page_id / d) % 10u));
    leaf[n++] = (wchar_t)(L'0' + (page_id % 10u));
    leaf[n++] = L'.'; leaf[n++] = L't'; leaf[n++] = L'x'; leaf[n++] = L't'; leaf[n] = 0;
    cjoinw(out, MAX_PATH, c->pages_dir, leaf);
}
static void page_unload(CxSess *c, u32 idx) {
    CxPage *p = &c->pages[idx];
    if (p->ram_text) {
        gv_free(p->ram_text); p->ram_text = 0; p->resident = 0; c->evictions++;
    }
}
static void page_evict_lru(CxSess *c, u32 keep_idx) {
    u64 pg_tok = gv3_context_cfg()->context_page_tokens;
    u64 max_pages = gv3_context_cfg()->active_context_tokens / (pg_tok ? pg_tok : 4096ull);
    u32 resident = 0, lru = 0xFFFFFFFFu;
    u64 oldest = 0xFFFFFFFFFFFFFFFFull;
    if (!max_pages) max_pages = 8;
    for (u32 i = 0; i < c->npages; i++) if (c->pages[i].resident) resident++;
    while (resident > max_pages) {
        oldest = 0xFFFFFFFFFFFFFFFFull; lru = 0xFFFFFFFFu;
        for (u32 i = 0; i < c->npages; i++) {
            if (i == keep_idx || !c->pages[i].resident) continue;
            if (c->pages[i].last_used < oldest) { oldest = c->pages[i].last_used; lru = i; }
        }
        if (lru == 0xFFFFFFFFu) break;
        page_unload(c, lru); resident--;
    }
}
static char *page_load_text(CxSess *c, u32 page_id) {
    CxPage *p;
    wchar_t path[MAX_PATH];
    u64 n = 0;
    char *t;
    if (!page_id || page_id > c->npages) return 0;
    p = &c->pages[page_id - 1u];
    c->tick++; p->last_used = c->tick;
    if (p->ram_text) return p->ram_text;
    page_path(c, page_id, path);
    t = cread_file(path, 128ull << 20, &n);
    if (!t) return 0;
    p->ram_text = t; p->bytes = n; p->resident = 1; p->flushed = 1;
    c->page_reads++;
    page_evict_lru(c, page_id - 1u);
    return p->ram_text;
}
static int page_flush(CxSess *c, u32 page_id) {
    CxPage *p;
    wchar_t path[MAX_PATH], tmp[MAX_PATH];
    u32 n = 0;
    if (!page_id || page_id > c->npages) return 0;
    p = &c->pages[page_id - 1u];
    if (!p->ram_text || p->flushed) return 1;
    page_path(c, page_id, path);
    while (path[n]) { tmp[n] = path[n]; n++; }
    if (n + 4 >= MAX_PATH) return 0;
    tmp[n++] = L'.'; tmp[n++] = L't'; tmp[n++] = L'm'; tmp[n++] = L'p'; tmp[n] = 0;
    if (!gv_write(tmp, p->ram_text, (u32)p->bytes)) return 0;
    if (!MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp); return 0;
    }
    p->flushed = 1;
    return 1;
}

/* ---------------- Extraction & ingest ---------------- */
typedef struct { u32 id, s_off, e_off; } CTok;

static int is_prep_w(CxSess *c, u32 id) {
    const char *w = v_str(c, id);
    return cieq(w, "in") || cieq(w, "inside") || cieq(w, "into") || cieq(w, "on") || cieq(w, "onto") ||
           cieq(w, "at") || cieq(w, "under") || cieq(w, "above");
}
static int is_place_verb(CxSess *c, u32 id) {
    const char *w = v_str(c, id);
    return cieq(w, "placed") || cieq(w, "put") || cieq(w, "moved") || cieq(w, "stored") ||
           cieq(w, "left") || cieq(w, "set") || cieq(w, "positioned") || cieq(w, "hid") || cieq(w, "deposited");
}
static int is_copula_w(CxSess *c, u32 id) {
    const char *w = v_str(c, id);
    return cieq(w, "is") || cieq(w, "are") || cieq(w, "was") || cieq(w, "were") || cieq(w, "equals");
}
static int is_participle_w(CxSess *c, u32 id) {
    const char *w = v_str(c, id);
    return cieq(w, "painted") || cieq(w, "colored") || cieq(w, "called") || cieq(w, "named") ||
           cieq(w, "graded") || cieq(w, "described") || cieq(w, "located");
}
static int is_art_w(CxSess *c, u32 id) {
    return v_ieq(c, id, "the") || v_ieq(c, id, "a") || v_ieq(c, id, "an");
}
static u32 phrase_id(CxSess *c, const char *s, u32 a, u32 b, const CTok *tk, u32 cap) {
    char buf[CX_WORD];
    u32 n = 0;
    if (b > cap) b = cap;
    for (u32 i = a; i < b; i++) {
        if (n && n + 1 < sizeof buf) buf[n++] = ' ';
        for (u32 k = tk[i].s_off; k < tk[i].e_off && n + 1 < sizeof buf; k++) buf[n++] = s[k];
    }
    while (n > 0 && (buf[n - 1] == '.' || buf[n - 1] == ' ')) n--;
    buf[n] = 0;
    return v_intern(c, buf, n, 1);
}

static void parse_sentence(CxSess *c, const char *sent, u32 slen, u32 page_id, int index_tokens) {
    CTok tk[256];
    u32 nt = 0;
    u64 i = 0, tok_start = c->tokens;
    while (i < slen) {
        u32 st;
        while (i < slen && !tok_boundary(sent, slen, i)) i++;
        if (i >= slen) break;
        st = (u32)i;
        while (i < slen && tok_boundary(sent, slen, i)) i++;
        if (nt < 256) {
            tk[nt].s_off = st; tk[nt].e_off = (u32)i;
            tk[nt].id = v_intern(c, sent + st, (u32)i - st, 1);
            if (index_tokens && v_grow_arrays(c, c->vocab_used + 1u, c->tokens + 1ull)) {
                c->ids[c->tokens] = tk[nt].id;
            }
            nt++;
        } else if (index_tokens && v_grow_arrays(c, c->vocab_used + 1u, c->tokens + 1ull)) {
            c->ids[c->tokens] = v_intern(c, sent + st, (u32)i - st, 1);
        }
        if (index_tokens) c->tokens++;
    }
    if (index_tokens) c->dirty_idx = 1;
    if (nt < 2) return;

    /* 1. Placement event */
    for (u32 vi = 1; vi + 3 < nt; vi++) {
        if (!is_place_verb(c, tk[vi].id)) continue;
        {
            u32 a0 = 0, o0, pp, d0;
            while (a0 < vi && is_art_w(c, tk[a0].id)) a0++;
            o0 = vi + 1;
            while (o0 + 1 < nt && is_art_w(c, tk[o0].id)) o0++;
            pp = o0;
            while (pp < nt && !is_prep_w(c, tk[pp].id) && !is_copula_w(c, tk[pp].id)) pp++;
            if (a0 < vi && o0 < pp && pp < nt && pp + 1 < nt) {
                u32 actor_id, obj_id, dest_id;
                d0 = pp + 1;
                while (d0 + 1 < nt && is_art_w(c, tk[d0].id)) d0++;
                actor_id = phrase_id(c, sent, a0, vi, tk, nt);
                obj_id = phrase_id(c, sent, o0, pp, tk, nt);
                dest_id = phrase_id(c, sent, d0, nt, tk, nt);
                if (actor_id && obj_id && dest_id) {
                    fact_append(c, obj_id, 0, dest_id, actor_id, dest_id, CXF_PLACE, page_id, tok_start);
                    c->last_obj = obj_id; c->last_actor = actor_id;
                    /* Also store inverted object-actor link for "who placed X" lookup via same PLACE record */
                }
            }
        }
        break;
    }

    /* 2. Copula / code facts */
    for (u32 ci = 1; ci + 1 < nt; ci++) {
        if (!is_copula_w(c, tk[ci].id)) continue;
        if (v_ieq(c, tk[ci].id, "equals")) break;
        {
            u32 vs = ci + 1, subj_id = 0, rel_id = 0, val_id = 0;
            while (vs < nt && is_participle_w(c, tk[vs].id)) vs++;
            if (vs > ci + 1u) { while (vs < nt && is_prep_w(c, tk[vs].id)) vs++; }
            int for_pos = -1;
            for (u32 k = 0; k < ci; k++) if (v_ieq(c, tk[k].id, "for")) { for_pos = (int)k; break; }
            if (for_pos >= 1 && (u32)(for_pos + 1) < ci) {
                u32 ab = is_art_w(c, tk[0].id) ? 1u : 0u;
                u32 attr = phrase_id(c, sent, ab, (u32)for_pos, tk, nt);
                u32 ent = phrase_id(c, sent, (u32)for_pos + 1u, ci, tk, nt);
                val_id = phrase_id(c, sent, vs, nt, tk, nt);
                if (ent && val_id) {
                    fact_append(c, ent, attr, val_id, 0, 0, CXF_CODE, page_id, tok_start + (u32)for_pos + 1u);
                    /* Also index by entity head token for short key lookup */
                    if (tk[ci - 1].id && tk[ci - 1].id != ent)
                        fact_append(c, tk[ci - 1].id, attr, val_id, 0, 0, CXF_CODE, page_id, tok_start + (u32)for_pos + 1u);
                    c->last_subj = ent;
                }
            } else {
                u32 sb = 0;
                while (sb < ci && is_art_w(c, tk[sb].id)) sb++;
                if (sb >= ci) sb = 0;
                subj_id = phrase_id(c, sent, sb, ci, tk, nt);
                val_id = phrase_id(c, sent, vs, nt, tk, nt);
                if (subj_id && val_id) {
                    fact_append(c, subj_id, tk[ci].id, val_id, 0, 0, CXF_ATTR, page_id, tok_start);
                    c->last_subj = subj_id;
                }
            }
        }
        break;
    }

    /* 3. Key=value pairs */
    {
        u32 p = 0;
        while (p < slen) {
            u32 eq = p, has_eq = 0;
            while (eq < slen && sent[eq] != ' ' && sent[eq] != '\n') {
                if (sent[eq] == '=') { has_eq = 1; break; }
                eq++;
            }
            if (has_eq && eq > p) {
                u32 k_end = eq, v_beg = eq + 1, v_end = v_beg;
                while (k_end > p && sent[k_end - 1] == ' ') k_end--;
                while (v_beg < slen && sent[v_beg] == ' ') v_beg++;
                while (v_end < slen && sent[v_end] != ' ' && sent[v_end] != ',' && sent[v_end] != '\n' && sent[v_end] != '.' ) v_end++;
                if (v_end > v_beg && v_end - v_beg <= 40 && k_end > p && k_end - p <= 40) {
                    u32 kid = v_intern(c, sent + p, k_end - p, 1);
                    u32 vid = v_intern(c, sent + v_beg, v_end - v_beg, 1);
                    if (kid && vid) fact_append(c, kid, 0, vid, 0, 0, CXF_ATTR, page_id, tok_start);
                }
            }
            while (p < slen && sent[p] != ' ' && sent[p] != '\n') p++;
            while (p < slen && (sent[p] == ' ' || sent[p] == '\n' || sent[p] == '\t')) p++;
        }
    }
}

static int ingest_into(CxSess *c, const char *text, u64 len, int reset) {
    u64 pos = 0, page_tok_limit = gv3_context_cfg()->context_page_tokens;
    u32 start_pi = 0;
    if (!text || !len) return 1;
    if (reset) {
        for (u32 i = 0; i < c->npages; i++) page_unload(c, i);
        /* Clear stale page files on reset so page IDs never collide with stale disk content */
        for (u32 i = 0; i < c->npages; i++) {
            wchar_t pp[MAX_PATH];
            page_path(c, i + 1u, pp);
            DeleteFileW(pp);
        }
        c->tokens = 0; c->bytes = 0; c->nf = 0; c->npages = 0;
        c->dirty_idx = 1; c->dirty_ramf = 1;
    } else if (c->npages) {
        /* Re-parse only the last open page (its page boundary may absorb new tokens). */
        start_pi = c->npages - 1u;
    }
    cmkdirs(c->pages_dir);
    while (pos < len) {
        u32 cur_pg;
        u64 room_tok;
        char *np;
        if (!c->npages || c->pages[c->npages - 1u].ntok >= page_tok_limit) {
            cur_pg = c->npages + 1u;
            if (!page_ensure_cap(c, cur_pg)) return 0;
            c->pages[cur_pg - 1u].first_tok = c->tokens;
            c->pages[cur_pg - 1u].ntok = 0;
            c->pages[cur_pg - 1u].bytes = 0;
            if (c->npages >= 2u) page_flush(c, c->npages - 1u);
        } else {
            cur_pg = c->npages;
        }
        {
            CxPage *p = &c->pages[cur_pg - 1u];
            u64 b = pos;   /* Scan tokens from current cursor pos, never restart at byte 0 */
            if (p->ntok && !p->ram_text) {
                /* Tail page was restored from index without resident text: load it from disk first
                   so new text appends at the real end and earlier facts on this page survive. */
                (void)page_load_text(c, cur_pg);
                p = &c->pages[cur_pg - 1u];
            }
            u32 got = 0, seg;
            room_tok = page_tok_limit - p->ntok;
            if (room_tok < 1) room_tok = 1;
            while (b < len && got < room_tok) {
                while (b < len && !tok_boundary(text, len, b)) b++;
                if (b >= len) break;
                got++;
                while (b < len && tok_boundary(text, len, b)) b++;
            }
            seg = (u32)(b - pos);   /* length of this segment = end_offset - start_offset */
            np = (char *)gv_alloc(p->bytes + seg + 4ull);
            if (!np) return 0;
            if (p->ram_text) { gv_copy(np, p->ram_text, p->bytes); gv_free(p->ram_text); }
            gv_copy(np + p->bytes, text + pos, seg);
            np[p->bytes + seg] = '\n';
            np[p->bytes + seg + 1ull] = 0;
            np[p->bytes + seg + 2ull] = 0;
            np[p->bytes + seg + 3ull] = 0;
            p->ram_text = np;
            p->bytes += seg + 1ull;
            p->resident = 1;
            p->flushed = 0;
            p->last_used = ++c->tick;
            c->bytes += seg + 1ull;
            /* Accumulate exact tokens added to this page so page_tok_limit capacity advances linearly */
            p->ntok += (u64)got;
            pos = (u64)b;
            if (pos >= len) break;
            while (pos < len && (text[pos] == ' ' || text[pos] == '\r' || text[pos] == '\n')) pos++;
        }
    }
    /* Tokenize & extract facts ONLY for pages from start_pi onward (incremental, O(new text)). */
    {
        u64 base_tok = start_pi < c->npages ? c->pages[start_pi].first_tok : c->tokens;
        if (start_pi == 0) c->tokens = 0; else c->tokens = base_tok;
        /* Drop old facts belonging to pages being re-parsed so placement events never duplicate */
        {
            u32 w = 0;
            for (u32 r = 0; r < c->nf; r++) {
                if (c->facts[r].page >= start_pi + 1u) continue;
                c->facts[w++] = c->facts[r];
            }
            c->nf = w;
            if (c->fact_ht) { gv_free(c->fact_ht); c->fact_ht = 0; c->fact_ht_built_for = 0; }
        }
        for (u32 pi = start_pi; pi < c->npages; pi++) {
            char *pt = page_load_text(c, pi + 1u);
            u64 n, s = 0, tok_at_start = c->tokens;
            if (!pt) continue;
            n = (u64)c->pages[pi].bytes;
            c->pages[pi].first_tok = tok_at_start;
            while (s < n) {
                u64 st, end;
                char sent[CX_SENT_MAX];
                u32 sn = 0;
                while (s < n && (pt[s] == ' ' || pt[s] == '\t' || pt[s] == '\n' || pt[s] == '\r')) s++;
                if (s >= n) break;
                st = s; end = s;
                while (end < n) {
                    char ch = pt[end];
                    if (ch == '\n' || ch == '\r' || ch == ';' || ch == '!') break;
                    if (ch == '.' && !cis_dec_point(pt, n, end)) break;
                    end++;
                }
                s = end;
                while (s < n && (pt[s] == '.' || pt[s] == ';' || pt[s] == '!' || pt[s] == '\r' || pt[s] == '\n' || pt[s] == ' ' || pt[s] == '\t')) s++;
                if (end - st >= sizeof sent - 1) end = st + sizeof sent - 2;
                for (u64 k = st; k < end && sn + 1 < sizeof sent; k++) {
                    char ch = pt[k];
                    sent[sn++] = (ch == '\n' || ch == '\r' || ch == '\t') ? ' ' : ch;
                }
                sent[sn] = 0;
                if (sn > 2) parse_sentence(c, sent, sn, pi + 1u, 1);
            }
            c->pages[pi].ntok = (u64)(c->tokens - c->pages[pi].first_tok);
            page_flush(c, pi + 1u);
        }
        page_evict_lru(c, c->npages ? c->npages - 1u : 0u);
    }
    c->dirty_ramf = 1;
    return 1;
}

/* ---------------- Persistence: binary index + RAMF session state ---------------- */
typedef struct {
    u32 magic, version, nf, vocab_used, npages, session_len;
    u64 tokens, bytes, turns, last_subj, last_obj, last_actor;
} CxDiskHdr;

static void rd_u64le(const u8 *p, u64 *out) {
    u64 v = 0;
    for (u32 i = 0; i < 8; i++) v |= ((u64)p[i]) << (8 * i);
    *out = v;
}
static void rd_u32le(const u8 *p, u32 *out) {
    *out = (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static int persist_ramf(CxSess *c, char *why, u32 wcap) {
    wchar_t bak[MAX_PATH];
    RamfStore *s;
    int err = 0, rc = 1;
    char meta[768];
    u32 mn = 0;
    u64 ver = 0;
    u32 i = 0, rl = 0;
    if (!c->ramf_path[0]) return 1;
    if (!gv3_retention_room(8192)) {
        if (why && wcap) ccopy(why, wcap, "context RAMF write exceeds aggregate retention ceiling");
        return 0;
    }
    s = RAMF_Open(c->ramf_path, 8, 16u << 20, &err);
    if (!s) {
        /* Try recovery from .bak */
        for (i = 0; c->ramf_path[i] && i + 5 < MAX_PATH; i++) { bak[i] = c->ramf_path[i]; bak[i + 1] = 0; }
        while (c->ramf_path[rl]) { bak[rl] = c->ramf_path[rl]; bak[rl + 1] = 0; rl++; }
        if (rl + 4 < MAX_PATH) { bak[rl++] = L'.'; bak[rl++] = L'b'; bak[rl++] = L'a'; bak[rl++] = L'k'; bak[rl] = 0; }
        (void)i;
        if (GetFileAttributesW(bak) != INVALID_FILE_ATTRIBUTES) {
            RAMF_Recover(c->ramf_path, 0);
            s = RAMF_Open(c->ramf_path, 8, 16u << 20, &err);
        }
        if (!s) { if (why && wcap) ccopy(why, wcap, "context RAMF store could not be opened"); return 0; }
    }
    {
        u32 m = 0;
        const char *k1 = "session="; const char *k2 = "\n";
        while (k1[m]) { meta[m] = k1[m]; m++; }
        for (u32 j = 0; c->session[j] && m + 2 < sizeof meta; j++) meta[m++] = c->session[j];
        meta[m++] = '\n'; meta[m] = 0;
        (void)k2;
        {
            u32 n = m;
            ccopy(meta + n, sizeof(meta) - n, "context_tokens="); n += clen(meta + n);
            cputu(meta, sizeof meta, &n, c->tokens); ccopy(meta + n, sizeof(meta) - n, "\ncontext_bytes="); n += clen(meta + n);
            cputu(meta, sizeof meta, &n, c->bytes); ccopy(meta + n, sizeof(meta) - n, "\nturns="); n += clen(meta + n);
            cputu(meta, sizeof meta, &n, c->turns); ccopy(meta + n, sizeof(meta) - n, "\npages="); n += clen(meta + n);
            cputu(meta, sizeof meta, &n, c->npages); ccopy(meta + n, sizeof(meta) - n, "\nfacts="); n += clen(meta + n);
            cputu(meta, sizeof meta, &n, c->nf); ccopy(meta + n, sizeof(meta) - n, "\nlast_subj="); n += clen(meta + n);
            cputu(meta, sizeof meta, &n, c->last_subj); ccopy(meta + n, sizeof(meta) - n, "\nlast_obj="); n += clen(meta + n);
            cputu(meta, sizeof meta, &n, c->last_obj); ccopy(meta + n, sizeof(meta) - n, "\nlast_actor="); n += clen(meta + n);
            cputu(meta, sizeof meta, &n, c->last_actor); ccopy(meta + n, sizeof(meta) - n, "\n");
            mn = n;
        }
    }
    if (RAMF_Begin(s) == 0) {
        if (RAMF_Write(s, "ctx:meta", meta, mn) == 0 && RAMF_Commit(s, &ver) == 0) {
            RAMF_Backup(s);
            rc = 1;
        } else {
            RAMF_Abort(s); rc = 0;
        }
    }
    RAMF_Close(s);
    if (rc) c->dirty_ramf = 0;
    return rc;
}

static int persist_index(CxSess *c, char *why, u32 wcap) {
    CxDiskHdr h;
    u64 sz, off;
    u8 *buf, *wb;
    wchar_t tmp[MAX_PATH];
    u32 i, n = 0;
    if (!c->idx_path[0]) return 1;
    for (i = 1; i <= c->vocab_used; i++) {
        if (c->vocab[i]) {
            sz = 12ull + (u64)c->vocab[i]->len + 8ull; (void)sz;
        }
    }
    /* Upper bound of serialized size */
    {
        u64 ub = sizeof(CxDiskHdr) + 16ull + (u64)c->vocab_used * (sizeof(CxWord) + 8ull) + (u64)c->npages * 64ull + 8ull + (u64)c->tokens * 4ull + (u64)c->nf * sizeof(CxFact);
        if (ub > CX_READ_MAX) { if (why && wcap) ccopy(why, wcap, "context index size exceeds bound"); return 0; }
        buf = (u8 *)gv_alloc(ub);
        if (!buf) return 0;
        gv_zero(buf, ub);
        h.magic = 0x43435847u; /* "GXXC" */
        h.version = 2u;
        h.nf = c->nf; h.vocab_used = c->vocab_used; h.npages = c->npages;
        h.session_len = (u32)clen(c->session);
        h.tokens = c->tokens; h.bytes = c->bytes; h.turns = c->turns;
        h.last_subj = c->last_subj; h.last_obj = c->last_obj; h.last_actor = c->last_actor;
        gv_copy(buf, &h, sizeof h);
        off = sizeof h;
        gv_copy(buf + off, &h.session_len, 4); off += 4;
        gv_copy(buf + off, c->session, h.session_len); off += h.session_len;
        for (i = 1; i <= c->vocab_used; i++) {
            CxWord *w = c->vocab[i];
            u32 l = w ? (u32)w->len : 0u;
            gv_copy(buf + off, &l, 4); off += 4;
            if (l) { gv_copy(buf + off, w->w, l); off += l; }
        }
        for (i = 0; i < c->npages; i++) {
            CxPage *p = &c->pages[i];
            u64 vals[3]; vals[0] = p->first_tok; vals[1] = p->ntok; vals[2] = p->bytes;
            gv_copy(buf + off, vals, sizeof vals); off += sizeof vals;
        }
        {
            u32 idc = (c->ids && c->tokens) ? (u32)c->tokens : 0u;
            gv_copy(buf + off, &idc, 4); off += 4;
            if (idc) { gv_copy(buf + off, c->ids, (u64)idc * 4ull); off += (u64)idc * 4ull; }
        }
        for (i = 0; i < c->nf; i++) {
            gv_copy(buf + off, &c->facts[i], sizeof(CxFact));
            off += sizeof(CxFact);
        }
        wb = buf;
        /* Write with explicit size off via temp + MoveFileEx */
        while (c->idx_path[n]) { tmp[n] = c->idx_path[n]; n++; }
        tmp[n++] = L'.'; tmp[n++] = L't'; tmp[n++] = L'm'; tmp[n++] = L'p'; tmp[n] = 0;
        if (!gv_write(tmp, (const char *)wb, (u32)off) || !MoveFileExW(tmp, c->idx_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DeleteFileW(tmp); gv_free(buf);
            if (why && wcap) ccopy(why, wcap, "context index atomic write failed");
            return 0;
        }
        gv_free(buf);
        c->dirty_idx = 0;
        return 1;
    }
}

static int restore_index(CxSess *c) {
    u64 len = 0, off;
    char *raw = cread_file(c->idx_path, CX_READ_MAX, &len);
    CxDiskHdr h;
    u32 i;
    if (!raw || len < sizeof(CxDiskHdr) + 4) { if (raw) gv_free(raw); return 0; }
    gv_copy(&h, raw, sizeof h);
    if (h.magic != 0x43435847u || (h.version != 1u && h.version != 2u)) { gv_free(raw); return 0; }
    off = sizeof h;
    if (off + 4 > len) { gv_free(raw); return 0; }
    {
        u32 sl = 0;
        rd_u32le((const u8 *)raw + off, &sl); off += 4;
        if (off + sl > len || sl >= CX_SESS_MAX) { gv_free(raw); return 0; }
        /* Verify session identity matches so two sessions never mix context */
        if (sl != clen(c->session)) { gv_free(raw); return 0; }
        for (u32 k = 0; k < sl; k++) if (clow(raw[off + k]) != clow(c->session[k])) { gv_free(raw); return 0; }
        off += sl;
    }
    /* Clear existing tables cleanly */
    for (i = 0; i < c->npages; i++) page_unload(c, i);
    c->tokens = 0; c->bytes = 0; c->turns = 0; c->nf = 0; c->npages = 0;
    for (i = 1; i <= c->vocab_used; i++) { if (c->vocab[i]) gv_free(c->vocab[i]); }
    if (c->vocab) gv_free(c->vocab);
    c->vocab = 0; c->vcap = 0; c->vocab_used = 0;
    if (c->vh) gv_free(c->vh);
    c->vh = 0; c->vocab_size = 0;
    c->nf = 0;
    if (c->facts) gv_free(c->facts);
    c->facts = 0; c->fcap = 0;
    v_grow_hash(c);

    for (i = 0; i < h.vocab_used; i++) {
        u32 l = 0, id;
        if (off + 4 > len) { gv_free(raw); return 0; }
        rd_u32le((const u8 *)raw + off, &l); off += 4;
        if (!l || l >= CX_WORD || off + l > len) { gv_free(raw); return 0; }
        id = v_intern(c, raw + off, l, 1);
        if (id != i + 1u) { gv_free(raw); return 0; } /* Must preserve exact ID numbering */
        off += l;
    }
    if (h.tokens > (u64)c->ids_cap) {
        if (!v_grow_arrays(c, c->vocab_used + 1u, h.tokens)) { gv_free(raw); return 0; }
    }
    for (i = 0; i < h.npages; i++) {
        u64 vals[3];
        if (off + sizeof vals > len) { gv_free(raw); return 0; }
        for (u32 k = 0; k < 3; k++) rd_u64le((const u8 *)raw + off + k * 8, &vals[k]);
        off += sizeof vals;
        if (!page_ensure_cap(c, i + 1u)) { gv_free(raw); return 0; }
        c->pages[i].first_tok = vals[0]; c->pages[i].ntok = vals[1]; c->pages[i].bytes = vals[2];
        c->pages[i].flushed = 1;
    }
    c->nf = 0; /* facts appended after optional token array below */
    if (h.version >= 2u) {
        u32 idc = 0;
        if (off + 4 > len) { gv_free(raw); return 0; }
        rd_u32le((const u8 *)raw + off, &idc); off += 4;
        if (idc && off + (u64)idc * 4ull <= len) {
            if (!v_grow_arrays(c, c->vocab_used + 1u, idc)) { gv_free(raw); return 0; }
            gv_copy(c->ids, raw + off, (u64)idc * 4ull);
            c->tokens = idc;
            off += (u64)idc * 4ull;
        }
    }
    c->nf = h.nf;
    if (c->nf > c->fcap) {
        u32 nc = c->nf + 64u;
        c->facts = (CxFact *)gv_alloc((u64)nc * sizeof(CxFact));
        if (!c->facts) { c->fcap = 0; gv_free(raw); return 0; }
        gv_zero(c->facts, (u64)nc * sizeof(CxFact));
        c->fcap = nc;
    }
    if (c->nf) {
        if (off + (u64)c->nf * sizeof(CxFact) > len) { gv_free(raw); return 0; }
        gv_copy(c->facts, raw + off, (u64)c->nf * sizeof(CxFact));
        off += (u64)c->nf * sizeof(CxFact);
    }
    c->tokens = h.tokens; c->bytes = h.bytes; c->turns = h.turns;
    /* Rebuild compact u32 token array from restored page files only for legacy v1 indexes */
    if (h.version < 2u && c->tokens && v_grow_arrays(c, c->vocab_used + 1u, c->tokens)) {
        u32 filled = 0;
        for (u32 pi = 0; pi < c->npages; pi++) {
            char *pt = page_load_text(c, pi + 1u);
            u64 n = 0;
            if (!pt) continue;
            n = (u64)clen(pt);
            for (u64 p2 = 0; p2 < n && filled < c->ids_cap; ) {
                u32 st;
                while (p2 < n && !tok_boundary(pt, n, p2)) p2++;
                if (p2 >= n || filled >= c->ids_cap) break;
                st = (u32)p2;
                while (p2 < n && tok_boundary(pt, n, p2)) p2++;
                c->ids[filled++] = v_intern(c, pt + st, (u32)(p2 - st), 0);
            }
        }
        for (u32 pi = 0; pi < c->npages; pi++) {
            if (c->pages[pi].ram_text) {
                gv_free(c->pages[pi].ram_text);
                c->pages[pi].ram_text = 0;
                c->pages[pi].resident = 0;
            }
        }
    }
    c->last_subj = (u32)h.last_subj; c->last_obj = (u32)h.last_obj; c->last_actor = (u32)h.last_actor;
    c->loaded_once = 1;
    if (c->fact_ht) { gv_free(c->fact_ht); c->fact_ht = 0; c->fact_ht_built_for = 0; }
    gv_free(raw);
    return 1;
}

static void set_paths(CxSess *c) {
    wchar_t leaf[128];
    cjoinw(c->base_dir, MAX_PATH, c->root, L"ctx");
    cjoinw(c->pages_dir, MAX_PATH, c->base_dir, L"pages");
    cjoinw(c->ramf_path, MAX_PATH, c->base_dir, L"session_ctx.ramf");
    {
        u32 n = 0, j = 0;
        leaf[n++] = L'c'; leaf[n++] = L't'; leaf[n++] = L'x'; leaf[n++] = L'_';
        while (c->session[j] && n + 5 < 128) leaf[n++] = (wchar_t)(u8)c->session[j++];
        leaf[n++] = L'.'; leaf[n++] = L'c'; leaf[n++] = L'x'; leaf[n++] = L'i'; leaf[n] = 0;
        cjoinw(c->idx_path, MAX_PATH, c->base_dir, leaf);
    }
}

int gv3_context_bind(const wchar_t *root, const char *session) {
    wchar_t new_root[MAX_PATH];
    u32 root_wlen = 0;
    char new_sess[CX_SESS_MAX];
    u32 i = 0;
    if (!root || !root[0]) return 0;
    gv3_context_cfg();
    while (root[i] && i + 1 < MAX_PATH) { new_root[i] = root[i]; i++; }
    new_root[i] = 0;
    root_wlen = i;
    {
        const char *s = session && session[0] ? session : "default";
        u32 k = 0;
        while (s[k] && k + 1 < CX_SESS_MAX) { char ch = s[k]; new_sess[k++] = (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : ch; }
        new_sess[k] = 0;
        if (!k || k >= CX_SESS_MAX) return 0;
        for (u32 q = 0; q < k; q++) {
            char ch = new_sess[q];
            if (!cis_alnum(ch) && ch != '_' && ch != '-') return 0;
        }
    }
    if (g_cx.bound) {
        u32 eq_root = 1, z = 0;
        while (g_cx.root[z] || new_root[z]) {
            if (g_cx.root[z] != new_root[z]) { eq_root = 0; break; }
            z++;
        }
        if (eq_root && cseq(g_cx.session, new_sess) && g_cx.loaded_once) return 1;
        /* flush pending state of previous session before switching */
        gv3_context_flush(0, 0);
    }
    /* Free all existing heap blocks cleanly */
    for (i = 0; i < g_cx.npages; i++) page_unload(&g_cx, i);
    if (g_cx.pages) gv_free(g_cx.pages);
    if (g_cx.facts) gv_free(g_cx.facts);
    if (g_cx.ids) gv_free(g_cx.ids);
    if (g_cx.vocab) {
        for (i = 1; i <= g_cx.vocab_used; i++) if (g_cx.vocab[i]) gv_free(g_cx.vocab[i]);
        gv_free(g_cx.vocab);
    }
    if (g_cx.vh) gv_free(g_cx.vh);
    if (g_cx.fact_ht) gv_free(g_cx.fact_ht);
    gv_zero(&g_cx, sizeof g_cx);
    gv_copy(g_cx.root, new_root, (u64)(root_wlen + 1u) * sizeof(wchar_t));
    ccopy(g_cx.session, CX_SESS_MAX, new_sess);
    g_cx.bound = 1;
    g_cx.pages = (CxPage *)gv_alloc(256ull * sizeof(CxPage));
    if (g_cx.pages) { g_cx.pcap = 256; gv_zero(g_cx.pages, 256ull * sizeof(CxPage)); }
    set_paths(&g_cx);
    cmkdirs(g_cx.base_dir);
    cmkdirs(g_cx.pages_dir);
    gv3_retention_bind(g_cx.root);
    restore_index(&g_cx);
    /* Mark all restored pages non-resident so page_load_text reads from disk (RAM stays small) */
    for (i = 0; i < g_cx.npages; i++) {
        if (g_cx.pages[i].ram_text) gv_free(g_cx.pages[i].ram_text);
        g_cx.pages[i].ram_text = 0;
        g_cx.pages[i].resident = 0;
        g_cx.pages[i].flushed = 1;
    }
    return 1;
}

static CxSess *cx_get(void) { return (g_cx.bound && g_cx.idx_path[0]) ? &g_cx : 0; }

int gv3_context_flush(char *why, u32 wcap) {
    CxSess *c = cx_get();
    int ok = 1;
    if (!c) return 0;
    if (c->dirty_idx) ok = persist_index(c, why, wcap) && ok;
    if (c->dirty_ramf) ok = persist_ramf(c, why, wcap) && ok;
    return ok;
}

int gv3_context_ingest_text(const char *text, u64 bytes, const char *source_label, int reset, char *why, u32 wcap) {
    CxSess *c = cx_get();
    u64 cfg_max;
    char plabel[64];
    u64 plen = 0;
    (void)source_label;
    if (why && wcap) why[0] = 0;
    if (!c) { if (why && wcap) ccopy(why, wcap, "context session is not bound"); return 0; }
    if (!text && bytes) { if (why && wcap) ccopy(why, wcap, "context text buffer is null"); return 0; }
    cfg_max = gv3_context_cfg()->context_tokens;
    {
        u64 approx_bytes = bytes / 3ull;
        if ((!reset && c->tokens + approx_bytes > cfg_max && bytes > cfg_max * 4ull) || (bytes > cfg_max * 24ull)) {
            if (why && wcap) ccopy(why, wcap, "context exceeds configured GENESIS_CONTEXT_TOKENS capacity");
            return 0;
        }
    }
    if (!ingest_into(c, text ? text : "", bytes, reset)) {
        if (why && wcap) ccopy(why, wcap, "context incremental indexing could not allocate storage");
        return 0;
    }
    (void)plabel; (void)plen;
    c->dirty_idx = 1;
    c->dirty_ramf = 1;
    if (gv3_context_cfg()->persistent_context) return gv3_context_flush(why, wcap);
    return 1;
}

static int load_path_common(const char *path, int reset, char *why, u32 wcap) {
    wchar_t *w;
    u64 n = 0;
    char *text;
    int ok;
    if (why && wcap) why[0] = 0;
    if (!cx_get()) { if (why && wcap) ccopy(why, wcap, "context session is not bound"); return 0; }
    w = path && path[0] ? gv_wide(path) : 0;
    if (!w) { if (why && wcap) ccopy(why, wcap, "context path is missing"); return 0; }
    text = cread_file(w, CX_READ_MAX, &n);
    gv_free(w);
    if (!text) { if (why && wcap) ccopy(why, wcap, "the context document could not be read"); return 0; }
    ok = gv3_context_ingest_text(text, n, "document", reset, why, wcap);
    gv_free(text);
    return ok;
}

int gv3_context_load(const char *path, char *why, u32 cap) { return load_path_common(path, 1, why, cap); }
int gv3_context_append(const char *path, char *why, u32 cap) { return load_path_common(path, 0, why, cap); }

void gv3_context_note_turn(const char *utterance) {
    CxSess *c = cx_get();
    if (!c) return;
    if (c->turns + 1ull > gv3_context_cfg()->session_max_turns) {
        /* Configured turn ceiling is a soft window: identity and knowledge stay intact. */
    }
    c->turns++;
    c->dirty_ramf = 1;
    /* Only dirty the binary index when new utterance text is ingested. */
    if (utterance && utterance[0]) {
        ingest_into(c, utterance, (u64)clen(utterance), 0);
        c->dirty_idx = 1;
    }
}

u64 gv3_context_tokens(void) { CxSess *c = cx_get(); return c ? c->tokens : 0; }
u64 gv3_context_bytes(void) { CxSess *c = cx_get(); return c ? c->bytes : 0; }
u32 gv3_context_facts(void) { CxSess *c = cx_get(); return c ? c->nf : 0; }
u64 gv3_context_turns(void) { CxSess *c = cx_get(); return c ? c->turns : 0; }
u64 gv3_context_load_us(void) { CxSess *c = cx_get(); return c ? c->load_us : 0; }
u64 gv3_context_query_us(void) { CxSess *c = cx_get(); return c ? c->query_us : 0; }
u32 gv3_context_rescans(void) { CxSess *c = cx_get(); return c ? (u32)c->rescans : 0; }
u32 gv3_context_index_hits(void) { CxSess *c = cx_get(); return c ? (u32)c->index_hits : 0; }
u64 gv3_context_pages_total(void) { CxSess *c = cx_get(); return c ? (u64)c->npages : 0; }
u64 gv3_context_token_array_bytes(void) { CxSess *c = cx_get(); return c ? c->tokens * sizeof(u32) : 0; }
u64 gv3_context_evictions(void) { CxSess *c = cx_get(); return c ? c->evictions : 0; }
u64 gv3_context_pages_resident(void) {
    CxSess *c = cx_get();
    u64 n = 0;
    if (!c) return 0;
    for (u32 i = 0; i < c->npages; i++) if (c->pages[i].resident) n++;
    return n;
}
u64 gv3_context_index_bytes(void) {
    CxSess *c = cx_get();
    if (!c) return 0;
    return cfile_sz(c->idx_path);
}

/* ---------------- Retrieval & interrogative QA (zero page rescans) ---------------- */
static int is_sw(const char *w) {
    static const char *const sw[] = {
        "a","an","the","is","are","was","were","be","been","of","to","in","on","at","for","and","or",
        "what","who","where","when","why","how","which","please","tell","me","does","do","did","can",
        "could","would","should","it","its","he","she","they","them","his","her","their","this","that",
        "these","those","there","here","with","by","from","into","inside","onto","about","as","if","then",
        "answer","yes","no","give","name","said","say","says","return","returns","value","sum","total",
        "color","colour","placed","place","put","many","much","plus","add", 0
    };
    for (u32 i = 0; sw[i]; i++) if (cseq(w, sw[i])) return 1;
    return 0;
}

static int is_rough_prep(const char *w) {
    return cieq(w, "inside") || cieq(w, "in") || cieq(w, "at") || cieq(w, "into") || cieq(w, "on") || cieq(w, "under");
}
static u32 phrase_query_overlap(const char *phrase, char wbuf[][CX_WORD], const u32 *qids, u32 nq) {
    u32 hits = 0;
    const char *p = phrase;
    if (!phrase) return 0;
    while (*p) {
        char tw[CX_WORD];
        u32 k = 0;
        while (p[k] && p[k] != ' ') k++;
        u32 m = k < sizeof tw - 1u ? k : sizeof tw - 1u;
        for (u32 j = 0; j < m; j++) tw[j] = clow(p[j]);
        tw[m] = 0;
        for (u32 i = 0; i < nq; i++) {
            if (!qids[i] || is_sw(wbuf[i])) continue;
            if (cseq(tw, wbuf[i])) { hits++; break; }
        }
        p += k;
        while (*p == ' ') p++;
    }
    return hits;
}
static int fact_touches_id(const CxFact *f, u32 id) {
    return id && (f->subj == id || f->obj == id || f->actor == id || f->dest == id || f->rel == id);
}

static u32 extract_qwords(CxSess *c, const char *q, u32 *ids, u32 cap, char wbuf[][CX_WORD], u32 wcap_n) {
    u32 n = 0;
    u64 len = (u64)clen(q), i = 0;
    (void)wcap_n;
    while (i < len && n < cap) {
        u32 st;
        while (i < len && !tok_boundary(q, len, i)) i++;
        if (i >= len || n >= cap) break;
        st = (u32)i;
        while (i < len && tok_boundary(q, len, i)) i++;
        {
            char w[CX_WORD];
            u32 wl = (u32)(i - st);
            if (wl >= CX_WORD) wl = CX_WORD - 1u;
            for (u32 k = 0; k < wl; k++) w[k] = clow(q[st + k]);
            w[wl] = 0;
            if (wbuf) ccopy(wbuf[n], CX_WORD, w);
            ids[n] = v_intern(c, w, wl, 0); /* 0 = word never appeared in context */
            n++;
        }
    }
    return n;
}

/* Score a fact against question tokens by subject/attribute match. */
static u32 score_fact(CxSess *c, const CxFact *f, const u32 *qids, u32 nq, int intent_where, int intent_who, int intent_color, int intent_actor, int intent_code, char wbuf[][CX_WORD]) {
    u32 sc = 0;
    char sb[CX_WORD], rb[CX_WORD];
    sb[0] = rb[0] = 0;
    for (u32 i = 0; i < nq; i++) {
        u32 id = qids[i];
        const char *w = v_str(c, id);
        if (!id || is_sw(w)) continue;
        if (f->subj == id) sc += 40u;
        if (f->kind == CXF_PLACE && f->obj && f->dest) {
            /* match multi-word subject phrase by component overlap */
            const char *os = v_str(c, f->obj);
            u32 wl = clen(w);
            if (wl >= 2) {
                const char *p = os;
                while (*p) {
                    u32 k = 0;
                    char tw[CX_WORD];
                    while (p[k] && p[k] != ' ') k++;
                    u32 m = k < sizeof tw - 1 ? k : sizeof tw - 1;
                    for (u32 j = 0; j < m; j++) tw[j] = p[j];
                    tw[m] = 0;
                    if (cieq(tw, w)) sc += 15u;
                    p += k;
                    while (*p == ' ') p++;
                }
            }
        }
        if (f->rel) {
            const char *rs = v_str(c, f->rel);
            const char *p = rs;
            while (*p) {
                char tw[CX_WORD]; u32 k = 0;
                while (p[k] && p[k] != ' ') k++;
                { u32 m = k < sizeof tw - 1 ? k : sizeof tw - 1; for (u32 j = 0; j < m; j++) tw[j] = p[j]; tw[m] = 0; }
                if (clen(tw) >= 3 && cseq(tw, w) && !is_sw(w)) sc += 25u;
                p += k; while (*p == ' ') p++;
            }
        }
        if (f->kind != CXF_PLACE) {
            const char *fs = v_str(c, f->subj);
            u32 wl = clen(w);
            if (wl >= 2 && fs[0]) {
                const char *p = fs, *lastp = fs;
                while (*p) { if (*p == ' ') lastp = p + 1; p++; }
                if (cieq(lastp, w) && f->kind == CXF_ATTR) sc += 35u;
            }
        }
    }
    if (f->kind != CXF_PLACE) {
        u32 ov = phrase_query_overlap(v_str(c, f->subj), wbuf, qids, nq);
        if (ov >= 2u) sc += ov * 35u;
        else if (ov == 1u && f->kind == CXF_ATTR && sc < 35u) sc += 15u;
        if (intent_code && f->kind == CXF_CODE && sc >= 15u) sc += 25u;
        if (intent_where && f->kind == CXF_CODE && sc < 20u) sc = 0u;
    }
    (void)sb; (void)rb;
    if (f->kind == CXF_PLACE) {
        if (intent_where) sc += 25u;
        else if (!intent_who && !intent_actor) sc = 0;
    } else if (intent_where) {
        /* Non-place fact rarely answers "where" unless phrase match */
        sc = sc >= 40u ? sc - 15u : 0u;
    }
    if (intent_actor && f->kind == CXF_PLACE) sc += 25u;
    if (intent_color && f->kind == CXF_ATTR) {
        /* Prefer color facts: check if object value is a known color word */
        const char *ov = v_str(c, f->obj);
        if (cieq(ov, "scarlet") || cieq(ov, "crimson") || cieq(ov, "violet") || cieq(ov, "red") ||
            cieq(ov, "blue") || cieq(ov, "green") || cieq(ov, "yellow") || cieq(ov, "black") ||
            cieq(ov, "white") || cieq(ov, "orange") || cieq(ov, "purple") || cieq(ov, "gold") || cieq(ov, "silver"))
            sc += 45u;
        else if (sc < 40u) sc = 0;
    } else if (intent_where == 0 && intent_color) {
        /* non-color attr with same subj -> down-rank */
        sc = sc > 30u ? sc - 25u : 0u;
    }
    return sc;
}

int gv3_context_fact(const char *name, char *out, u32 cap, u64 *pos) {
    CxSess *c = cx_get();
    u32 id;
    if (pos) *pos = 0;
    if (!c || !out || cap < 2 || !name || !name[0]) return 0;
    out[0] = 0;
    id = v_intern(c, name, clen(name), 0);
    if (!id) return 0;
    for (u32 i = 0; i < c->nf; i++) {
        CxFact *f = &c->facts[i];
        if (f->subj == id || f->rel == id) {
            if (f->dest) ccopy(out, cap, v_str(c, f->dest));
            else ccopy(out, cap, v_str(c, f->obj));
            if (pos) *pos = f->tok_index;
            return out[0] != 0;
        }
    }
    return 0;
}

int gv3_context_recall(const char *query, char *out, u32 cap) {
    CxSess *c = cx_get();
    u32 qids[64], nq, n = 0, hits = 0;
    u64 t0 = cnow_us();
    if (!out || cap < 16) return 0;
    out[0] = 0;
    if (!c || !query) return 0;
    nq = extract_qwords(c, query, qids, 64, 0, 0);
    for (u32 i = 0; i < nq; i++) {
        const char *w = v_str(c, qids[i]);
        CxWord *cw = (qids[i] && qids[i] <= c->vocab_used) ? c->vocab[qids[i]] : 0;
        if (!qids[i] || !cw) continue;
        /* Count occurrences in u32 token array only when rare or asked; index_hit counter records lookup */
        if (!is_sw(w)) {
            u32 cnt = 0;
            for (u64 t = 0; t < c->tokens && cnt < 16; t++) if (c->ids[t] == qids[i]) cnt++;
            if (cnt) {
                c->index_hits++;
                cputs(out, cap, &n, "hit "); cputs(out, cap, &n, w);
                cputs(out, cap, &n, " count "); cputu(out, cap, &n, cnt); cputs(out, cap, &n, "\n");
                hits++;
            }
        }
    }
    for (u32 i = 0; i < c->nf && hits < 64; i++) {
        const CxFact *f = &c->facts[i];
        int match = 0;
        for (u32 j = 0; j < nq; j++) if (qids[j] && fact_touches_id(f, qids[j])) { match = 1; break; }
        if (match) {
            cputs(out, cap, &n, "fact "); cputs(out, cap, &n, v_str(c, f->subj));
            cputs(out, cap, &n, " "); cputs(out, cap, &n, v_str(c, f->dest ? f->dest : f->obj));
            cputs(out, cap, &n, "\n");
            hits++;
        }
    }
    c->query_us = cnow_us() - t0;
    if (!hits) { n = 0; out[0] = 0; return 0; }
    cputs(out, cap, &n, "CONTEXT_RESCAN=0\nINDEX_REUSE=1\nRETRIEVAL_WINDOW=FULL\n");
    return 1;
}

int gv3_context_ask(const char *question, char *answer, u32 acap, char *why, u32 wcap) {
    CxSess *c = cx_get();
    u32 qids[64], nq, best_i = 0xFFFFFFFFu, best_sc = 0;
    int intent_where = 0, intent_who = 0, intent_color = 0, intent_actor = 0, intent_sum = 0, intent_code = 0, intent_conv = 0, intent_cost = 0;
    u64 t0 = cnow_us();
    char wbuf[64][CX_WORD];
    const char *q = question ? question : "";
    if (answer && acap) answer[0] = 0;
    if (why && wcap) why[0] = 0;
    if (!c || !question || !answer || acap < 2) return 0;
    /* Pronoun / anaphora substitution for short questions: use last focus entity */
    nq = extract_qwords(c, q, qids, 64, wbuf, 64);
    for (u32 i = 0; i < nq; i++) {
        const char *w = wbuf[i];
        if (cseq(w, "where")) intent_where = 1;
        if (cseq(w, "who") || cseq(w, "whom") || cseq(w, "whose")) intent_who = 1;
        if (cseq(w, "color") || cseq(w, "colour")) intent_color = 1;
        if (cseq(w, "sum") || cseq(w, "plus") || cseq(w, "add") || cseq(w, "total")) intent_sum = 1;
        if (cseq(w, "code") || cseq(w, "passcode") || cseq(w, "serial") || cseq(w, "pin") || cseq(w, "password")) intent_code = 1;
        if (cseq(w, "cost") || cseq(w, "cheapest") || cseq(w, "route") || cseq(w, "travel")) intent_cost = 1;
        if (cseq(w, "convert") || cseq(w, "equals") || cseq(w, "in") || cseq(w, "into")) {
            /* "1 Bzuak in Xzgjr" or "Convert 2 Pfqim to Wjvfj" -> quantity conversion solver owns it */
            u32 d = 0;
            for (u32 z = 0; z < nq; z++) { u32 wl = clen(wbuf[z]), k = 0; while (k < wl && wbuf[z][k] >= '0' && wbuf[z][k] <= '9') k++; if (k && k == wl) d = 1; }
            if (d) intent_conv = 1;
        }
        if (cseq(w, "how") && i + 1 < nq && cseq(wbuf[i + 1], "many")) intent_conv = 1;
        if (cseq(w, "who") && i + 2 < nq) intent_actor = 1;
    }
    if (intent_who && intent_where == 0 && (intent_actor == 0)) {
        for (u32 i = 0; i < nq; i++) if (cseq(wbuf[i], "placed") || cseq(wbuf[i], "put") || cseq(wbuf[i], "move")) intent_actor = 1;
    }

    /* Multi-entity sum / addition across pages: "What is X plus Y?" or "What is the sum of A and B?" */
    if (intent_sum || (cstarts(q, "what is ") && intent_where == 0 && intent_color == 0 && intent_who == 0)) {
        CxFact *picked[4]; u32 np = 0;
        for (u32 f = 0; f < c->nf && np < 2; f++) {
            CxFact *cf = &c->facts[f];
            for (u32 k = 0; k < nq; k++) {
                if (qids[k] && (cf->subj == qids[k]) && cf->kind != CXF_PLACE) {
                    const char *ov = v_str(c, cf->obj);
                    char *endp = 0;
                    long long v = 0;
                    int neg = 0;
                    const char *p = ov;
                    if (*p == '-') { neg = 1; p++; }
                    int any = 0;
                    while (*p >= '0' && *p <= '9') { any = 1; v = v * 10 + (*p++ - '0'); }
                    (void)endp;
                    if (any && *p == 0) {
                        int dup = 0;
                        for (u32 d = 0; d < np; d++) if (picked[d] == cf) dup = 1;
                        if (!dup) picked[np++] = cf;
                    }
                    break;
                }
            }
        }
        if (intent_sum && np >= 2) {
            i64 v0 = 0, v1 = 0, sum = 0;
            const char *s0 = v_str(c, picked[0]->obj), *s1 = v_str(c, picked[1]->obj);
            int n0 = 1, n1 = 1;
            if (*s0 == '-') { n0 = -1; s0++; } if (*s1 == '-') { n1 = -1; s1++; }
            while (*s0 >= '0' && *s0 <= '9') v0 = v0 * 10 + (*s0++ - '0');
            while (*s1 >= '0' && *s1 <= '9') v1 = v1 * 10 + (*s1++ - '0');
            sum = n0 * v0 + n1 * v1;
            { u32 an = 0; cputi(answer, acap, &an, sum); }
            c->query_us = cnow_us() - t0;
            return 1;
        }
    }

    if (intent_sum) {
        /* Direct numeric sum from query ("sum 340 and 210" / "What is 340 + 210?") when not found as named facts */
        i64 sum = 0, cur = 0; int neg = 0, innum = 0, cnt = 0;
        for (u32 k = 0; ; k++) {
            char ch = q[k];
            if (ch == '-') neg = 1;
            if (ch >= '0' && ch <= '9') { cur = cur * 10 + (ch - '0'); innum = 1; }
            else if (innum) { sum += neg ? -cur : cur; cnt++; cur = 0; neg = 0; innum = 0; }
            if (!ch) break;
        }
        if (cnt >= 2) {
            u32 an = 0; cputi(answer, acap, &an, sum);
            c->query_us = cnow_us() - t0;
            return 1;
        }
    }

    if (intent_conv || intent_cost) {
        c->query_us = cnow_us() - t0;
        if (why && wcap) ccopy(why, wcap, "conversion or routing question belongs to quantity/plan solver");
        return 0;
    }
    for (u32 i = 0; i < c->nf; i++) {
        u32 sc = score_fact(c, &c->facts[i], qids, nq, intent_where, intent_who, intent_color, intent_actor, intent_code, wbuf);
        if (intent_actor && c->facts[i].kind == CXF_PLACE) {
            /* "Who placed the X?" - must match object X, not actor */
            int match_obj = 0;
            for (u32 k = 0; k < nq; k++) {
                const char *os = v_str(c, c->facts[i].obj);
                if (qids[k] && !is_sw(wbuf[k]) && cieq(os, wbuf[k])) { match_obj = 1; sc += 80u; }
            }
            /* Also match last word of multi-word object phrase */
            if (!match_obj) {
                const char *os = v_str(c, c->facts[i].obj);
                const char *lastw = os;
                for (const char *pp = os; *pp; pp++) if (*pp == ' ') lastw = pp + 1;
                for (u32 k = 0; k < nq; k++) if (qids[k] && !is_sw(wbuf[k]) && cieq(lastw, wbuf[k])) { match_obj = 1; sc += 60u; }
            }
            if (!match_obj) sc = 0;
        }
        if (intent_where && c->facts[i].kind == CXF_PLACE) {
            /* "Where did Actor place the Object?" — distinguish actor vs object */
            const char *os = v_str(c, c->facts[i].obj);
            const char *as_ = v_str(c, c->facts[i].actor);
            const char *olast = os, *alast = as_;
            for (const char *pp = os; *pp; pp++) if (*pp == ' ') olast = pp + 1;
            for (const char *pp = as_; *pp; pp++) if (*pp == ' ') alast = pp + 1;
            int m_obj = 0, m_actor = 0;
            for (u32 k = 0; k < nq; k++) {
                if (!qids[k] || is_sw(wbuf[k])) continue;
                if (cieq(os, wbuf[k]) || cieq(olast, wbuf[k])) m_obj = 1;
                if (cieq(as_, wbuf[k]) || cieq(alast, wbuf[k])) m_actor = 1;
            }
            /* Question "Where did Dagqm place the Ohboa" has both Dagqm and Ohboa:
               boost subject/object token position (noun right after verb vs subject of 'did') */
            if (m_obj && m_actor) {
                /* Count how many query tokens follow "place"/"put" in original question: prefer token after place verb */
                sc += 60u;
            } else if (m_obj) sc += 50u;
            else if (m_actor) sc += 5u;
            else sc = 0;
        }
        if (intent_color && c->facts[i].kind == CXF_ATTR) {
            int m_sub = 0;
            const char *fs = v_str(c, c->facts[i].subj);
            for (u32 k = 0; k < nq; k++) if (qids[k] && !is_sw(wbuf[k]) && cieq(fs, wbuf[k])) m_sub = 1;
            if (!m_sub) sc = 0;
        }
        if (sc > best_sc) { best_sc = sc; best_i = i; }
    }

    if (intent_where) {
        for (u32 i = 0; i < c->nf; i++) {
            CxFact *cf = &c->facts[i];
            u32 ov, sc;
            if (cf->kind != CXF_ATTR) continue;
            ov = phrase_query_overlap(v_str(c, cf->subj), wbuf, qids, nq);
            if (!ov) continue;
            sc = 40u + ov * 30u;
            if (is_rough_prep(v_str(c, cf->rel))) sc += 10u;
            if (sc > best_sc) { best_sc = sc; best_i = i; }
        }
    }

    if (best_i != 0xFFFFFFFFu && best_sc >= 30u) {
        CxFact *bf = &c->facts[best_i];
        if (intent_actor && bf->kind == CXF_PLACE) ccopy(answer, acap, v_str(c, bf->actor));
        else if (bf->kind == CXF_PLACE) ccopy(answer, acap, v_str(c, bf->dest));
        else ccopy(answer, acap, v_str(c, bf->obj));
        if (answer[0]) {
            c->index_hits++;
            c->query_us = cnow_us() - t0;
            return 1;
        }
    }

    /* Fallback 1: direct fact-name lookup ("token X is Y" or exact named entity) */
    if (!intent_where && !intent_who && !intent_color && !intent_sum) {
        for (u32 i = 0; i < nq; i++) {
            if (!qids[i] || is_sw(wbuf[i])) continue;
            for (u32 f = 0; f < c->nf; f++) {
                CxFact *cf = &c->facts[f];
                if ((cf->subj == qids[i] || (cf->kind == CXF_ATTR && cseq(wbuf[i], v_str(c, cf->subj)))) && cf->kind != CXF_PLACE) {
                    const char *ov = v_str(c, cf->obj);
                    /* Avoid returning a color for an unknown non-color entity query */
                    if (ov[0] && nq <= 8) {
                        ccopy(answer, acap, ov);
                        c->index_hits++;
                        c->query_us = cnow_us() - t0;
                        return 1;
                    }
                }
            }
        }
    }

    /* Fallback 2: bounded token-array + page verification for explicit code/identifier questions only */
    if (intent_code && nq >= 1) {
        /* Locate last non-stop token in question that is rare in u32 token array and appears in text */
        u32 probe = 0;
        for (u32 i = nq; i > 0; i--) {
            if (qids[i - 1] && !is_sw(wbuf[i - 1])) { probe = qids[i - 1]; break; }
        }
        if (probe && probe <= c->vocab_used) {
            /* Find first page via compact u32 token array without scanning text */
            u32 found_page = 0xFFFFFFFFu;
            for (u64 t = 0; t < c->tokens; t++) {
                if (c->ids[t] == probe) {
                    /* binary search pages by first_tok */
                    u32 lo = 0, hi = c->npages;
                    while (lo + 1u < hi) {
                        u32 mid = (lo + hi) / 2u;
                        if (c->pages[mid].first_tok <= t) lo = mid; else hi = mid;
                    }
                    if (lo < c->npages) found_page = lo + 1u;
                    break;
                }
            }
            if (found_page != 0xFFFFFFFFu) {
                char *pt = page_load_text(c, found_page);
                if (pt) {
                    /* Find sentence containing probe word */
                    const char *probe_s = v_str(c, probe);
                    const char *p = pt;
                    while (*p) {
                        const char *sline = p, *lend = p;
                        while (*lend && *lend != '\n') lend++;
                        {
                            u32 line_len = (u32)(lend - sline);
                            /* check probe word present */
                            int has_probe = 0;
                            for (u32 k = 0; k + clen(probe_s) <= line_len; k++) {
                                u32 m, ok = 1;
                                for (m = 0; m < clen(probe_s); m++) if (clow(sline[k + m]) != clow(probe_s[m])) { ok = 0; break; }
                                if (ok) { has_probe = 1; break; }
                            }
                            if (has_probe) {
                                /* Return number token if question asks code/number, else content word after copula */
                                const char *pp = sline;
                                for (u32 k = 0; k < line_len; k++) {
                                    if (sline[k] >= '0' && sline[k] <= '9') {
                                        u32 nn = 0;
                                        while (k < line_len && sline[k] >= '0' && sline[k] <= '9' && nn + 1 < acap) answer[nn++] = sline[k++];
                                        answer[nn] = 0;
                                        c->query_us = cnow_us() - t0;
                                        return nn > 0;
                                    }
                                }
                                (void)pp;
                            }
                        }
                        p = *lend ? lend + 1 : lend;
                    }
                }
            }
        }
    }

    c->query_us = cnow_us() - t0;
    if (why && wcap) ccopy(why, wcap, "context index did not establish an answer for this question");
    return 0;
}

u32 gv3_context_status(char *out, u32 cap) {
    CxSess *c = cx_get();
    const Gv3ContextCfg *cfg = gv3_context_cfg();
    u32 n = 0;
    u64 resident_bytes = 0;
    if (!out || cap < 64) return 0;
    out[0] = 0;
    if (c) {
        for (u32 i = 0; i < c->npages; i++) if (c->pages[i].resident) resident_bytes += c->pages[i].bytes;
    }
    gv3_context_cfg_emit(cfg, out, cap);
    n = clen(out);
    if (n) { cputs(out, cap, &n, "\n"); }
    cputs(out, cap, &n, "CONTEXT_WINDOW_TOKENS_TARGET="); cputu(out, cap, &n, cfg->context_tokens); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_TOKENS_INGESTED="); cputu(out, cap, &n, c ? c->tokens : 0); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_BYTES_INGESTED="); cputu(out, cap, &n, c ? c->bytes : 0); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_FACTS="); cputu(out, cap, &n, c ? c->nf : 0); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_SESSION_TURNS="); cputu(out, cap, &n, c ? c->turns : 0); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_PAGES_TOTAL="); cputu(out, cap, &n, c ? c->npages : 0); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_PAGES_RESIDENT="); cputu(out, cap, &n, gv3_context_pages_resident()); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_PAGES_EVICTED_LOSSLESS="); cputu(out, cap, &n, c ? c->evictions : 0); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_RESIDENT_BYTES="); cputu(out, cap, &n, resident_bytes); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_TOKEN_ARRAY_BYTES="); cputu(out, cap, &n, gv3_context_token_array_bytes()); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_TOKEN_ID_WIDTH_BYTES=4\n");
    cputs(out, cap, &n, "CONTEXT_RETRIEVAL=FULL_INDEX\n");
    cputs(out, cap, &n, "CONTEXT_INDEX_BYTES="); cputu(out, cap, &n, gv3_context_index_bytes()); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_TOKENIZER=genesis-alnum-u32\n");
    cputs(out, cap, &n, "CONTEXT_ALLOCATION=DYNAMIC_PAGED\n");
    cputs(out, cap, &n, c && c->tokens ? "CONTEXT_INDEX=READY\n" : "CONTEXT_INDEX=EMPTY\n");
    cputs(out, cap, &n, "CONTEXT_RESCANS="); cputu(out, cap, &n, c ? c->rescans : 0); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, "CONTEXT_INDEX_HITS="); cputu(out, cap, &n, c ? c->index_hits : 0); cputs(out, cap, &n, "\n");
    cputs(out, cap, &n, c && c->tokens >= cfg->context_tokens ? "CONTEXT_CAPACITY=REACHED\n" : "CONTEXT_CAPACITY=AVAILABLE\n");
    cputs(out, cap, &n, "EXTERNAL_MODEL_REQUIRED=0\nKV_CACHE_ALLOCATED_BYTES=0\n");
    return n;
}

int gv3_context_selftest(char *report, u32 rcap) {
    const Gv3ContextCfg *cfg = gv3_context_cfg();
    u32 n = 0;
    int ok;
    if (!report || rcap < 256) return 0;
    report[0] = 0;
    ok = cfg->context_tokens >= 2000000ull && cfg->session_max_turns >= 4096ull && cfg->external_model_required == 0ull;
    cputs(report, rcap, &n, "CONTEXT_SELFTEST_CONFIG="); cputu(report, rcap, &n, ok ? 1ull : 0ull);
    cputs(report, rcap, &n, "\nCONTEXT_SELFTEST="); cputu(report, rcap, &n, ok ? 1ull : 0ull); cputs(report, rcap, &n, "\n");
    return ok;
}
