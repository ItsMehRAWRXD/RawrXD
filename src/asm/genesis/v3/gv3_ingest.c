/* Streaming repository ingester.
   Files are read in fixed chunks and every buffer has a fixed size.
   Relations go to fixed-size pages inside bounded shard files. index.gix maps
   each symbol hash bucket to its chain of pages, so a lookup reads one chain. */
#include "gv3.h"
#include <psapi.h>

int Genesis_LearnText(void *ctx, const wchar_t *path);
int Genesis_CompactCsr(void *ctx);

#define BUCKETS 1024
#define PAGE 32768
#define PAGES_PER_SHARD 256          /* 8 MiB per shard file */
#define MAX_SHARDS 1024
#define ARENA (4u << 20)
#define CHUNK 65536
#define LINEMAX 1024
#define SYMMAX 63
#define PATHMAX 1024
#define WMAX 4096
#define DEPTHMAX 48
#define SEEN 4096
#define MAGIC 0x31584947u
#define NONE 0xFFFFFFFFu
#define SHOW 40

enum { K_DEF = 1, K_CALL, K_REF };
enum { L_NONE, L_C, L_ASM, L_PY, L_PS, L_HASH };
enum { S_GIT, S_BUILD, S_TREE, S_DEPS, S_LINK, S_BIN, S_OTHER, S_IO, S_DEPTH, S_COUNT };
static const char *const skipname[S_COUNT] = {
    "SKIPPED_GIT", "SKIPPED_BUILD", "SKIPPED_WORKTREE", "SKIPPED_DEPENDENCIES", "SKIPPED_REPARSE",
    "SKIPPED_BINARY", "SKIPPED_NONSOURCE", "SKIPPED_UNREADABLE", "SKIPPED_TOO_DEEP" };
static const char *const kindname[4] = { "", "defines", "calls", "references" };

typedef struct {
    u32 magic, version, pages, buckets;
    u64 files, rels[4], tablebytes;
    u32 head[BUCKETS];
    u64 sum;
} Index;
typedef struct { u32 magic, next, used, count; u64 sum; } PageHdr;
typedef struct { u8 kind, slen, clen, pad; u32 line, file; } Rec;
typedef struct { unsigned short len, pad; u32 sum; } FileHdr;
typedef struct { HANDLE h; WIN32_FIND_DATAW fd; u32 len; } Level;

typedef struct {
    Index ix;
    u32 tail[BUCKETS];
    u8 arena[ARENA];
    u32 used;
    u32 order[ARENA / 12];
    u8 page[PAGE];
    char chunk[CHUNK];
    char line[LINEMAX + 1];
    wchar_t path[WMAX + 300];
    wchar_t ipath[WMAX + 64];
    wchar_t iroot[WMAX];
    u32 ilen, rootlen;
    Level lv[DEPTHMAX];
    char rel[PATHMAX + 1];
    u32 rellen;
    char ctx[SYMMAX + 1];
    u64 seen[SEEN];
    u32 nseen, scope;
    u64 skip[S_COUNT], bytes, longlines;
    u32 listed;
    int err, lang, inblock;
    HANDLE shard;
    u32 shardno;
    int writable;
    HANDLE table;
    u32 fileid;
    u8 tbuf[CHUNK];
    u32 tused;
    u64 stamp, seenfiles;
    int stampOnly;
} Ing;

static u32 wlen(const wchar_t *s) { u32 n = 0; while (s[n]) n++; return n; }
static void wcat(wchar_t *d, const wchar_t *s) { d += wlen(d); while ((*d++ = *s++) != 0) {} }

static const wchar_t *shardpath(Ing *g, u32 n) {
    wchar_t *p = g->ipath + g->ilen; int i;
    *p = 0; wcat(p, L"\\shard-0000.gix");
    for (i = 10; i >= 7; i--) { p[i] = (wchar_t)('0' + n % 10); n /= 10; }
    return g->ipath;
}
static const wchar_t *indexpath(Ing *g, const wchar_t *name) {
    g->ipath[g->ilen] = 0; wcat(g->ipath, name); return g->ipath;
}

static u64 hash(const char *s, u32 n) { return SkillHash(s, n); }

static int pageio(Ing *g, u32 pg, int write) {
    u32 sh = pg / PAGES_PER_SHARD; LARGE_INTEGER o; DWORD n = 0;
    if (g->shard == INVALID_HANDLE_VALUE || g->shardno != sh) {
        if (g->shard != INVALID_HANDLE_VALUE) CloseHandle(g->shard);
        g->shard = CreateFileW(shardpath(g, sh), g->writable ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ,
                               FILE_SHARE_READ, 0, g->writable ? OPEN_ALWAYS : OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
        g->shardno = sh;
        if (g->shard == INVALID_HANDLE_VALUE) return 0;
    }
    o.QuadPart = (i64)(pg % PAGES_PER_SHARD) * PAGE;
    if (!SetFilePointerEx(g->shard, o, 0, FILE_BEGIN)) return 0;
    if (write) return WriteFile(g->shard, g->page, PAGE, &n, 0) && n == PAGE;
    return ReadFile(g->shard, g->page, PAGE, &n, 0) && n == PAGE;
}

static u64 pagesum(Ing *g) {
    PageHdr *h = (PageHdr *)g->page;
    return SkillHash(g->page + sizeof(PageHdr), h->used) ^ ((u64)h->count << 32 | h->next);
}

static u32 recsize(const Rec *r) { return sizeof(Rec) + r->slen + r->clen; }
static u32 bucketof(const Rec *r) { return (u32)(hash((const char *)(r + 1), r->slen) % BUCKETS); }

static void tflush(Ing *g) {
    DWORD n = 0;
    if (g->tused && (!WriteFile(g->table, g->tbuf, g->tused, &n, 0) || n != g->tused)) g->err = GV3_IO;
    g->tused = 0;
}
static void addfile(Ing *g) {
    FileHdr h; h.len = (unsigned short)g->rellen; h.pad = 0; h.sum = (u32)hash(g->rel, g->rellen);
    if (g->tused + sizeof h + g->rellen > CHUNK) tflush(g);
    g->fileid = (u32)g->ix.tablebytes;
    memcpy(g->tbuf + g->tused, &h, sizeof h);
    memcpy(g->tbuf + g->tused + sizeof h, g->rel, g->rellen);
    g->tused += sizeof h + g->rellen;
    g->ix.tablebytes += sizeof h + g->rellen;
    if (g->ix.tablebytes > 0xFFFF0000u) g->err = GV3_CAPACITY;
}
static int readfile(Ing *g, u32 id) {
    FileHdr h; LARGE_INTEGER o; DWORD n = 0; o.QuadPart = id;
    if ((u64)id + sizeof h > g->ix.tablebytes || !SetFilePointerEx(g->table, o, 0, FILE_BEGIN)) return 0;
    if (!ReadFile(g->table, &h, sizeof h, &n, 0) || n != sizeof h || h.len > PATHMAX || h.pad) return 0;
    if ((u64)id + sizeof h + h.len > g->ix.tablebytes) return 0;
    if (!ReadFile(g->table, g->rel, h.len, &n, 0) || n != h.len) return 0;
    g->rellen = h.len; g->rel[h.len] = 0;
    return h.sum == (u32)hash(g->rel, h.len);
}

/* Writes the staged records bucket by bucket. */
static void flush(Ing *g) {
    static u32 start[BUCKETS + 1], pos[BUCKETS];
    u32 o, b, n = 0; PageHdr *h = (PageHdr *)g->page;
    if (!g->used || g->err) { g->used = 0; return; }
    gv_zero(start, sizeof start);
    for (o = 0; o < g->used; o += recsize((Rec *)(g->arena + o))) start[bucketof((Rec *)(g->arena + o)) + 1]++;
    for (b = 0; b < BUCKETS; b++) { start[b + 1] += start[b]; pos[b] = start[b]; }
    for (o = 0; o < g->used; o += recsize((Rec *)(g->arena + o))) g->order[pos[bucketof((Rec *)(g->arena + o))]++] = o;
    for (b = 0; b < BUCKETS; b++) {
        u32 cur = g->tail[b];
        if (start[b] == start[b + 1]) continue;
        if (cur != NONE) { if (!pageio(g, cur, 0)) { g->err = GV3_IO; return; } }
        for (n = start[b]; n < start[b + 1]; n++) {
            Rec *r = (Rec *)(g->arena + g->order[n]); u32 sz = recsize(r);
            if (cur == NONE || sizeof(PageHdr) + h->used + sz > PAGE) {
                u32 np = g->ix.pages++;
                if (np / PAGES_PER_SHARD >= MAX_SHARDS) { g->err = GV3_CAPACITY; return; }
                if (cur == NONE) g->ix.head[b] = np;
                else {
                    h->next = np; h->sum = pagesum(g);
                    if (!pageio(g, cur, 1)) { g->err = GV3_IO; return; }
                }
                cur = g->tail[b] = np;
                memset(g->page, 0, PAGE);
                h->magic = MAGIC; h->next = NONE;
            }
            memcpy(g->page + sizeof(PageHdr) + h->used, r, sz);
            h->used += sz; h->count++;
        }
        h->sum = pagesum(g);
        if (!pageio(g, cur, 1)) { g->err = GV3_IO; return; }
    }
    g->used = 0;
}

static void emit(Ing *g, int kind, const char *s, u32 n, u32 line) {
    Rec r; u32 c = kind == K_DEF ? 0 : gv_len(g->ctx); u8 *d;
    if (n < 2 || n > SYMMAX) return;
    if (kind != K_DEF) {
        u64 k = (hash(s, n) ^ ((u64)g->scope << 40)) * 4 + kind; u32 i = (u32)(k >> 7) & (SEEN - 1), probes = 0;
        if (!k) k = 1;
        while (g->seen[i] && probes++ < 32) { if (g->seen[i] == k) return; i = (i + 1) & (SEEN - 1); }
        if (probes <= 32) { g->seen[i] = k; g->nseen++; }
    }
    r.kind = (u8)kind; r.slen = (u8)n; r.clen = (u8)c; r.pad = 0; r.line = line;
    r.file = g->fileid;
    if (g->used + recsize(&r) > ARENA) flush(g);
    d = g->arena + g->used;
    memcpy(d, &r, sizeof r); d += sizeof r;
    memcpy(d, s, n); d += n;
    memcpy(d, g->ctx, c);
    g->used += recsize(&r);
    g->ix.rels[kind]++;
}

static void setctx(Ing *g, const char *s, u32 n) {
    if (n > SYMMAX) n = 0;
    memcpy(g->ctx, s, n); g->ctx[n] = 0;
    if (g->nseen > SEEN / 2) { memset(g->seen, 0, sizeof g->seen); g->nseen = 0; }
    g->scope++;
}

/* ---- extraction ---- */
typedef struct { const char *s; u32 n; char next; char prev; } Tok;
#define TOKMAX 96
static Tok toks[TOKMAX];

static int is(const Tok *t, const char *w) {
    u32 i; for (i = 0; i < t->n; i++) if (!w[i] || w[i] != t->s[i]) return 0;
    return !w[i];
}
static int lc(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static int iis(const Tok *t, const char *w) {
    u32 i; for (i = 0; i < t->n; i++) if (!w[i] || w[i] != lc(t->s[i])) return 0;
    return !w[i];
}
static int inlist(const Tok *t, const char *const *l) { for (; *l; l++) if (is(t, *l)) return 1; return 0; }

static const char *const kw[] = { "if", "for", "while", "switch", "return", "sizeof", "catch", "else", "elif",
    "elseif", "foreach", "do", "case", "new", "delete", "throw", "defined", "decltype", "alignof", "static_assert",
    "noexcept", "alignas", "and", "or", "not", "in", "is", "with", "assert", "lambda", "yield", "await", "async",
    "def", "class", "function", "fn", "func", "import", "from", "try", "except", "finally", "match", "when",
    "using", "typedef", "operator", "template", "typename", "const", "static", "void", "int", "char", "bool",
    "auto", "float", "double", "long", "unsigned", "struct", "enum", "union", "namespace", "public", "private",
    "protected", "virtual", "inline", "extern", "constexpr", "override", "final", "true", "false", "nullptr",
    "NULL", "this", "self", "None", "True", "False", "print", "len", "range", "str", "super", "isinstance",
    "static_cast", "reinterpret_cast", "const_cast", "dynamic_cast", "param", "where", "let", "var", "mut", 0 };
static const char *const defty[] = { "class", "struct", "enum", "union", "interface", "trait", "namespace", 0 };
static const char *const deffn[] = { "def", "fn", "func", "function", "sub", 0 };

static const char *const stmt[] = { "if", "for", "while", "switch", "return", "else", "case", "do", "throw",
    "new", "delete", "typedef", "using", "goto", "co_return", "co_await", "await", "sizeof", 0 };
static const char *const quals[] = { "const", "override", "noexcept", "final", 0 };

static int distinctive(const Tok *t) {
    u32 i; if (t->n < 4) return 0;
    for (i = 1; i < t->n; i++) if (t->s[i] == '_' || (t->s[i] >= 'A' && t->s[i] <= 'Z')) return 1;
    return 0;
}

static int tokenize(Ing *g, char *s, char *last) {
    int n = 0; char prev = 0; *last = 0;
    while (*s && n < TOKMAX) {
        u8 c = (u8)*s;
        if (g->inblock) {
            if (c == '*' && s[1] == '/') { g->inblock = 0; s += 2; } else s++;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r') { s++; continue; }
        if (g->lang == L_C) {
            if (c == '/' && s[1] == '/') break;
            if (c == '/' && s[1] == '*') { g->inblock = 1; s += 2; continue; }
        } else if (g->lang == L_ASM) { if (c == ';') break; }
        else if (c == '#') break;
        if (c == '"' || (c == '\'' && g->lang != L_C) || (c == '\'' && g->lang == L_C && (s[1] == '\\' || (s[1] && s[2] == '\'')))) {
            s++;
            while (*s && *s != c) { if (*s == '\\' && s[1] && g->lang != L_ASM) s++; s++; }
            if (*s) s++;
            prev = *last = '"';
            continue;
        }
        if (c >= '0' && c <= '9') { while (gv_isid((u8)*s) || *s == '.') s++; prev = *last = '0'; continue; }
        if (gv_isid0(c)) {
            Tok *t = &toks[n++]; char *e;
            t->s = s; t->prev = prev;
            while (gv_isid((u8)*s) || (g->lang == L_PS && *s == '-' && gv_isid0((u8)s[1]))) s++;
            t->n = (u32)(s - t->s);
            e = s; while (*e == ' ' || *e == '\t') e++;
            t->next = *e;
            prev = *last = 'a';
            continue;
        }
        prev = *last = (char)c;
        s++;
    }
    return n;
}

static void def(Ing *g, Tok *t, u32 ln, int scope) {
    emit(g, K_DEF, t->s, t->n, ln);
    if (scope) setctx(g, t->s, t->n);
}

static void scanline(Ing *g, char *s, u32 ln) {
    char last; int n, i, skip = -1, indent = 0; char *p = s;
    while (*p == ' ' || *p == '\t') { indent++; p++; }
    n = tokenize(g, s, &last);
    if (!n) return;
    if (g->lang == L_ASM) {
        if (n >= 2 && (iis(&toks[1], "proc") || iis(&toks[1], "macro") || iis(&toks[1], "struct") || iis(&toks[1], "struc"))) { def(g, &toks[0], ln, 1); return; }
        if (n >= 2 && (iis(&toks[1], "equ") || toks[0].next == '=')) { def(g, &toks[0], ln, 0); skip = 0; }
        else if (n >= 2 && (iis(&toks[1], "endp") || iis(&toks[1], "endm") || iis(&toks[1], "ends"))) { setctx(g, "", 0); return; }
        else if (toks[0].next == ':' && !indent) { if (!g->ctx[0]) def(g, &toks[0], ln, 0); skip = 0; }
        else if (n >= 2 && (iis(&toks[0], "call") || iis(&toks[0], "invoke"))) { emit(g, K_CALL, toks[1].s, toks[1].n, ln); return; }
        else if (iis(&toks[0], "extern") || iis(&toks[0], "externdef") || iis(&toks[0], "extrn") || iis(&toks[0], "include")) {
            for (i = 1; i < n; i++) if (!iis(&toks[i], "proc") && !iis(&toks[i], "qword") && !iis(&toks[i], "dword") && !iis(&toks[i], "byte"))
                emit(g, K_REF, toks[i].s, toks[i].n, ln);
            return;
        } else if (iis(&toks[0], "public")) return;
        for (i = 1; i < n; i++) if (i != skip && distinctive(&toks[i])) emit(g, K_REF, toks[i].s, toks[i].n, ln);
        return;
    }
    if (g->lang == L_C && *p == '#') {
        if (is(&toks[0], "define") && n >= 2) { def(g, &toks[1], ln, 0); skip = 1; }
        else if (is(&toks[0], "include") || is(&toks[0], "pragma")) return;
        else skip = 0;
    } else {
        int f = (is(&toks[0], "async") || is(&toks[0], "export") || is(&toks[0], "pub") || is(&toks[0], "filter")) && n > 2 ? 1 : 0;
        if (g->lang != L_C && n > f + 1 && (inlist(&toks[f], deffn) || is(&toks[f], "filter"))) { def(g, &toks[f + 1], ln, 1); skip = f + 1; }
        else if (g->lang == L_C && n > f + 1 && (is(&toks[f], "function") || is(&toks[f], "fn") || is(&toks[f], "func"))) { def(g, &toks[f + 1], ln, 1); skip = f + 1; }
        else {
            for (i = 0; i + 1 < n && i < 4; i++) {
                if (inlist(&toks[i], defty)) {
                    int j = i + 1;
                    if ((is(&toks[j], "class") || is(&toks[j], "struct")) && j + 1 < n) j++;
                    if (g->lang != L_C || toks[j].next == '{' || toks[j].next == ':' || toks[j].next == 0 || toks[j].next == 'f') {
                        def(g, &toks[j], ln, 1); skip = j;
                    }
                    break;
                }
                if (toks[i].next == '(' || toks[i].next == '=') break;
            }
            /* C-style function definition: [qualifiers type] name(...) [{] */
            if (skip < 0 && g->lang == L_C && !inlist(&toks[0], stmt) &&
                (last == '{' || last == ')' || (last == 'a' && inlist(&toks[n - 1], quals)))) {
                const char *q = p; int eq = 0;
                while (*q && *q != '(') { if (*q == '=' || *q == ',' || *q == '?') eq = 1; q++; }
                for (i = 0; !eq && i < n; i++) if (toks[i].next == '(') {
                    if (i > 0 && !inlist(&toks[i], kw) && toks[i].prev != '.' && toks[i].prev != '>') { def(g, &toks[i], ln, 1); skip = i; }
                    break;
                }
            }
        }
    }
    for (i = 0; i < n; i++) {
        Tok *t = &toks[i];
        if (i == skip || inlist(t, kw) || inlist(t, deffn)) continue;
        if (t->next == '(' && g->lang == L_C && !indent && i > 0 && last == ';' && t->prev == 'a') emit(g, K_REF, t->s, t->n, ln);
        else if (t->next == '(' && g->lang != L_PS) emit(g, K_CALL, t->s, t->n, ln);
        else if (g->lang == L_PS) {
            u32 k; for (k = 0; k < t->n && t->s[k] != '-'; k++) {}
            if (k < t->n) emit(g, K_CALL, t->s, t->n, ln);
        } else if (distinctive(t)) emit(g, K_REF, t->s, t->n, ln);
    }
}

/* ---- traversal ---- */
static const struct { const char *ext; int lang; } exts[] = {
    { "c", L_C }, { "h", L_C }, { "cc", L_C }, { "cpp", L_C }, { "cxx", L_C }, { "hpp", L_C }, { "hh", L_C },
    { "hxx", L_C }, { "inl", L_C }, { "cu", L_C }, { "cuh", L_C }, { "cs", L_C }, { "java", L_C }, { "js", L_C },
    { "mjs", L_C }, { "ts", L_C }, { "tsx", L_C }, { "jsx", L_C }, { "rs", L_C }, { "go", L_C }, { "glsl", L_C },
    { "comp", L_C }, { "hlsl", L_C }, { "cl", L_C }, { "metal", L_C }, { "kt", L_C }, { "swift", L_C },
    { "asm", L_ASM }, { "inc", L_ASM }, { "s", L_ASM }, { "nasm", L_ASM }, { "masm", L_ASM },
    { "py", L_PY }, { "pyi", L_PY }, { "ps1", L_PS }, { "psm1", L_PS }, { "psd1", L_PS },
    { "sh", L_HASH }, { "rb", L_HASH }, { "cmake", L_HASH }, { 0, 0 } };

static void wlow(const wchar_t *w, char *o, u32 max) {
    u32 i; for (i = 0; i + 1 < max && w[i]; i++) o[i] = w[i] < 128 ? (char)lc(w[i]) : '?';
    o[i] = 0;
}
static int ends(const char *s, const char *x) { u32 a = gv_len(s), b = gv_len(x); return a >= b && gv_eq(s + a - b, x); }

static int langof(const wchar_t *w) {
    char n[264]; const char *e = 0; int i;
    wlow(w, n, sizeof n);
    if (gv_eq(n, "cmakelists.txt")) return L_HASH;
    for (i = 0; n[i]; i++) if (n[i] == '.') e = n + i + 1;
    if (!e) return L_NONE;
    for (i = 0; exts[i].ext; i++) if (gv_eq(e, exts[i].ext)) return exts[i].lang;
    return L_NONE;
}

static int setrel(Ing *g) {
    int n = WideCharToMultiByte(CP_UTF8, 0, g->path + g->rootlen, -1, g->rel, PATHMAX, 0, 0), i;
    if (n <= 0) return 0;
    g->rellen = n - 1;
    for (i = 0; i < n; i++) if (g->rel[i] == '\\') g->rel[i] = '/';
    return 1;
}

static void skipdir(Ing *g, int why) {
    g->skip[why]++;
    if (!g->stampOnly && g->listed < SHOW && setrel(g)) {
        g->listed++;
        gv_puts("SKIP "); gv_puts(skipname[why] + 8); gv_puts(" "); gv_puts(g->rel); gv_puts("\r\n");
    }
}

static void scanfile(Ing *g) {
    HANDLE h = CreateFileW(g->path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0,
                           OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, 0);
    DWORD got, i; u32 ll = 0, ln = 1; int first = 1, over = 0;
    if (h == INVALID_HANDLE_VALUE) { g->skip[S_IO]++; return; }
    if (!setrel(g)) { CloseHandle(h); g->skip[S_DEPTH]++; return; }
    setctx(g, "", 0); g->inblock = 0;
    while (!g->err) {
        if (!ReadFile(h, g->chunk, CHUNK, &got, 0)) { g->skip[S_IO]++; break; }
        if (first) {
            first = 0;
            for (i = 0; i < got && i < 8192; i++) if (!g->chunk[i]) break;
            if (i < got && i < 8192) { g->skip[S_BIN]++; CloseHandle(h); return; }
            g->ix.files++;
            addfile(g);
        }
        if (!got) break;
        g->bytes += got;
        for (i = 0; i < got; i++) {
            char c = g->chunk[i];
            if (c == '\n') {
                g->line[ll] = 0;
                if (over) g->longlines++;
                scanline(g, g->line, ln++);
                ll = 0; over = 0;
            } else if (ll < LINEMAX) g->line[ll++] = c ? c : ' ';
            else over = 1;
        }
    }
    if (ll) { g->line[ll] = 0; scanline(g, g->line, ln); }
    CloseHandle(h);
}

static int exists(Ing *g, const wchar_t *name) {
    u32 n = wlen(g->path); DWORD a;
    g->path[n] = '\\'; g->path[n + 1] = 0; wcat(g->path, name);
    a = GetFileAttributesW(g->path);
    g->path[n] = 0;
    return a != INVALID_FILE_ATTRIBUTES;
}

static int classify(Ing *g, const wchar_t *w) {
    static const char *const build[] = { "build", "builds", "out", "obj", "bin", "cmakefiles", "x64", "debug", "release",
        "dist", "target", ".vs", "__pycache__", "ipch", "_build", "cmake-build-debug", "cmake-build-release", 0 };
    static const char *const deps[] = { "node_modules", ".venv", "venv", "site-packages", ".cache", 0 };
    char n[264]; int i;
    wlow(w, n, sizeof n);
    if (gv_eq(n, ".git") || gv_eq(n, ".svn") || gv_eq(n, ".hg")) return S_GIT;
    for (i = 0; build[i]; i++) if (gv_eq(n, build[i])) return S_BUILD;
    if (gv_starts(n, "build-") || gv_starts(n, "build_") || gv_starts(n, "build.") || ends(n, ".dir") || ends(n, ".tlog") || ends(n, "_build") || ends(n, "-build")) return S_BUILD;
    for (i = 0; deps[i]; i++) if (gv_eq(n, deps[i])) return S_DEPS;
    if (gv_eq(n, "worktrees") || exists(g, L".git")) return S_TREE;
    if (exists(g, L"CMakeCache.txt")) return S_BUILD;
    if (CompareStringOrdinal(g->path, -1, g->iroot, -1, TRUE) == CSTR_EQUAL) return S_BUILD;
    return -1;
}

static int openlevel(Ing *g, int d) {
    Level *l = &g->lv[d];
    l->len = wlen(g->path);
    wcat(g->path, L"\\*");
    l->h = FindFirstFileExW(g->path, FindExInfoBasic, &l->fd, FindExSearchNameMatch, 0, FIND_FIRST_EX_LARGE_FETCH);
    g->path[l->len] = 0;
    return l->h != INVALID_HANDLE_VALUE;
}

/* Folds the name, size and time of each source file into one value. */
static void stampfile(Ing *g, const WIN32_FIND_DATAW *f) {
    u64 m[3];
    m[0] = (u64)f->ftLastWriteTime.dwHighDateTime << 32 | f->ftLastWriteTime.dwLowDateTime;
    m[1] = (u64)f->nFileSizeHigh << 32 | f->nFileSizeLow;
    m[2] = g->stamp;
    g->stamp = SkillHash(g->path + g->rootlen, wlen(g->path + g->rootlen) * 2) ^ (SkillHash(m, sizeof m) * 31);
    g->seenfiles++;
}

static void walk(Ing *g) {
    int d = 0;
    if (!openlevel(g, 0)) { g->err = GV3_IO; return; }
    while (d >= 0 && !g->err) {
        Level *l = &g->lv[d]; const wchar_t *w = l->fd.cFileName; DWORD a = l->fd.dwFileAttributes;
        if (!(w[0] == '.' && (!w[1] || (w[1] == '.' && !w[2])))) {
            g->path[l->len] = '\\'; g->path[l->len + 1] = 0; wcat(g->path, w);
            if (a & FILE_ATTRIBUTE_REPARSE_POINT) skipdir(g, S_LINK);
            else if (a & FILE_ATTRIBUTE_DIRECTORY) {
                int why = classify(g, w);
                if (why >= 0) skipdir(g, why);
                else if (d + 1 >= DEPTHMAX || wlen(g->path) >= WMAX - 300) skipdir(g, S_DEPTH);
                else if (openlevel(g, d + 1)) { d++; continue; }
                else g->skip[S_IO]++;
            } else if ((g->lang = langof(w)) != L_NONE) { stampfile(g, &l->fd); if (!g->stampOnly) scanfile(g); }
            else g->skip[S_OTHER]++;
        }
        while (d >= 0 && !FindNextFileW(g->lv[d].h, &g->lv[d].fd)) {
            FindClose(g->lv[d].h); g->path[g->lv[d].len] = 0; d--;
        }
    }
    for (; d >= 0; d--) FindClose(g->lv[d].h);
}

static int setup(Ing *g, const wchar_t *index) {
    DWORD n = GetFullPathNameW(index, WMAX - 300, g->iroot, 0);
    if (!n || n >= WMAX - 300) return 0;
    while (n > 3 && (g->iroot[n - 1] == '\\' || g->iroot[n - 1] == '/')) g->iroot[--n] = 0;
    wcat(g->ipath, g->iroot); g->ilen = n;
    g->shard = INVALID_HANDLE_VALUE;
    return 1;
}

static u64 peakmem(void) {
    PROCESS_MEMORY_COUNTERS m; m.cb = sizeof m;
    return K32GetProcessMemoryInfo(GetCurrentProcess(), &m, sizeof m) ? m.PeakPagefileUsage : 0;
}

int gv3_ingest(const wchar_t *root, const wchar_t *index) {
    Ing *g = (Ing *)gv_alloc(sizeof(Ing)); DWORD n, a; u32 i; int rc = GV3_OK; WIN32_FIND_DATAW fd; HANDLE h;
    if (!g) return gv_error(GV3_OOM, "out of memory");
    n = GetFullPathNameW(root, WMAX - 300, g->path, 0);
    if (!n || n >= WMAX - 300 || !setup(g, index)) { gv_free(g); return gv_error(GV3_ARGS, "invalid path"); }
    a = GetFileAttributesW(g->path);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) { gv_free(g); return gv_error(GV3_IO, "cannot open source directory"); }
    while (n > 3 && g->path[n - 1] == '\\') g->path[--n] = 0;
    if (CompareStringOrdinal(g->path, -1, g->iroot, -1, TRUE) == CSTR_EQUAL) { gv_free(g); return gv_error(GV3_ARGS, "index directory must differ from the source"); }
    if (g->path[n - 1] == '\\') g->path[--n] = 0;
    g->rootlen = n + 1;
    if (!CreateDirectoryW(g->iroot, 0) && GetLastError() != ERROR_ALREADY_EXISTS) { gv_free(g); return gv_error(GV3_IO, "cannot create index directory"); }
    /* Replace only files this ingester owns. */
    DeleteFileW(indexpath(g, L"\\stamp.gix"));
    DeleteFileW(indexpath(g, L"\\index.gix"));
    h = FindFirstFileW(indexpath(g, L"\\shard-????.gix"), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wlen(fd.cFileName) == 14) { g->ipath[g->ilen] = '\\'; g->ipath[g->ilen + 1] = 0; wcat(g->ipath, fd.cFileName); DeleteFileW(g->ipath); }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    g->writable = 1;
    g->ix.magic = MAGIC; g->ix.version = 1; g->ix.buckets = BUCKETS;
    for (i = 0; i < BUCKETS; i++) g->ix.head[i] = g->tail[i] = NONE;
    g->table = CreateFileW(indexpath(g, L"\\files.gix"), GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (g->table == INVALID_HANDLE_VALUE) g->err = GV3_IO;
    else { walk(g); flush(g); tflush(g); if (!CloseHandle(g->table)) g->err = GV3_IO; }
    if (g->shard != INVALID_HANDLE_VALUE) CloseHandle(g->shard);
    if (g->err) rc = gv_error(g->err, g->err == GV3_CAPACITY ? "index capacity exhausted" : "index write failed");
    else {
        g->ix.sum = SkillHash(&g->ix, sizeof(Index) - 8);
        if (!gv_write(indexpath(g, L"\\index.tmp"), &g->ix, sizeof(Index))) rc = gv_error(GV3_IO, "index write failed");
        else {
            static wchar_t tmp[WMAX + 64]; tmp[0] = 0; wcat(tmp, g->ipath);
            if (!MoveFileExW(tmp, indexpath(g, L"\\index.gix"), MOVEFILE_REPLACE_EXISTING)) rc = gv_error(GV3_IO, "index write failed");
        }
    }
    if (!rc) {
        /* The stamp describes the tree before it was read, so a concurrent edit
           makes the next refresh rebuild. */
        u64 st[3]; st[0] = g->stamp; st[1] = g->seenfiles; st[2] = g->ix.sum;
        gv_write(indexpath(g, L"\\stamp.gix"), st, sizeof st);
        gv_kv("INGEST_FILES", g->ix.files);
        gv_kv("INGEST_BYTES", g->bytes);
        gv_kv("INGEST_DEFINES", g->ix.rels[K_DEF]);
        gv_kv("INGEST_CALLS", g->ix.rels[K_CALL]);
        gv_kv("INGEST_REFERENCES", g->ix.rels[K_REF]);
        gv_kv("INGEST_SHARDS", (g->ix.pages + PAGES_PER_SHARD - 1) / PAGES_PER_SHARD);
        gv_kv("INGEST_PAGES", g->ix.pages);
        gv_kv("INGEST_TRUNCATED_LINES", g->longlines);
        for (i = 0; i < S_COUNT; i++) gv_kv(skipname[i], g->skip[i]);
        gv_kv("INGEST_BUFFER_BYTES", sizeof(Ing));
        gv_kv("INGEST_PEAK_BYTES", peakmem());
    }
    gv_free(g);
    return rc;
}

/* Rebuilds the index only when it is missing, damaged or older than the tree. */
int gv3_refresh(const wchar_t *root, const wchar_t *index) {
    Ing *g = (Ing *)gv_alloc(sizeof(Ing)); DWORD n, a; u32 len = 0, slen = 0; int fresh = 0; char *ix, *st;
    if (!g) return gv_error(GV3_OOM, "out of memory");
    n = GetFullPathNameW(root, WMAX - 300, g->path, 0);
    if (!n || n >= WMAX - 300 || !setup(g, index)) { gv_free(g); return gv_error(GV3_ARGS, "invalid path"); }
    a = GetFileAttributesW(g->path);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) { gv_free(g); return gv_error(GV3_IO, "cannot open source directory"); }
    while (n > 3 && g->path[n - 1] == '\\') g->path[--n] = 0;
    if (g->path[n - 1] == '\\') g->path[--n] = 0;
    g->rootlen = n + 1;
    ix = gv_read(indexpath(g, L"\\index.gix"), sizeof(Index), &len);
    st = gv_read(indexpath(g, L"\\stamp.gix"), 24, &slen);
    if (ix && st && len == sizeof(Index) && slen == 24) {
        u64 s[3];
        memcpy(&g->ix, ix, len); memcpy(s, st, 24);
        if (g->ix.magic == MAGIC && g->ix.sum == SkillHash(&g->ix, sizeof(Index) - 8) && s[2] == g->ix.sum) {
            g->stampOnly = 1;
            walk(g);
            fresh = !g->err && s[0] == g->stamp && s[1] == g->seenfiles;
        }
    }
    gv_free(ix); gv_free(st); gv_free(g);
    gv_kv("INDEX_REFRESHED", !fresh);
    return fresh ? GV3_OK : gv3_ingest(root, index);
}

static int same(const char *a, const char *b, u32 n) { while (n--) if (*a++ != *b++) return 0; return 1; }

static u32 put(char *d, u32 o, const char *s, u32 n) { memcpy(d + o, s, n); return o + n; }
static u32 puts_(char *d, u32 o, const char *s) { return put(d, o, s, gv_len(s)); }

int gv3_lookup(const wchar_t *index, const char *symbol, void *ctx) {
    static char facts[16384];
    Ing *g; u32 len = 0, slen = gv_len(symbol), pg, pages = 0, fo = 0, shown = 0; u64 cnt[4]; char *ix; int rc = GV3_OK, k;
    PageHdr *h;
    if (!slen || slen > SYMMAX) return gv_error(GV3_ARGS, "invalid symbol");
    g = (Ing *)gv_alloc(sizeof(Ing));
    if (!g) return gv_error(GV3_OOM, "out of memory");
    if (!setup(g, index)) { gv_free(g); return gv_error(GV3_ARGS, "invalid path"); }
    ix = gv_read(indexpath(g, L"\\index.gix"), sizeof(Index), &len);
    if (!ix) { gv_free(g); return gv_error(GV3_IO, "cannot read index"); }
    if (len == sizeof(Index)) memcpy(&g->ix, ix, len);
    gv_free(ix);
    if (len != sizeof(Index) || g->ix.magic != MAGIC || g->ix.version != 1 || g->ix.buckets != BUCKETS ||
        g->ix.sum != SkillHash(&g->ix, sizeof(Index) - 8)) { gv_free(g); return gv_error(GV3_CORRUPT, "corrupt index"); }
    g->table = CreateFileW(indexpath(g, L"\\files.gix"), GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (g->table == INVALID_HANDLE_VALUE) { gv_free(g); return gv_error(GV3_CORRUPT, "missing file table"); }
    h = (PageHdr *)g->page;
    gv_zero(cnt, sizeof cnt);
    /* Definitions first, then calls, then references. */
    for (k = K_DEF; k <= K_REF && !rc; k++) {
        pages = 0;
        for (pg = g->ix.head[hash(symbol, slen) % BUCKETS]; pg != NONE; pg = h->next) {
            u32 o = 0, c;
            if (pg >= g->ix.pages || ++pages > g->ix.pages || !pageio(g, pg, 0) || h->magic != MAGIC ||
                h->used > PAGE - sizeof(PageHdr) || h->sum != pagesum(g)) { rc = gv_error(GV3_CORRUPT, "corrupt index shard"); break; }
            for (c = 0; c < h->count; c++) {
                Rec r; const char *s;
                if (o + sizeof r > h->used) { rc = gv_error(GV3_CORRUPT, "corrupt index shard"); break; }
                memcpy(&r, g->page + sizeof(PageHdr) + o, sizeof r);
                if (o + recsize(&r) > h->used || r.kind < K_DEF || r.kind > K_REF || r.slen > SYMMAX || r.clen > SYMMAX) { rc = gv_error(GV3_CORRUPT, "corrupt index shard"); break; }
                s = (const char *)g->page + sizeof(PageHdr) + o + sizeof r;
                o += recsize(&r);
                if (r.kind != k || r.slen != slen || !same(s, symbol, slen)) continue;
                cnt[k]++;
                if (cnt[k] > SHOW) continue;
                if (!readfile(g, r.file)) { rc = gv_error(GV3_CORRUPT, "corrupt file table"); break; }
                shown++;
                gv_puts("REL "); gv_putn(g->rel, g->rellen); gv_puts(":"); gv_putu(r.line); gv_puts(" ");
                if (r.clen) { gv_putn(s + r.slen, r.clen); gv_puts(" "); }
                gv_puts(kindname[k]); gv_puts(" "); gv_puts(symbol); gv_puts("\r\n");
                if (cnt[k] <= 8 && fo < sizeof facts - 256) {
                    if (k == K_DEF) { fo = puts_(facts, fo, "A "); fo = puts_(facts, fo, symbol); fo = puts_(facts, fo, " is a symbol.\n"); }
                    else if (r.clen) { fo = put(facts, fo, s + r.slen, r.clen); fo = puts_(facts, fo, " "); fo = puts_(facts, fo, kindname[k]); fo = puts_(facts, fo, " "); fo = puts_(facts, fo, symbol); fo = puts_(facts, fo, ".\n"); }
                }
            }
            if (rc) break;
        }
    }
    if (g->shard != INVALID_HANDLE_VALUE) CloseHandle(g->shard);
    CloseHandle(g->table);
    gv_free(g);
    if (rc) return rc;
    gv_kv("LOOKUP_DEFINES", cnt[K_DEF]);
    gv_kv("LOOKUP_CALLS", cnt[K_CALL]);
    gv_kv("LOOKUP_REFERENCES", cnt[K_REF]);
    gv_kv("LOOKUP_PAGES_READ", pages);
    if (!shown) return gv_error(GV3_FAIL, "symbol not found");
    /* Carry the bounded answer into the knowledge graph. */
    if (ctx && fo) {
        static wchar_t dir[MAX_PATH + 1], tmp[MAX_PATH + 1]; int ok = 0;
        DWORD n = GetTempPathW(MAX_PATH, dir);
        if (n && n < MAX_PATH && GetTempFileNameW(dir, L"gv3", 0, tmp)) {
            gv_flush();
            ok = gv_write(tmp, facts, fo) && !Genesis_LearnText(ctx, tmp) && !Genesis_CompactCsr(ctx);
            DeleteFileW(tmp);
        }
        gv_kv("LOOKUP_GRAPH_LINKED", ok);
    }
    return GV3_OK;
}
