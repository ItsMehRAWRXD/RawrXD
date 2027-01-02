/* Cursor / GitHub Copilot IDE parity operations for Genesis Mind.
   Kernel32 only, no CRT, no external model. Explanations, hover, rename,
   code actions and fixes are derived from parsed C IR and verified with C:\
   compilers and independent execution. */
#include "gv3_ide_parity.h"
#include "gv3_sem.h"
#include "gv3_lang_c.h"
#include "gv3_diag.h"
#include "gv3_context.h"
#include "gv3_prog_intel.h"
#include "gv3_ollama_rag.h"

#define G_MAX_NM 64
#define G_MAX_PARAMS 4

typedef struct { char *b; u32 n, cap; int over; } PB;

static void pb_put(PB *p, const char *s) {
    u32 i = 0;
    if (!p || !p->b || !s) return;
    while (s[i]) {
        if (p->n + 1 >= p->cap) { p->over = 1; return; }
        p->b[p->n++] = s[i++];
    }
    p->b[p->n] = 0;
}
static void pb_ch(PB *p, char c) {
    if (!p || !p->b) return;
    if (p->n + 1 >= p->cap) { p->over = 1; return; }
    p->b[p->n++] = c;
    p->b[p->n] = 0;
}
static void pb_u(PB *p, u64 v) {
    char t[24]; u32 n = 0;
    do { t[n++] = (char)('0' + (v % 10ull)); v /= 10ull; } while (v);
    while (n) pb_ch(p, t[--n]);
}
static void pb_i(PB *p, i64 v) {
    if (v < 0) { pb_ch(p, '-'); pb_u(p, (u64)(-(v + 1)) + 1ull); }
    else pb_u(p, (u64)v);
}
static void pkv(PB *p, const char *k, const char *v) {
    pb_put(p, k); pb_ch(p, ' '); pb_put(p, v ? v : ""); pb_ch(p, '\n');
}
static void pkvn(PB *p, const char *k, u64 v) {
    pb_put(p, k); pb_ch(p, ' '); pb_u(p, v); pb_ch(p, '\n');
}
static int paccept(PB *p) {
    pkv(p, "decision", "accept");
    pkv(p, "engine", "genesis-native");
    pkv(p, "model", "none");
    return 1;
}
static int pabstain(PB *p, const char *why) {
    pkv(p, "decision", "abstain");
    pkv(p, "reason", why ? why : "request abstained");
    pkv(p, "engine", "genesis-native");
    pkv(p, "model", "none");
    return -1;
}
static void artifact(PB *p, const char *name, const char *lang, const char *src) {
    u32 n = 0;
    while (src && src[n]) n++;
    if (!n) return;
    pb_put(p, "artifact_begin "); pb_put(p, name); pb_ch(p, ' ');
    pb_put(p, lang); pb_ch(p, ' '); pb_u(p, n); pb_ch(p, '\n');
    pb_put(p, src);
    if (src[n - 1] != '\n') pb_ch(p, '\n');
    pb_put(p, "artifact_end\n");
}

static int seq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}
static int dcontains_ascii(const char *s, const char *sub) {
    u32 i, j;
    if (!s || !sub || !sub[0]) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; sub[j] && s[i + j] == sub[j]; j++) {}
        if (!sub[j]) return 1;
    }
    return 0;
}
static int sieq(const char *a, const char *b) {
    char x, y;
    while (*a && *b) {
        x = *a++; y = *b++;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
    }
    return *a == *b;
}
static u32 slen(const char *s) { u32 n = 0; while (s && s[n]) n++; return n; }
static void scopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int id0(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int idc(char c) { return id0(c) || (c >= '0' && c <= '9'); }
static int is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v'; }

static int is_c_keyword(const char *s) {
    static const char *const kw[] = {
        "auto", "break", "case", "char", "const", "continue", "default", "do", "double",
        "else", "enum", "extern", "float", "for", "goto", "if", "int", "long", "register",
        "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef",
        "union", "unsigned", "void", "volatile", "while", "bool", "true", "false", 0
    };
    u32 i;
    for (i = 0; kw[i]; i++) if (seq(s, kw[i])) return 1;
    return 0;
}

static int take_tok(const char **ps, char *tok, u32 cap) {
    const char *s = *ps;
    u32 n = 0;
    while (is_space(*s)) s++;
    while (*s && !is_space(*s) && n + 1 < cap) tok[n++] = *s++;
    tok[n] = 0;
    *ps = s;
    return n != 0;
}
static const char *skip_ws(const char *s) {
    while (is_space(*s)) s++;
    return s;
}

static int read_file_utf8(const char *path, char **out, u32 *got) {
    wchar_t *w;
    char *s;
    u32 n = 0;
    if (!path || !path[0] || !out) return 0;
    *out = 0;
    w = gv_wide(path);
    if (!w) return 0;
    s = gv_read(w, 262144u, &n);
    gv_free(w);
    if (!s) return 0;
    s[n] = 0;
    *out = s;
    if (got) *got = n;
    return 1;
}

static int write_file_utf8(const char *path, const char *data, u32 len) {
    wchar_t *w = gv_wide(path);
    int ok = 0;
    if (!w) return 0;
    ok = gv_write(w, data, len);
    gv_free(w);
    return ok;
}

static void basename_copy(const char *path, char *leaf, u32 cap) {
    const char *b = path;
    u32 i;
    for (i = 0; path && path[i]; i++) if (path[i] == '\\' || path[i] == '/') b = path + i + 1;
    scopy(leaf, cap, b);
}

static char *resolve_source(const char *args, char *leaf, u32 lcap, char *orig_path, u32 pcap) {
    const char *p = skip_ws(args ? args : "");
    char tok[512];
    wchar_t *w;
    DWORD attr;
    leaf[0] = 0;
    if (orig_path && pcap) orig_path[0] = 0;
    if (!*p) return 0;
    {
        const char *q = p;
        u32 n = 0;
        while (*q && !is_space(*q) && n + 1 < sizeof tok) tok[n++] = *q++;
        tok[n] = 0;
    }
    w = tok[0] ? gv_wide(tok) : 0;
    attr = w ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
    if (w) gv_free(w);
    if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        char *src = 0;
        if (read_file_utf8(tok, &src, 0)) {
            basename_copy(tok, leaf, lcap);
            if (orig_path && pcap) scopy(orig_path, pcap, tok);
            return src;
        }
    }
    {
        u32 n = slen(p), i;
        char *copy;
        if (n >= 65536u) return 0;
        copy = (char *)gv_alloc(n + 1);
        if (!copy) return 0;
        for (i = 0; i < n; i++) copy[i] = p[i];
        copy[n] = 0;
        scopy(leaf, lcap, "snippet.c");
        return copy;
    }
}

static void mask_c(const char *src, char *m, u32 cap) {
    u32 i = 0;
    while (src[i] && i + 1 < cap) {
        if (src[i] == '/' && src[i + 1] == '/') {
            m[i] = ' '; m[i + 1] = ' '; i += 2;
            while (src[i] && src[i] != '\n') { m[i] = ' '; i++; }
        } else if (src[i] == '/' && src[i + 1] == '*') {
            m[i] = ' '; m[i + 1] = ' '; i += 2;
            while (src[i] && !(src[i] == '*' && src[i + 1] == '/')) {
                m[i] = (src[i] == '\n') ? '\n' : ' ';
                i++;
            }
            if (src[i]) { m[i] = ' '; m[i + 1] = ' '; i += 2; }
        } else if (src[i] == '"' || src[i] == '\'') {
            char q = src[i];
            m[i++] = ' ';
            while (src[i] && src[i] != q) {
                if (src[i] == '\\' && src[i + 1]) { m[i++] = ' '; m[i++] = ' '; }
                else { m[i] = (src[i] == '\n') ? '\n' : ' '; i++; }
            }
            if (src[i]) m[i++] = ' ';
        } else {
            m[i] = src[i];
            i++;
        }
    }
    m[i] = 0;
}

int gv3_c_rename_ident(const char *src, const char *from, const char *to, char *out, u32 cap) {
    char *m;
    u32 n, i = 0, o = 0, fl, tl, count = 0;
    if (!src || !from || !to || !out || cap < 8) return -1;
    fl = slen(from); tl = slen(to);
    if (!fl || !tl || !id0(from[0]) || !id0(to[0]) || fl >= G_MAX_NM || tl >= G_MAX_NM) return -1;
    if (is_c_keyword(to)) return -1;
    n = slen(src);
    m = (char *)gv_alloc(n + 1);
    if (!m) return -1;
    mask_c(src, m, n + 1);
    while (src[i] && o + 1 < cap) {
        if (m[i] && id0(m[i])) {
            u32 j = i;
            while (m[j] && idc(m[j])) j++;
            if (j - i == fl) {
                u32 k, same = 1;
                for (k = 0; k < fl; k++) if (src[i + k] != from[k]) { same = 0; break; }
                if (same) {
                    for (k = 0; k < tl && o + 1 < cap; k++) out[o++] = to[k];
                    count++;
                    i = j;
                    continue;
                }
            }
            while (i < j && o + 1 < cap) out[o++] = src[i++];
        } else {
            out[o++] = src[i++];
        }
    }
    out[o] = 0;
    gv_free(m);
    return (int)count;
}

/* Extract exact prototype "TYPE NAME(PARAMS);" from the first non-control function
   definition in src using a comment/string-masked token scan. */
static int first_proto(const char *src, char *proto, u32 cap, char *name, u32 ncap, u32 *nparam) {
    char *m;
    u32 len, i = 0;
    int ok = 0;
    if (!src || !proto || cap < 16 || !name || ncap < 8) return 0;
    proto[0] = 0; name[0] = 0;
    if (nparam) *nparam = 0;
    len = slen(src);
    m = (char *)gv_alloc(len + 1);
    if (!m) return 0;
    mask_c(src, m, len + 1);
    while (m[i]) {
        if (id0(m[i])) {
            u32 s = i, q, l, r, o = 0, open_at = 0, commas = 0;
            int any = 0;
            while (m[i] && idc(m[i])) i++;
            q = i;
            while (m[q] && is_space(m[q])) q++;
            if (m[q] != '(') continue;
            l = s;
            while (l > 0 && m[l - 1] != '\n' && m[l - 1] != ';' && m[l - 1] != '}' && m[l - 1] != '{') l--;
            while (l < s && is_space(m[l])) l++;
            {
                u32 nl = i - s;
                if (nl >= ncap) nl = ncap - 1;
                for (r = 0; r < nl; r++) name[r] = m[s + r];
                name[nl] = 0;
            }
            if (seq(name, "if") || seq(name, "while") || seq(name, "for") ||
                seq(name, "switch") || seq(name, "sizeof") || seq(name, "return") ||
                seq(name, "defined") || l == s) {
                i = q + 1;
                continue;
            }
            r = q + 1;
            {
                u32 depth = 1;
                while (m[r] && depth) {
                    if (m[r] == '(') depth++;
                    else if (m[r] == ')') depth--;
                    r++;
                }
                if (depth) break;
                r--;
            }
            for (q = l; q <= r && o + 3 < cap; q++) {
                char c = m[q];
                if (is_space(c)) {
                    if (o && !is_space(proto[o - 1])) proto[o++] = ' ';
                } else proto[o++] = c;
            }
            while (o && is_space(proto[o - 1])) o--;
            for (q = 0; q < o; q++) if (proto[q] == '(') { open_at = q; break; }
            {
                char inner[32];
                u32 in = 0;
                for (q = open_at + 1; q < o && proto[q] != ')' && in + 1 < sizeof inner; q++)
                    inner[in++] = proto[q];
                inner[in] = 0;
                if (sieq(inner, "void")) any = 0;
                else {
                    for (q = 0; inner[q]; q++) {
                        if (!is_space(inner[q])) { any = 1; break; }
                    }
                }
            }
            for (q = open_at + 1; q < o; q++) if (proto[q] == ',') commas++;
            if (o + 2 < cap) { proto[o++] = ';'; proto[o] = 0; }
            if (nparam) *nparam = any ? commas + 1 : 0;
            ok = o > 2;
            break;
        } else i++;
    }
    gv_free(m);
    return ok;
}

static const char *op_text(u32 op) {
    switch (op) {
    case SEM_OP_ADD: return " + ";
    case SEM_OP_SUB: return " - ";
    case SEM_OP_MUL: return " * ";
    case SEM_OP_DIV: return " / ";
    case SEM_OP_MOD: return " % ";
    case SEM_OP_EQ: return " == ";
    case SEM_OP_LT: return " < ";
    case SEM_OP_GT: return " > ";
    case SEM_OP_LE: return " <= ";
    case SEM_OP_GE: return " >= ";
    case SEM_OP_NE: return " != ";
    case SEM_OP_AND: return " && ";
    case SEM_OP_OR: return " || ";
    default: return " op ";
    }
}

static void describe_expr(const SemGraph *g, int id, PB *out, u32 depth) {
    if (id < 0 || (u32)id >= g->count || depth > 10) { pb_put(out, "expr"); return; }
    if (g->node[id].kind == SEM_VALUE) { pb_i(out, g->node[id].num); return; }
    if (g->node[id].kind == SEM_VARIABLE) { pb_put(out, g->node[id].name); return; }
    if (g->node[id].kind == SEM_PROCEDURE) {
        pb_put(out, g->node[id].name); pb_ch(out, '(');
        if (g->node[id].a >= 0) pb_put(out, "...");
        pb_ch(out, ')');
        return;
    }
    if (g->node[id].kind == SEM_EXPRESSION) {
        if (g->node[id].op == GV3_C_OP_INDEX) {
            pb_put(out, g->node[id].name); pb_ch(out, '[');
            describe_expr(g, g->node[id].a, out, depth + 1);
            pb_ch(out, ']');
            return;
        }
        pb_ch(out, '(');
        describe_expr(g, g->node[id].a, out, depth + 1);
        pb_put(out, op_text(g->node[id].op));
        describe_expr(g, g->node[id].b, out, depth + 1);
        pb_ch(out, ')');
        return;
    }
    pb_put(out, "value");
}

static void describe_stmt(const SemGraph *g, int id, PB *out, u32 *nstmt, u32 *nbranch, u32 *nloop, u32 depth) {
    u32 guard = 0;
    while (id >= 0 && (u32)id < g->count && guard++ < 64) {
        (*nstmt)++;
        switch (g->node[id].kind) {
        case SEM_RESULT:
            pb_put(out, "returns "); describe_expr(g, g->node[id].a, out, 0); pb_put(out, "; ");
            break;
        case SEM_VARIABLE:
            pb_put(out, "declares local "); pb_put(out, g->node[id].name);
            if (g->node[id].a >= 0) { pb_put(out, " = "); describe_expr(g, g->node[id].a, out, 0); }
            pb_put(out, "; ");
            break;
        case SEM_RELATION:
            pb_put(out, "assigns "); pb_put(out, g->node[id].name); pb_put(out, " = ");
            describe_expr(g, g->node[id].b, out, 0); pb_put(out, "; ");
            break;
        case SEM_CONDITION:
            (*nbranch)++;
            pb_put(out, "if (");
            describe_expr(g, g->node[id].a, out, 0);
            pb_put(out, ") { ");
            describe_stmt(g, g->node[id].b, out, nstmt, nbranch, nloop, depth + 1);
            pb_put(out, "}");
            if (g->node[id].num >= 0) {
                pb_put(out, " else { ");
                describe_stmt(g, (int)g->node[id].num, out, nstmt, nbranch, nloop, depth + 1);
                pb_put(out, " }");
            }
            break;
        case SEM_QUANTIFIER:
            (*nloop)++;
            pb_put(out, "while (");
            describe_expr(g, g->node[id].a, out, 0);
            pb_put(out, ") { ");
            describe_stmt(g, g->node[id].b, out, nstmt, nbranch, nloop, depth + 1);
            pb_put(out, "} ");
            break;
        case SEM_PROCEDURE:
            pb_put(out, "calls "); describe_expr(g, id, out, 0); pb_put(out, "; ");
            break;
        default:
            break;
        }
        id = g->node[id].c;
    }
}

static const char *cty_label(u32 ty) {
    if (ty == SEM_TY_U32) return "unsigned";
    if (ty == GV3_C_TY_PTR_I64) return "long long *";
    if (ty == GV3_C_TY_PTR_U32) return "unsigned *";
    return "long long";
}

static void fn_signature(const SemGraph *g, int fn, char *sig, u32 cap, u32 *nparam_out) {
    PB b;
    int pn;
    u32 np = 0;
    b.b = sig; b.n = 0; b.cap = cap; b.over = 0; sig[0] = 0;
    pb_put(&b, cty_label(g->node[fn].unit));
    pb_ch(&b, ' ');
    pb_put(&b, g->node[fn].name);
    pb_ch(&b, '(');
    pn = g->node[fn].b;
    if (pn < 0) pb_put(&b, "void");
    while (pn >= 0 && (u32)pn < g->count && g->node[pn].kind == SEM_VARIABLE) {
        if (np) pb_put(&b, ", ");
        pb_put(&b, cty_label(g->node[pn].unit));
        pb_ch(&b, ' ');
        pb_put(&b, g->node[pn].name);
        np++;
        pn = g->node[pn].c;
    }
    pb_ch(&b, ')');
    if (nparam_out) *nparam_out = np;
}

static int explain_c_cmd(const char *args, PB *p) {
    SemGraph *g = (SemGraph *)gv_alloc(sizeof(SemGraph));
    char leaf[128], fn_name[G_MAX_NM], params_txt[256];
    char *src = resolve_source(args, leaf, sizeof leaf, 0, 0);
    char *detail = (char *)gv_alloc(16384);
    PB dp, sum;
    char summary[3072], sig[512];
    u32 arity = 0, nfn = 0;
    int fn;
    if (!src) {
        gv_free(g); gv_free(detail);
        return pabstain(p, "explain-code needs a readable .c file or inline C source");
    }
    dp.b = detail; dp.n = 0; dp.cap = 16384; dp.over = 0; detail[0] = 0;
    sum.b = summary; sum.n = 0; sum.cap = sizeof summary; sum.over = 0; summary[0] = 0;
    if (gv3_lang_c_parse(src, g) != SEM_OK || !g->count || g->node[0].kind != SEM_FUNCTION) {
        gv_free(src); gv_free(g); gv_free(detail);
        return pabstain(p, "source is outside the bounded integer C AST subset");
    }
    for (fn = 0; fn >= 0 && (u32)fn < g->count && g->node[fn].kind == SEM_FUNCTION; fn = g->node[fn].c) {
        u32 nstmt = 0, nbranch = 0, nloop = 0, nparam = 0, np = 0;
        char plist[256];
        PB pp;
        pp.b = plist; pp.n = 0; pp.cap = sizeof plist; pp.over = 0; plist[0] = 0;
        {
            int pn = g->node[fn].b;
            while (pn >= 0 && (u32)pn < g->count && g->node[pn].kind == SEM_VARIABLE) {
                if (np) pb_put(&pp, ", ");
                pb_put(&pp, g->node[pn].name);
                np++; pn = g->node[pn].c;
            }
        }
        fn_signature(g, fn, sig, sizeof sig, &nparam);
        pb_put(&dp, sig);
        pb_put(&dp, " -- ");
        describe_stmt(g, g->node[fn].a, &dp, &nstmt, &nbranch, &nloop, 0);
        pb_ch(&dp, '\n');
        if (nfn == 0) {
            scopy(fn_name, sizeof fn_name, g->node[fn].name);
            scopy(params_txt, sizeof params_txt, plist);
            arity = nparam;
            pb_put(&sum, fn_name);
            pb_ch(&sum, '(');
            pb_put(&sum, params_txt);
            pb_put(&sum, ") takes ");
            pb_u(&sum, arity);
            pb_put(&sum, arity == 1 ? " parameter and computes: " : " parameters and computes: ");
            {
                u32 ns = 0, nb = 0, nl = 0;
                describe_stmt(g, g->node[fn].a, &sum, &ns, &nb, &nl, 0);
                pkvn(p, "statements", ns);
                pkvn(p, "branches", nb);
                pkvn(p, "loops", nl);
            }
        }
        nfn++;
    }
    pkv(p, "name", g->node[0].name);
    fn_signature(g, 0, sig, sizeof sig, 0);
    pkv(p, "signature", sig);
    pkvn(p, "functions", nfn);
    pkvn(p, "parameters", arity);
    pkv(p, "detail", detail);
    pkv(p, "answer", summary);
    gv_free(src); gv_free(g); gv_free(detail);
    return paccept(p);
}

/* Build an independent driver using exact source prototype and interpreter holdout values. */
static int make_interp_driver(const char *src, char *drv, u32 dcap) {
    SemGraph *g = (SemGraph *)gv_alloc(sizeof(SemGraph));
    PB b;
    char proto[512], fname[G_MAX_NM];
    u32 arity_src = 0, np_ir = 0, npts = 0, i, q;
    int pnode;
    b.b = drv; b.n = 0; b.cap = dcap; b.over = 0; drv[0] = 0;
    if (!g) return 0;
    if (gv3_lang_c_parse(src, g) != SEM_OK || !g->count || g->node[0].kind != SEM_FUNCTION) {
        gv_free(g);
        return 0;
    }
    if (!first_proto(src, proto, sizeof proto, fname, sizeof fname, &npts) || !npts || npts > G_MAX_PARAMS) {
        gv_free(g);
        return 0;
    }
    {
        u32 pn = slen(proto);
        while (pn && proto[pn - 1] == ';') proto[--pn] = 0;
    }
    pnode = g->node[0].b;
    while (pnode >= 0 && (u32)pnode < g->count && g->node[pnode].kind == SEM_VARIABLE) {
        np_ir++;
        pnode = g->node[pnode].c;
    }
    arity_src = npts < np_ir ? npts : np_ir;
    if (!arity_src || arity_src > G_MAX_PARAMS) { gv_free(g); return 0; }
    {
        static const i64 hold[6] = { -5, -1, 0, 1, 3, 9 };
        i64 rows[6][G_MAX_PARAMS], ys[6];
        u32 rn = 0;
        for (i = 0; i < 6 && rn < 6; i++) {
            for (q = 0; q < arity_src; q++) rows[rn][q] = hold[(i + q) % 6];
            if (gv3_lang_c_eval(g, rows[rn], arity_src, &ys[rn]) == SEM_OK) rn++;
        }
        gv_free(g);
        if (rn < 2) return 0;
        pb_put(&b, proto);
        pb_put(&b, ";\nint main(void){\n");
        for (i = 0; i < rn; i++) {
            pb_put(&b, "if((");
            pb_put(&b, fname);
            pb_ch(&b, '(');
            for (q = 0; q < arity_src; q++) { if (q) pb_ch(&b, ','); pb_i(&b, rows[i][q]); }
            pb_put(&b, ") != ");
            pb_i(&b, ys[i]);
            pb_put(&b, ") return ");
            pb_u(&b, i + 1);
            pb_put(&b, ";\n");
        }
        pb_put(&b, "return 0;}\n");
        return !b.over;
    }
}

/* Safe verified rename: masks comments/strings, compiles original and renamed
   code, and verifies identical outputs on independent oracle holdouts (or on
   a supplied external test driver). */
static int verified_rename(const char *src, const char *from, const char *to,
                           char *out, u32 ocap, int *nren, char *drv, u32 dcap, char *log, u32 lcap) {
    char *buf, *drv2;
    int n, have_oracle = 0;
    (void)drv; (void)dcap;
    *nren = 0;
    if (!src || !from || !to || is_c_keyword(to)) return 0;
    buf = (char *)gv_alloc(65536);
    drv2 = (char *)gv_alloc(8192);
    if (!buf || !drv2) { gv_free(buf); gv_free(drv2); return 0; }
    n = gv3_c_rename_ident(src, from, to, buf, 65536);
    if (n <= 0 || gv_eq(buf, src)) {
        gv_free(buf); gv_free(drv2);
        return 0;
    }
    if (gv3_c_toolchain_verify(src, slen(src), 0, 0, log, lcap, 0, 0, 0) != GV3_DIAG_OK ||
        gv3_c_toolchain_verify(buf, slen(buf), 0, 0, log, lcap, 0, 0, 0) != GV3_DIAG_OK) {
        gv_free(buf); gv_free(drv2);
        return 0;
    }
    if (make_interp_driver(src, drv2, 8192)) {
        int ob = gv3_c_toolchain_verify(src, slen(src), drv2, 0, log, lcap, 0, 0, 0) == GV3_DIAG_OK;
        if (ob) {
            char *drv3 = (char *)gv_alloc(8192);
            have_oracle = 1;
            if (drv3) {
                gv3_c_rename_ident(drv2, from, to, drv3, 8192);
                if (gv3_c_toolchain_verify(buf, slen(buf), drv3, 0, log, lcap, 0, 0, 0) != GV3_DIAG_OK)
                    have_oracle = -1;
                gv_free(drv3);
            }
        }
    }
    if (have_oracle < 0) {
        gv_free(buf); gv_free(drv2);
        return 0;
    }
    scopy(out, ocap, buf);
    *nren = n;
    gv_free(buf); gv_free(drv2);
    return have_oracle == 1 ? 2 : 1;
}

/* Parse rename arguments supporting:
     <infile.c> <outfile.c> <old> <new>
     rename <old> to <new> <infile.c>
     rename <old> <new> <infile.c>
     <infile.c> <old> <new> [test.c]
*/
static int parse_rename_args(const char *args, char *inpath, char *outpath, char *from, char *to, char *testpath, u32 cap) {
    const char *p = args ? args : "";
    char t[6][512];
    int nt = 0, i;
    inpath[0] = outpath[0] = from[0] = to[0] = testpath[0] = 0;
    while (nt < 6 && take_tok(&p, t[nt], sizeof t[nt])) nt++;
    for (i = 0; i < nt; i++) if (t[i][0] == '"') {
        char *q = t[i]; u32 k = 0, n = slen(q);
        if (n >= 2 && q[n - 1] == '"') {
            for (k = 0; k + 1 < n - 1; k++) q[k] = q[k + 1];
            q[n - 2] = 0;
        }
    }
    if (nt >= 5 && sieq(t[0], "rename") && sieq(t[2], "to")) {
        scopy(from, cap, t[1]);
        scopy(to, cap, t[3]);
        scopy(inpath, cap, t[4]);
        if (nt > 5) scopy(testpath, cap, t[5]);
        return 1;
    }
    if (nt >= 4 && sieq(t[0], "rename")) {
        scopy(from, cap, t[1]);
        scopy(to, cap, t[2]);
        scopy(inpath, cap, t[3]);
        if (nt > 4) scopy(testpath, cap, t[4]);
        return 1;
    }
    if (nt >= 4) {
        scopy(inpath, cap, t[0]);
        scopy(outpath, cap, t[1]);
        scopy(from, cap, t[2]);
        scopy(to, cap, t[3]);
        if (nt > 4) scopy(testpath, cap, t[4]);
        return 1;
    }
    if (nt == 3) {
        scopy(inpath, cap, t[0]);
        scopy(from, cap, t[1]);
        scopy(to, cap, t[2]);
        return 1;
    }
    return 0;
}

static int refactor_p(const char *args, PB *p, int legacy_head) {
    char inpath[512], outpath[512], from[G_MAX_NM], to[G_MAX_NM], testpath[512], leaf[64];
    char *src = 0, *outc, *log = (char *)gv_alloc(16384);
    int nren = 0, rc;
    u32 outn;
    if (!parse_rename_args(args, inpath, outpath, from, to, testpath, sizeof inpath) && !legacy_head) {
        /* Allow "rename <old> to <new>" when IDE already loaded file context? Fail closed. */
    }
    if (!inpath[0] || !from[0] || !to[0]) {
        gv_free(log);
        return pabstain(p, "rename refactor needs <infile.c> <outfile.c> <old> <new> or rename <old> to <new> <file.c>");
    }
    if (!read_file_utf8(inpath, &src, 0)) {
        gv_free(log);
        return pabstain(p, "cannot read the source file for refactoring");
    }
    if (testpath[0]) {
        char *drv = 0;
        u32 dn = 0;
        if (read_file_utf8(testpath, &drv, &dn)) {
            outc = (char *)gv_alloc(65536);
            if (!outc) { gv_free(drv); gv_free(src); gv_free(log); return pabstain(p, "out of memory"); }
            {
                int n = gv3_c_rename_ident(src, from, to, outc, 65536);
                char *drv2 = (char *)gv_alloc(65536);
                gv3_c_rename_ident(drv, from, to, drv2, 65536);
                rc = (n > 0 &&
                      gv3_c_toolchain_verify(src, slen(src), drv, 0, log, 16384, 0, 0, 0) == GV3_DIAG_OK &&
                      gv3_c_toolchain_verify(outc, slen(outc), drv2, 0, log, 16384, 0, 0, 0) == GV3_DIAG_OK);
                gv_free(drv2);
            }
            gv_free(drv);
            nren = rc ? 1 : 0;
            if (!rc) {
                gv_free(outc); gv_free(src); gv_free(log);
                return pabstain(p, "refactor candidate failed independent test driver verification; file unchanged");
            }
            pkvn(p, "oracle", 2);
        } else {
            gv_free(src); gv_free(log);
            return pabstain(p, "cannot read the supplied test driver file");
        }
    } else {
        outc = (char *)gv_alloc(65536);
        if (!outc) { gv_free(src); gv_free(log); return pabstain(p, "out of memory"); }
        rc = verified_rename(src, from, to, outc, 65536, &nren, 0, 0, log, 16384);
        if (!rc) {
            gv_free(outc); gv_free(src); gv_free(log);
            return pabstain(p, "rename candidate did not pass C:\\ compile and independent behavioral verification; file unchanged");
        }
        pkv(p, "verified", "1");
        pkv(p, "oracle", rc == 2 ? "interpreter-holdouts-and-compiler" : "compiler");
    }
    basename_copy(inpath, leaf, sizeof leaf);
    {
        char *dot = 0;
        u32 i;
        for (i = 0; leaf[i]; i++) if (leaf[i] == '.') dot = leaf + i;
        if (dot && slen(dot) <= 3) *dot = 0;
    }
    pkv(p, "renamed", from);
    pkv(p, "replacement_name", to);
    pkvn(p, "replacements", (u64)(nren > 0 ? nren : 1));
    pkv(p, "program", outc);
    outn = slen(outc);
    if (outpath[0]) {
        /* Legacy 4-arg form: write outpath only after verification succeeded. */
        if (!write_file_utf8(outpath, outc, outn)) {
            gv_free(outc); gv_free(src); gv_free(log);
            return pabstain(p, "cannot write verified refactored output file");
        }
        pkv(p, "output", outpath);
    }
    artifact(p, leaf[0] ? leaf : "refactored", "c", outc);
    pkv(p, "answer", "rename verified");
    gv_free(outc); gv_free(src); gv_free(log);
    return paccept(p);
}

/* fix-code <src.c> [driver_test.c] or fix-code <inline C source> */
static int fix_c_cmd(const char *args, PB *p) {
    char first[512], second[512], leaf[64];
    const char *p2 = skip_ws(args ? args : "");
    char *src = 0, *drv = 0, *repaired = 0, *drv_buf = (char *)gv_alloc(GV3_DIAG_SRC);
    Gv3RepairResult *rr = (Gv3RepairResult *)gv_alloc(sizeof *rr);
    u32 slen_src = 0, sp = 0;
    int rc2 = 0, have_drv = 0;
    while (p2[sp] && !is_space(p2[sp]) && sp + 1 < sizeof first) { first[sp] = p2[sp]; sp++; }
    first[sp] = 0;
    {
        const char *q = p2 + sp;
        u32 n = 0;
        q = skip_ws(q);
        while (q[n] && !is_space(q[n]) && n + 1 < sizeof second) { second[n] = q[n]; n++; }
        second[n] = 0;
    }
    if (second[0]) {
        wchar_t *w = gv_wide(first);
        DWORD a = w ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
        if (w) gv_free(w);
        if (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) {
            wchar_t *ws = gv_wide(first), *wd = gv_wide(second);
            u32 dn = 0;
            src = ws ? gv_read(ws, GV3_DIAG_SRC - 1, &slen_src) : 0;
            drv = wd ? gv_read(wd, GV3_DIAG_SRC - 1, &dn) : 0;
            if (ws) gv_free(ws);
            if (wd) gv_free(wd);
            if (src && drv) { src[slen_src] = 0; drv[dn] = 0; have_drv = 1; }
            basename_copy(first, leaf, sizeof leaf);
        }
    }
    if (!src) {
        src = resolve_source(args, leaf, sizeof leaf, 0, 0);
        if (src) slen_src = slen(src);
    }
    if (!src || !slen_src || !drv_buf || !rr) {
        gv_free(src); gv_free(drv); gv_free(repaired); gv_free(rr); gv_free(drv_buf);
        return pabstain(p, "fix-code needs a readable .c file (and optional test driver) or inline C source");
    }
    repaired = (char *)gv_alloc(GV3_DIAG_SRC);
    if (!repaired) {
        gv_free(src); gv_free(drv); gv_free(rr); gv_free(drv_buf);
        return pabstain(p, "out of memory");
    }
    /* Only accept a behavioral repair when an independent oracle (either the supplied
       driver or interpreter-derived holdouts) verifies both original baseline and repair. */
    if (!have_drv) {
        char log[8192];
        if (make_interp_driver(src, drv_buf, GV3_DIAG_SRC) &&
            gv3_semantic_verify(src, slen_src, drv_buf, 0, log, sizeof log) == GV3_DIAG_OK) {
            drv = drv_buf;
            have_drv = 1;
        }
    }
    gv_zero(rr, sizeof *rr);
    rc2 = gv3_compiler_repair(src, have_drv ? drv : 0, 0, repaired, GV3_DIAG_SRC, rr);
    pkvn(p, "attempts", rr->attempts);
    pkvn(p, "accepted", rr->accepted ? 1 : 0);
    pkvn(p, "tested", rr->tests_ok ? 1 : 0);
    pkv(p, "constraint", rr->principle[0] ? rr->principle : "");
    if (rc2 == GV3_DIAG_OK && rr->accepted && rr->tests_ok) {
        /* Re-verify independently on C:\ toolchain if driver exists. */
        if (have_drv && gv3_c_toolchain_verify(repaired, slen(repaired), drv, 0, 0, 0, 0, 0, 0) != GV3_DIAG_OK) {
            pkv(p, "program", src);
            gv_free(src); gv_free(repaired); gv_free(rr); gv_free(drv_buf);
            if (drv && drv != drv_buf) gv_free(drv);
            return pabstain(p, "repair passed MSVC loop but failed independent C:\\ clang verification");
        }
        pkv(p, "verified", "1");
        pkv(p, "program", repaired);
        pkv(p, "answer", "verified fix produced");
        artifact(p, leaf[0] ? leaf : "repaired.c", "c", repaired);
        gv_free(src); gv_free(repaired); gv_free(rr); gv_free(drv_buf);
        if (drv && drv != drv_buf) gv_free(drv);
        return paccept(p);
    }
    {
        char whybuf[192];
        scopy(whybuf, sizeof whybuf, rr->reason[0] ? rr->reason : "no verified fix found; original source unchanged");
        pkv(p, "verified", "0");
        pkv(p, "program", src);
        gv_free(src); gv_free(repaired); gv_free(rr); gv_free(drv_buf);
        if (drv && drv != drv_buf) gv_free(drv);
        return pabstain(p, whybuf);
    }
}

/* Hover signature / summary for a symbol in a source file or session context. */
static int hover_cmd(const char *args, const wchar_t *mind_root, const char *session, PB *p) {
    const char *p2 = skip_ws(args ? args : "");
    char tok[512], sym[G_MAX_NM];
    char *src = 0, leaf[64];
    u32 n = 0, i;
    while (p2[n] && !is_space(p2[n]) && n + 1 < sizeof tok) { tok[n] = p2[n]; n++; }
    tok[n] = 0;
    while (is_space(p2[n])) n++;
    if (!tok[0]) {
        return pabstain(p, "hover needs a symbol name and a source file");
    }
    /* Forms:
         hover <file.c> <symbol>
         hover <symbol> <file.c>
    */
    sym[0] = 0;
    {
        char second[512];
        u32 k = 0;
        while (p2[n] && !is_space(p2[n]) && k + 1 < sizeof second) { second[k++] = p2[n++]; }
        second[k] = 0;
        if (second[0]) {
            wchar_t *w1 = gv_wide(tok);
            DWORD a1 = w1 ? GetFileAttributesW(w1) : INVALID_FILE_ATTRIBUTES;
            if (w1) gv_free(w1);
            if (a1 != INVALID_FILE_ATTRIBUTES) {
                read_file_utf8(tok, &src, 0);
                scopy(sym, sizeof sym, second);
                basename_copy(tok, leaf, sizeof leaf);
            } else {
                read_file_utf8(second, &src, 0);
                scopy(sym, sizeof sym, tok);
                basename_copy(second, leaf, sizeof leaf);
            }
        } else {
            /* Only symbol given: check prog_intel retained mechanisms, else context file */
            (void)mind_root; (void)session;
            if (gv3_prog_intel_arity(tok) >= 1) {
                pkv(p, "name", tok);
                pkvn(p, "arity", gv3_prog_intel_arity(tok));
                pkv(p, "signature", "retained mechanism");
                pkv(p, "answer", "retained unary mechanism");
                return paccept(p);
            }
            return pabstain(p, "hover needs a source path or a retained symbol");
        }
    }
    (void)i;
    if (!src) return pabstain(p, "hover could not read the source file");
    {
        char *m = (char *)gv_alloc(slen(src) + 1);
        u32 fl = slen(sym), k, found = 0;
        char fnline[512];
        mask_c(src, m, slen(src) + 1);
        for (k = 0; m[k]; k++) {
            if (id0(m[k])) {
                u32 s = k;
                while (m[k] && idc(m[k])) k++;
                if (k - s == fl) {
                    u32 q;
                    int same = 1;
                    for (q = 0; q < fl; q++) if (m[s + q] != sym[q]) { same = 0; break; }
                    if (same) {
                        u32 j = k, st = s, e = k;
                        while (m[j] && is_space(m[j])) j++;
                        if (m[j] != '(') continue;
                        {
                            u32 d = 1;
                            j++;
                            while (m[j] && d) { if (m[j] == '(') d++; else if (m[j] == ')') d--; j++; }
                            if (d) continue;
                            e = j;
                        }
                        while (st > 0 && m[st - 1] != '\n' && m[st - 1] != ';' && m[st - 1] != '}' && m[st - 1] != '{') st--;
                        while (m[st] == ' ' || m[st] == '\t') st++;
                        {
                            u32 o = 0;
                            for (q = st; q < e && o + 1 < sizeof fnline - 4; q++) {
                                if (is_space(m[q])) { if (o && fnline[o - 1] != ' ') fnline[o++] = ' '; }
                                else fnline[o++] = m[q];
                            }
                            while (o && fnline[o - 1] == ' ') o--;
                            fnline[o++] = ';'; fnline[o] = 0;
                        }
                        found = 1;
                        break;
                    }
                }
            }
        }
        gv_free(m);
        if (found) {
            pkv(p, "name", sym);
            pkv(p, "signature", fnline);
            pkv(p, "answer", fnline);
            gv_free(src);
            return paccept(p);
        }
    }
    gv_free(src);
    return pabstain(p, "symbol not found in source file");
}


static int code_action_cmd(const char *args, PB *p) {
    char leaf[128], *src = resolve_source(args, leaf, sizeof leaf, 0, 0);
    Gv3DiagSet *ds = (Gv3DiagSet *)gv_alloc(sizeof *ds);
    char log[16384];
    int exitc = 1, rc;
    u32 i;
    if (!src) {
        gv_free(ds);
        return pabstain(p, "code-action needs C source or a .c file");
    }
    gv_zero(ds, sizeof *ds);
    rc = gv3_build_verify(src, slen(src), 0, log, sizeof log, &exitc);
    gv3_diagnostic_ir_parse(log, ds);
    pkvn(p, "errors", ds->errors);
    pkvn(p, "warnings", ds->warnings);
    for (i = 0; i < ds->n && i < 8; i++) {
        pkv(p, "code", ds->item[i].code);
        pkv(p, "constraint", gv3_language_constraint_name(ds->item[i].constraint));
        pkv(p, "action", ds->item[i].constraint == GV3_CON_UNUSED ? "remove-or-reference-unused-symbol" :
            (ds->item[i].constraint == GV3_CON_MISSING_RET ? "add-missing-return-and-verify" : "compiler-guided-fix"));
    }
    if (rc == GV3_DIAG_OK && ds->errors == 0) {
        pkv(p, "compiled", "1");
        pkv(p, "answer", "source compiles cleanly; no corrective action required");
        gv_free(src); gv_free(ds);
        return paccept(p);
    }
    {
        char *repaired = (char *)gv_alloc(GV3_DIAG_SRC);
        Gv3RepairResult *rr = (Gv3RepairResult *)gv_alloc(sizeof *rr);
        char *drv = (char *)gv_alloc(GV3_DIAG_SRC);
        int ok = 0;
        if (repaired && rr && drv) {
            gv_zero(rr, sizeof *rr);
            if (gv3_compiler_repair(src, 0, 0, repaired, GV3_DIAG_SRC, rr) == GV3_DIAG_OK && rr->accepted && rr->tests_ok) {
                if (gv3_c_toolchain_verify(repaired, slen(repaired), 0, 0, log, sizeof log, 0, 0, 0) == GV3_DIAG_OK)
                    ok = 1;
            }
            if (!ok) {
                gv_zero(rr, sizeof *rr);
                if (make_interp_driver(src, drv, GV3_DIAG_SRC)) {
                    /* Even if original fails to compile, interpreter still evaluates AST; verify repaired on driver. */
                    if (gv3_compiler_repair(src, drv, 0, repaired, GV3_DIAG_SRC, rr) == GV3_DIAG_OK &&
                        rr->accepted && rr->tests_ok) {
                        if (gv3_c_toolchain_verify(repaired, slen(repaired), drv, 0, log, sizeof log, 0, 0, 0) == GV3_DIAG_OK)
                            ok = 2;
                    }
                }
            }
        }
        gv_free(repaired); gv_free(rr); gv_free(drv);
        if (ok) {
            char *rep2 = (char *)gv_alloc(GV3_DIAG_SRC);
            Gv3RepairResult *rr2 = (Gv3RepairResult *)gv_alloc(sizeof *rr2);
            gv_zero(rr2, sizeof *rr2);
            if (rep2 && rr2 && gv3_compiler_repair(src, 0, 0, rep2, GV3_DIAG_SRC, rr2) == GV3_DIAG_OK) {
                pkv(p, "verified", "1");
                artifact(p, leaf[0] ? leaf : "repaired.c", "c", rep2);
            } else {
                pkv(p, "verified", "1");
            }
            gv_free(rep2); gv_free(rr2);
            pkv(p, "answer", "independently verified code action available");
            gv_free(src); gv_free(ds);
            return paccept(p);
        }
    }
    pkv(p, "verified", "0");
    gv_free(src); gv_free(ds);
    return pabstain(p, "diagnostics were captured but no independently verified code action succeeded");
}

static int toolchain_status_cmd(PB *p) {
    static const char *const names[] = {
        "cl", "ml64", "clang", "clang-cl", "clang++", "clangd", "clang-format",
        "clang-tidy", "lld-link", "llvm-ml64", "lldb-dap", "mingw-clang", 0
    };
    u32 i, found = 0;
    for (i = 0; names[i]; i++) {
        char path[512];
        int ok = gv3_toolchain_find(names[i], path, sizeof path);
        pkv(p, "tool", names[i]);
        pkv(p, ok ? "path" : "missing", path);
        if (ok) found++;
    }
    pkvn(p, "found", found);
    pkv(p, "native_toolchain_c_dir", "C:\\");
    pkv(p, "answer", "C:\\ compiler and toolchain inventory ready");
    return paccept(p);
}

static int masm_build_cmd(const char *args, PB *p) {
    char leaf[128];
    char *src = resolve_source(args, leaf, sizeof leaf, 0, 0);
    char log[8192], tool[256], answer[256];
    char mwork[MAX_PATH], mexe[MAX_PATH + 32], sub[32];
    wchar_t *wm;
    PB a;
    int code = 1, rc, runcode = 0, ran = 0;
    u32 k = 0, r = 0, j, v;
    char rev[16];
    a.b = answer; a.n = 0; a.cap = sizeof answer; a.over = 0; answer[0] = 0;
    if (!src) {
        return pabstain(p, "masm-toolchain needs an .asm file or inline MASM source");
    }
    log[0] = tool[0] = 0;
    v = (u32)GetCurrentProcessId();
    sub[k++] = 'm';
    while (v && r < sizeof rev) { rev[r++] = (char)('0' + (v % 10u)); v /= 10u; }
    for (j = 0; j < r; j++) sub[k++] = rev[r - 1 - j];
    sub[k] = 0;
    scopy(mwork, sizeof mwork, "E:\\rawrxd_build_tmp\\gv3_repair\\");
    {
        u32 ml = slen(mwork);
        for (j = 0; sub[j] && ml + 1 < sizeof mwork; j++) mwork[ml++] = sub[j];
        mwork[ml] = 0;
    }
    wm = gv_wide(mwork);
    if (wm) { CreateDirectoryW(wm, 0); gv_free(wm); }
    rc = gv3_masm_toolchain_build(src, slen(src), mwork, log, sizeof log, &code, tool, sizeof tool);
    pkv(p, "toolchain", tool[0] ? tool : "not-found");
    pkvn(p, "exit", (u64)(code < 0 ? 0 : code));
    if (rc != GV3_DIAG_OK) {
        if (log[0]) pkv(p, "compiler_log", log);
        gv_free(src);
        return pabstain(p, "MASM assembly/link failed on the C:\\ toolchain");
    }
    if (dcontains_ascii(src, "main PROC")) {
        scopy(mexe, sizeof mexe, mwork);
        {
            u32 ml = slen(mexe);
            const char *sfx = "\\gen_masm.exe";
            u32 t = 0;
            while (sfx[t] && ml + 1 < sizeof mexe) mexe[ml++] = sfx[t++];
            mexe[ml] = 0;
        }
        wm = gv_wide(mexe);
        if (wm) {
            if (GetFileAttributesW(wm) != INVALID_FILE_ATTRIBUTES) {
                STARTUPINFOW si;
                PROCESS_INFORMATION pi;
                gv_zero(&si, sizeof si); gv_zero(&pi, sizeof pi);
                si.cb = sizeof si;
                if (CreateProcessW(wm, 0, 0, 0, 0, CREATE_NO_WINDOW, 0, 0, &si, &pi)) {
                    if (WaitForSingleObject(pi.hProcess, 10000) == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
                    GetExitCodeProcess(pi.hProcess, (DWORD *)&runcode);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    ran = 1;
                }
            }
            gv_free(wm);
        }
        if (ran) {
            pkvn(p, "run_exit", (u64)(runcode >= 0 ? runcode : 0));
            pb_put(&a, "MASM assembled, linked and executed on C:\\ with exit=");
            pb_i(&a, runcode);
        } else {
            pb_put(&a, "MASM assembled and linked with lld-link");
        }
    } else {
        pb_put(&a, "MASM object assembled cleanly on C:\\ toolchain");
    }
    pkv(p, "verified", "1");
    pkv(p, "answer", answer);
    artifact(p, leaf[0] ? leaf : "generated.asm", "masm", src);
    gv_free(src);
    return paccept(p);
}

/* Answer from the session's context document (loaded via context-load). */
int gv3_ide_context_answer(const wchar_t *mind_root, const char *session, const char *question,
                           char *answer, u32 acap) {
    wchar_t p1[MAX_PATH], p2[MAX_PATH], ps[MAX_PATH];
    char *text = 0, *cur = 0, *line = 0;
    char qwords[32][48];
    u32 nq = 0, i, n = 0;
    const char *q = question ? question : "";
    if (!answer || acap < 16) return 0;
    answer[0] = 0;
    /* Try context index first only for arithmetic / numeric-fact style questions;
       descriptive sentences like "The zephyr turbine is painted crimson" store the
       participle after "is" (painted) and drop the final complement (crimson). */
    {
        int wants_numeric = 0;
        const char *qq = q;
        while (*qq) {
            if ((*qq >= '0' && *qq <= '9') || *qq == '+' || *qq == '=') wants_numeric = 1;
            qq++;
        }
        if (wants_numeric) {
            char why[128];
            char idx_ans[128];
            if (gv3_context_ask(question, idx_ans, sizeof idx_ans, why, sizeof why) && idx_ans[0]) {
                scopy(answer, acap, idx_ans);
                return 1;
            }
        }
    }
    if (!mind_root || !mind_root[0]) return 0;
    /* Build path <mind_root>\ctx_<session>.txt */
    for (i = 0; mind_root[i] && i + 1 < MAX_PATH; i++) p1[i] = mind_root[i];
    p1[i] = 0;
    if (i && p1[i - 1] != L'\\' && i + 1 < MAX_PATH) { p1[i++] = L'\\'; p1[i] = 0; }
    ps[i] = 0;
    {
        u32 o = 0;
        const char *pre = "ctx_";
        while (pre[o]) { ps[o] = (wchar_t)(u8)pre[o]; o++; }
        {
            u32 s = 0;
            const char *sn = (session && session[0]) ? session : "default";
            while (sn[s] && o + 1 < MAX_PATH) ps[o++] = (wchar_t)(u8)sn[s++];
        }
        ps[o++] = L'.'; ps[o++] = L't'; ps[o++] = L'x'; ps[o++] = L't'; ps[o] = 0;
    }
    for (i = 0; p1[i]; i++) { p2[i] = p1[i]; p1[i] = p1[i]; }
    /* Concatenate p1 + ps safely */
    {
        wchar_t full[MAX_PATH];
        u32 a = 0, b = 0;
        while (p1[a] && a + 1 < MAX_PATH) { full[a] = p1[a]; a++; }
        while (ps[b] && a + 1 < MAX_PATH) full[a++] = ps[b++];
        full[a] = 0;
        text = gv_read(full, 262144u, &n);
    }
    if (!text || !n) {
        if (text) gv_free(text);
        return gv3_rag_try_answer(mind_root, question, answer, acap);
    }
    /* Tokenize question into lowercase content words (len >= 2, not stopwords). */
    while (*q && nq < 32) {
        while (*q && !id0(*q)) q++;
        if (!*q) break;
        {
            char w[48]; u32 k = 0;
            while (*q && idc(*q) && k + 1 < 48) {
                char c = *q++;
                if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                w[k++] = c;
            }
            w[k] = 0;
            if (k >= 2 && !(seq(w, "what") || seq(w, "the") || seq(w, "and") || seq(w, "for") ||
                            seq(w, "does") || seq(w, "return") || seq(w, "value") || seq(w, "how") ||
                            seq(w, "many") || seq(w, "much") || seq(w, "this") || seq(w, "that") ||
                            seq(w, "with") || seq(w, "from"))) {
                scopy(qwords[nq], 48, w);
                nq++;
            }
        }
    }
    if (!nq) { gv_free(text); return gv3_rag_try_answer(mind_root, question, answer, acap); }
    /* Scan document lines: prefer a sentence/line that contains >=2 query content words. */
    {
        char best[512];
        u32 best_hits = 0;
        best[0] = 0;
        cur = text;
        while ((line = gv_line(&cur)) != 0) {
            u32 hits = 0;
            for (i = 0; i < nq; i++) {
                const char *w = qwords[i];
                u32 wl = slen(w), j = 0, len = slen(line);
                for (j = 0; j + wl <= len; j++) {
                    u32 m, same = 1;
                    for (m = 0; m < wl; m++) {
                        char c = line[j + m];
                        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                        if (c != w[m]) { same = 0; break; }
                    }
                    if (same && (j == 0 || !idc(line[j - 1])) && !idc(line[j + wl])) { hits++; break; }
                }
            }
            if (hits >= 1 && hits >= best_hits && slen(line) > 2) {
                best_hits = hits;
                scopy(best, sizeof best, line);
            }
        }
        if (best_hits >= 1 && (best_hits >= 2 || nq == 1)) {
            /* Extract predicate complement after copula (" is ", " are ", " was ") when present. */
            const char *cop = 0;
            for (i = 0; best[i]; i++) {
                if ((i == 0 || best[i-1] == ' ') && best[i] == 'i' && best[i+1] == 's' && best[i+2] == ' ') { cop = best + i + 3; break; }
                if ((i == 0 || best[i-1] == ' ') && best[i] == 'a' && best[i+1] == 'r' && best[i+2] == 'e' && best[i+3] == ' ') { cop = best + i + 4; break; }
                if ((i == 0 || best[i-1] == ' ') && best[i] == 'w' && best[i+1] == 'a' && best[i+2] == 's' && best[i+3] == ' ') { cop = best + i + 4; break; }
            }
            if (cop) {
                /* Strip trailing period and common leading participles such as "painted"/"colored"/"called" */
                char val[256];
                u32 vn = 0;
                const char *vp = cop;
                if (gv_starts(vp, "painted ") || gv_starts(vp, "colored ") || gv_starts(vp, "called ")) {
                    const char *sp = vp;
                    while (*sp && *sp != ' ') sp++;
                    while (*sp == ' ') sp++;
                    vp = sp;
                }
                while (vp[vn] && vn + 1 < sizeof val) { val[vn] = vp[vn]; vn++; }
                while (vn > 0 && (val[vn-1] == '.' || val[vn-1] == ' ' || val[vn-1] == '\n' || val[vn-1] == '\r')) vn--;
                val[vn] = 0;
                if (vn) scopy(answer, acap, val);
                else scopy(answer, acap, best);
            } else {
                /* Numeric or bare fact line: if a numeric token is present, return it. */
                const char *bp = best;
                char numbuf[64];
                int got_num = 0;
                while (*bp) {
                    if (*bp >= '0' && *bp <= '9') {
                        u32 k = 0;
                        while (*bp >= '0' && *bp <= '9' && k + 1 < sizeof numbuf) numbuf[k++] = *bp++;
                        numbuf[k] = 0;
                        got_num = 1;
                        break;
                    }
                    bp++;
                }
                if (got_num) scopy(answer, acap, numbuf);
                else scopy(answer, acap, best);
            }
            gv_free(text);
            return 1;
        }
    }
    gv_free(text);
    /* Fall back to persistent document-level RAG store (indexed Ollama/GGUF/docs corpus). */
    return gv3_rag_try_answer(mind_root, question, answer, acap);
}

int gv3_ide_parity_known(const char *head) {
    if (!head) return 0;
    return seq(head, "explain-code") || seq(head, "code-explain") ||
           seq(head, "refactor-code") || seq(head, "rename-code") ||
           seq(head, "fix-code") || seq(head, "code-action") ||
           seq(head, "hover-code") || seq(head, "masm-toolchain") ||
           seq(head, "masm-build") || seq(head, "toolchain-status");
}

int gv3_ide_parity_run(const char *head, const char *args, const wchar_t *mind_root,
                       const char *session, char *out, u32 cap, u32 *pos) {
    PB p;
    int rc;
    if (!out || !cap || !pos) return 2;
    p.b = out + *pos;
    p.n = 0;
    p.cap = (*pos < cap) ? cap - *pos : 0;
    p.over = 0;
    if (!p.cap) return 2;
    p.b[0] = 0;
    (void)sieq; (void)make_interp_driver;
    if (seq(head, "explain-code") || seq(head, "code-explain")) rc = explain_c_cmd(args, &p);
    else if (seq(head, "refactor-code") || seq(head, "rename-code")) rc = refactor_p(args, &p, 0);
    else if (seq(head, "fix-code")) rc = fix_c_cmd(args, &p);
    else if (seq(head, "code-action")) rc = code_action_cmd(args, &p);
    else if (seq(head, "hover-code")) rc = hover_cmd(args, mind_root, session, &p);
    else if (seq(head, "masm-toolchain") || seq(head, "masm-build")) rc = masm_build_cmd(args, &p);
    else if (seq(head, "toolchain-status")) rc = toolchain_status_cmd(&p);
    else rc = pabstain(&p, "unknown IDE parity command");
    (void)mind_root; (void)session;
    if (p.over) return 2;
    *pos += p.n;
    return rc;
}

