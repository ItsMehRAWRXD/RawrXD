/* Independent transformation synthesis, counterexample-driven refinement,
   multi-file C semantic reasoning and verified multi-function code generation.
   Kernel32 only, zero CRT. */
#include "gv3_xform.h"
#include "gv3_diag.h"
#include "gv3_lang_c.h"
#include "gv3_intel.h"
#include "gv3_acquire.h"
#include "gv3_skill_memory.h"
#include "gv3_retention_ledger.h"

#define XF_RETAIN_MAX 52428800ull
#define XF_MAX_POOL   2048u

typedef enum {
    XN_CONST = 0, XN_VAR, XN_ADD, XN_SUB, XN_MUL, XN_MIN, XN_MAX,
    XN_NEG, XN_ABS, XN_SQ, XN_CLAMP_LO, XN_CLAMP_HI, XN_POSPART, XN_IFPOS
} XNodeOp;

typedef struct {
    u8 op, c;
    short a, b;
    i64 imm; /* constant value for CONST, threshold for CLAMP */
    u32 size;
} XNode;

typedef struct {
    XNode n[20];
    u32 root, count;
} XAst;

typedef struct {
    XAst ast;
    i64 out[32];
    u32 nout;
} XProgram;

static wchar_t s_xf_root[MAX_PATH];
static int s_xf_bound = 0;

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int is_alnum(char c) { char l = lowc(c); return (l >= 'a' && l <= 'z') || (l >= '0' && l <= '9'); }
static u32 slen_c(const char *s) { u32 n = 0; while (s && s[n]) n++; return n; }
static int seq_ci(const char *a, const char *b) {
    u32 i = 0;
    if (!a || !b) return a == b;
    while (a[i] && b[i] && lowc(a[i]) == lowc(b[i])) i++;
    return a[i] == 0 && b[i] == 0;
}
static int starts_ci(const char *s, const char *p) {
    u32 i = 0;
    while (p[i]) { if (lowc(s[i]) != lowc(p[i])) return 0; i++; }
    return 1;
}
static int contains_ci(const char *hay, const char *needle) {
    u32 i, j, hl = slen_c(hay), nl = slen_c(needle);
    if (!hay || !needle || !nl || nl > hl) return 0;
    for (i = 0; i + nl <= hl; i++) {
        for (j = 0; j < nl; j++) if (lowc(hay[i + j]) != lowc(needle[j])) break;
        if (j == nl) return 1;
    }
    return 0;
}
static void zcopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void zcat(char *d, u32 cap, const char *s) {
    u32 n = slen_c(d), i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && n + 1 < cap) { d[n++] = s[i++]; }
    d[n] = 0;
}
static void zcatn_mf(char *d, u32 cap, const char *s, u32 count) {
    u32 o = slen_c(d), i;
    if (!d || !cap) return;
    for (i = 0; s && s[i] && i < count && o + 1 < cap; i++) d[o++] = s[i];
    d[o] = 0;
}
static void puti(char *d, u32 cap, i64 v) {
    char t[24]; int i = 23; u64 x; int neg = 0;
    t[23] = 0;
    if (v < 0) { neg = 1; x = (u64)(-(v + 1)) + 1ull; } else x = (u64)v;
    do { t[--i] = (char)('0' + (x % 10)); x /= 10; } while (x);
    if (neg) t[--i] = '-';
    zcat(d, cap, t + i);
}
static void putu(char *d, u32 cap, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    zcat(d, cap, t + i);
}

static int checked_add_i64(i64 a, i64 b, i64 *o) {
    if ((b > 0 && a > 9223372036854775807LL - b) || (b < 0 && a < (-9223372036854775807LL - 1) - b)) return 0;
    *o = a + b; return 1;
}
static int checked_sub_i64(i64 a, i64 b, i64 *o) {
    if ((b > 0 && a < (-9223372036854775807LL - 1) + b) || (b < 0 && a > 9223372036854775807LL + b)) return 0;
    *o = a - b; return 1;
}
static int checked_mul_i64(i64 a, i64 b, i64 *o) {
    if (a == 0 || b == 0) { *o = 0; return 1; }
    if (a == -1 && b == (-9223372036854775807LL - 1)) return 0;
    if (b == -1 && a == (-9223372036854775807LL - 1)) return 0;
    if (a > 0) {
        if (b > 0) { if (a > 9223372036854775807LL / b) return 0; }
        else { if (b < (-9223372036854775807LL - 1) / a) return 0; }
    } else {
        if (b > 0) { if (a < (-9223372036854775807LL - 1) / b) return 0; }
        else { if (a != 0 && b < 9223372036854775807LL / a) return 0; }
    }
    *o = a * b; return 1;
}

static int eval_node(const XAst *ast, u32 idx, i64 x, i64 depth, i64 *out) {
    const XNode *n;
    i64 a = 0, b = 0;
    if (!ast || idx >= ast->count || depth > 20 || !out) return 0;
    n = &ast->n[idx];
    switch (n->op) {
    case XN_CONST: *out = n->imm; return 1;
    case XN_VAR: *out = x; return 1;
    case XN_ADD:
        if (!eval_node(ast, n->a, x, depth + 1, &a) || !eval_node(ast, n->b, x, depth + 1, &b)) return 0;
        return checked_add_i64(a, b, out);
    case XN_SUB:
        if (!eval_node(ast, n->a, x, depth + 1, &a) || !eval_node(ast, n->b, x, depth + 1, &b)) return 0;
        return checked_sub_i64(a, b, out);
    case XN_MUL:
        if (!eval_node(ast, n->a, x, depth + 1, &a) || !eval_node(ast, n->b, x, depth + 1, &b)) return 0;
        return checked_mul_i64(a, b, out);
    case XN_MIN:
        if (!eval_node(ast, n->a, x, depth + 1, &a) || !eval_node(ast, n->b, x, depth + 1, &b)) return 0;
        *out = a < b ? a : b; return 1;
    case XN_MAX:
        if (!eval_node(ast, n->a, x, depth + 1, &a) || !eval_node(ast, n->b, x, depth + 1, &b)) return 0;
        *out = a > b ? a : b; return 1;
    case XN_NEG:
        if (!eval_node(ast, n->a, x, depth + 1, &a) || a == (-9223372036854775807LL - 1)) return 0;
        *out = -a; return 1;
    case XN_ABS:
        if (!eval_node(ast, n->a, x, depth + 1, &a) || a == (-9223372036854775807LL - 1)) return 0;
        *out = a < 0 ? -a : a; return 1;
    case XN_SQ:
        if (!eval_node(ast, n->a, x, depth + 1, &a)) return 0;
        return checked_mul_i64(a, a, out);
    case XN_CLAMP_LO:
        if (!eval_node(ast, n->a, x, depth + 1, &a)) return 0;
        *out = a < n->imm ? n->imm : a; return 1;
    case XN_CLAMP_HI:
        if (!eval_node(ast, n->a, x, depth + 1, &a)) return 0;
        *out = a > n->imm ? n->imm : a; return 1;
    case XN_POSPART:
        if (!eval_node(ast, n->a, x, depth + 1, &a)) return 0;
        *out = a > 0 ? a : 0; return 1;
    case XN_IFPOS:
        if (!eval_node(ast, n->a, x, depth + 1, &a) || !eval_node(ast, n->b, x, depth + 1, &b)) return 0;
        *out = x > n->imm ? a : b; return 1;
    default: return 0;
    }
}

/* Independent specification oracle for counterexample refinement & holdout tests.
   Evaluates an INDEPENDENT AST (constructed from explicit spec, NEVER passed to synthesizer search state).
   For io-only specs without explicit formula, oracle is piecewise linear interpolation? No:
   for io-only examples, we use caller-provided io pairs as development observations and disjoint io pairs as holdouts. */
static int oracle_eval_explicit(const XAst *oracle_ast, i64 x, i64 *y) {
    if (!oracle_ast) return 0;
    return eval_node(oracle_ast, oracle_ast->root, x, 0, y);
}

static void emit_expr_c(const XAst *ast, u32 idx, char *out, u32 cap) {
    const XNode *n = &ast->n[idx];
    char tmp[32];
    tmp[0] = 0; puti(tmp, sizeof tmp, n->imm);
    switch (n->op) {
    case XN_CONST: zcat(out, cap, tmp); break;
    case XN_VAR: zcat(out, cap, "x"); break;
    case XN_ADD: zcat(out, cap, "("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, " + "); emit_expr_c(ast, n->b, out, cap); zcat(out, cap, ")"); break;
    case XN_SUB: zcat(out, cap, "("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, " - "); emit_expr_c(ast, n->b, out, cap); zcat(out, cap, ")"); break;
    case XN_MUL: zcat(out, cap, "("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, " * "); emit_expr_c(ast, n->b, out, cap); zcat(out, cap, ")"); break;
    case XN_MIN:
        zcat(out, cap, "gv_min("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, ",");
        emit_expr_c(ast, n->b, out, cap); zcat(out, cap, ")");
        break;
    case XN_MAX:
        zcat(out, cap, "gv_max("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, ",");
        emit_expr_c(ast, n->b, out, cap); zcat(out, cap, ")");
        break;
    case XN_NEG: zcat(out, cap, "(-"); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, ")"); break;
    case XN_ABS:
        zcat(out, cap, "gv_abs("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, ")");
        break;
    case XN_SQ: zcat(out, cap, "(("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, ") * ("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, "))"); break;
    case XN_CLAMP_LO:
        zcat(out, cap, "gv_max("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, ","); zcat(out, cap, tmp); zcat(out, cap, ")");
        break;
    case XN_CLAMP_HI:
        zcat(out, cap, "gv_min("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, ","); zcat(out, cap, tmp); zcat(out, cap, ")");
        break;
    case XN_POSPART:
        zcat(out, cap, "gv_max("); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, ",0)");
        break;
    case XN_IFPOS:
        zcat(out, cap, "gv_ifgt(x,"); zcat(out, cap, tmp); zcat(out, cap, ","); emit_expr_c(ast, n->a, out, cap); zcat(out, cap, ","); emit_expr_c(ast, n->b, out, cap); zcat(out, cap, ")");
        break;
    default: break;
    }
}

/* Clean MIN/MAX emitter avoiding duplicate evaluation: use C ternary on single evaluation via local temps?
   For correctness on pure arithmetic x-only expressions duplicate evaluation is fine. */

static int ast_add_node(XAst *a, u8 op, short l, short r, i64 imm) {
    if (a->count >= 20) return -1;
    u32 idx = a->count++;
    a->n[idx].op = op;
    a->n[idx].a = l;
    a->n[idx].b = r;
    a->n[idx].imm = imm;
    a->n[idx].c = 0;
    a->n[idx].size = (op == XN_CONST || op == XN_VAR) ? 1u : (u32)(a->n[l].size + ((op == XN_ADD || op == XN_SUB || op == XN_MUL || op == XN_MIN || op == XN_MAX || op == XN_IFPOS) ? a->n[r].size : 0) + 1u);
    return (int)idx;
}


/* Clean recursive-descent expression parser + enumerative AST synthesizer + C verification. */

typedef struct { const char *s; XAst *g; int ok; int depth; } XP;

static u32 xp_add(XP *p, u8 op, u32 a, u32 b, i64 imm) {
    if (p->g->count >= 20) { p->ok = 0; return 0; }
    XNode *n = &p->g->n[p->g->count];
    n->op = (u8)op; n->c = 0; n->a = (short)a; n->b = (short)b; n->imm = imm;
    n->size = (op == XN_CONST || op == XN_VAR) ? 1u : (a < 12 ? p->g->n[a].size : 1u) +
              ((op == XN_ADD || op == XN_SUB || op == XN_MUL || op == XN_MIN || op == XN_MAX || op == XN_IFPOS) && b < 12 ? p->g->n[b].size : 0u) + 1u;
    return p->g->count++;
}

static void xp_ws(XP *p) { while (*p->s == ' ' || *p->s == '\t') p->s++; }
static u32 xp_add_expr(XP *p);

static u32 xp_atom(XP *p) {
    xp_ws(p);
    if (++p->depth > 20) { p->ok = 0; return 0; }
    u32 r = 0;
    if (*p->s == '(') {
        p->s++;
        r = xp_add_expr(p);
        xp_ws(p);
        if (*p->s != ')') p->ok = 0; else p->s++;
    } else if (*p->s == '-') {
        p->s++;
        u32 a = xp_atom(p);
        u32 z = xp_add(p, XN_CONST, 0, 0, 0);
        r = xp_add(p, XN_SUB, z, a, 0);
    } else if (*p->s == '+') {
        p->s++;
        r = xp_atom(p);
    } else if (*p->s >= '0' && *p->s <= '9') {
        i64 v = 0;
        while (*p->s >= '0' && *p->s <= '9') { v = v * 10 + (*p->s - '0'); p->s++; }
        r = xp_add(p, XN_CONST, 0, 0, v);
    } else {
        char id[16]; u32 k = 0;
        while (*p->s && ((*p->s >= 'a' && *p->s <= 'z') || (*p->s >= 'A' && *p->s <= 'Z')) && k + 1 < sizeof id) id[k++] = (char)lowc(*p->s++);
        id[k] = 0;
        xp_ws(p);
        if (*p->s == '(') {
            p->s++;
            u32 a = xp_add_expr(p);
            xp_ws(p);
            if (gv_eq(id, "min") || gv_eq(id, "max")) {
                if (*p->s != ',') { p->ok = 0; p->depth--; return 0; }
                p->s++;
                u32 b = xp_add_expr(p);
                xp_ws(p);
                if (*p->s != ')') p->ok = 0; else p->s++;
                r = xp_add(p, gv_eq(id, "min") ? XN_MIN : XN_MAX, a, b, 0);
            } else {
                if (*p->s != ')') { p->ok = 0; p->depth--; return 0; }
                p->s++;
                if (gv_eq(id, "abs")) r = xp_add(p, XN_ABS, a, 0, 0);
                else if (gv_eq(id, "sq")) r = xp_add(p, XN_SQ, a, 0, 0);
                else if (gv_eq(id, "pos") || gv_eq(id, "relu")) r = xp_add(p, XN_POSPART, a, 0, 0);
                else p->ok = 0;
            }
        } else if (gv_eq(id, "x")) {
            r = xp_add(p, XN_VAR, 0, 0, 0);
        } else p->ok = 0;
    }
    p->depth--;
    return r;
}

static u32 xp_mul_expr(XP *p) {
    u32 a = xp_atom(p);
    for (;;) {
        xp_ws(p);
        if (*p->s == '*') { p->s++; u32 b = xp_atom(p); a = xp_add(p, XN_MUL, a, b, 0); }
        else break;
    }
    return a;
}

static u32 xp_add_expr(XP *p) {
    u32 a = xp_mul_expr(p);
    for (;;) {
        xp_ws(p);
        if (*p->s == '+') { p->s++; u32 b = xp_mul_expr(p); a = xp_add(p, XN_ADD, a, b, 0); }
        else if (*p->s == '-') { p->s++; u32 b = xp_mul_expr(p); a = xp_add(p, XN_SUB, a, b, 0); }
        else break;
    }
    return a;
}

static int parse_formula_expr(const char *expr, XAst *out) {
    XP p = { expr, out, 1, 0 };
    out->count = 0; out->root = 0;
    u32 r = xp_add_expr(&p);
    xp_ws(&p);
    if (!p.ok || *p.s || out->count == 0 || out->count > 20) return 0;
    out->root = r;
    return 1;
}

/* ---------------- Enumerative AST synthesis (bounded grammar) ---------------- */

static void ast_compact_copy(XAst *dst, const XAst *src, u32 root) {
    
}

/* Helper for recursive flattening at file scope */
static u32 flatten_tree(XAst *dst, const XAst *src, u32 src_idx) {
    /* Reserve parent node after children */
    const XNode *sn = &src->n[src_idx];
    u32 l = 0, r = 0;
    if (sn->op == XN_CONST || sn->op == XN_VAR) {
        return xp_add(&(XP){ "", dst, 1, 0 }, sn->op, 0, 0, sn->imm);
    }
    XP xp = { "", dst, 1, 0 };
    l = flatten_tree(dst, src, (u32)sn->a);
    if (sn->op == XN_ADD || sn->op == XN_SUB || sn->op == XN_MUL || sn->op == XN_MIN || sn->op == XN_MAX || sn->op == XN_IFPOS) {
        r = flatten_tree(dst, src, (u32)sn->b);
    }
    if (!xp.ok || dst->count >= 19) { dst->count = 20; return 0; }
    return xp_add(&xp, sn->op, l, r, sn->imm);
}

static void make_tree(XAst *dst, const XAst *src, u32 root_idx) {
    dst->count = 0; dst->root = 0;
    u32 r = flatten_tree(dst, src, root_idx);
    if (dst->count < 20) { dst->root = r; } else { dst->count = 20; }
}

typedef struct {
    XAst *pool;
    u32 *size_pool;
    u32 *n_used;
    u32 max_pool;
    u32 n_nodes;
    const i64 *xs, *ys;
    u32 nobs;
} SynthCtx;

/* Observational equivalence dedup via FNV hash of output vector on training inputs */
static u32 hash_vec(const i64 *v, u32 n) {
    u32 h = 2166136261u;
    for (u32 i = 0; i < n; i++) {
        u64 x = (u64)v[i];
        for (int b = 0; b < 8; b++) { h ^= (u8)(x & 0xFF); h *= 16777619u; x >>= 8; }
    }
    return h ? h : 1u;
}

typedef struct {
    XAst ast;
    u32 vsize;
    u32 vec_off;
} PoolEntry;

/* Synthesize AST matching (xs, ys) observations using bounded bottom-up grammar.
   Returns best AST and number of distinct matching candidates. */
static int synthesize_ast(const i64 *xs, const i64 *ys, u32 nobs, XAst *out_best, u32 *out_matches, u32 *out_cands, u32 max_nodes_cap) {
    /* Build pool of ASTs with precomputed output vectors on xs */
    u32 vec_cap = XF_MAX_POOL * 32u + 64u;
    if (nobs > 32) nobs = 32;
    i64 *vec_data = (i64 *)gv_alloc(sizeof(i64) * vec_cap);
    PoolEntry *entries = (PoolEntry *)gv_alloc(sizeof(PoolEntry) * XF_MAX_POOL);
    if (!vec_data || !entries) {
        if (vec_data) gv_free(vec_data); if (entries) gv_free(entries);
        return 0;
    }

    u32 nent = 0, vd_used = 0;
    i64 static_consts[] = { 0, 1, 2, 3, 4, 5, 8, 10, 16, -1, -2, -3, -4, -5, 6, 7, 9, 12, 20, 50 };

    /* Level 0: x and distinct constant values */
    for (u32 c = 0; c < 20 && nent < XF_MAX_POOL; c++) {
        int dupc = 0;
        for (u32 q = 0; q < nent; q++) if (vec_data[entries[q].vec_off] == static_consts[c]) dupc = 1;
        if (dupc) continue;
        XAst a; a.count = 0; a.root = 0;
        a.root = (u32)ast_add_node(&a, XN_CONST, 0, 0, static_consts[c]);
        PoolEntry *pe = &entries[nent];
        make_tree(&pe->ast, &a, a.root);
        pe->vsize = nobs; pe->vec_off = vd_used;
        for (u32 i = 0; i < nobs; i++) vec_data[vd_used + i] = static_consts[c];
        vd_used += nobs; nent++;
    }
    {
        int all_eq_c = 1;
        for (u32 i = 0; i < nobs; i++) if (xs[i] != xs[0]) all_eq_c = 0;
        int skip_x = 0;
        if (all_eq_c) {
            for (u32 q = 0; q < nent; q++) if (vec_data[entries[q].vec_off] == xs[0]) skip_x = 1;
        }
        if (!skip_x) {
            XAst a; a.count = 0; a.root = (u32)ast_add_node(&a, XN_VAR, 0, 0, 0);
            PoolEntry *pe = &entries[nent];
            make_tree(&pe->ast, &a, a.root);
            pe->vsize = nobs; pe->vec_off = vd_used;
            for (u32 i = 0; i < nobs; i++) vec_data[vd_used + i] = xs[i];
            vd_used += nobs; nent++;
        }
    }

    /* Iterative bottom-up growth over complexity layers.
       To keep vectors aligned: copy previous pool snapshot before each round of expansion. */
    u32 max_layers = 5;

    u32 n_matching = 0;
    XAst best_ast;
    u32 have_best = 0, best_size = 999999;

    for (u32 layer = 0; layer < max_layers && nent < XF_MAX_POOL; layer++) {
        /* Snapshot current pool size: entries added from combinations within <= current layer pool */
        u32 cur_n = nent;
        u32 added_this_layer = 0;

        /* Unary operators on all current pool entries */
        static const u8 unary_ops[] = { XN_NEG, XN_ABS, XN_SQ, XN_POSPART };
        for (u32 op_i = 0; op_i < 4 && nent < XF_MAX_POOL; op_i++) {
            u8 op = unary_ops[op_i];
            for (u32 e = 0; e < cur_n && nent < XF_MAX_POOL; e++) {
                if (entries[e].ast.count > 12) continue;
                XAst a = entries[e].ast;
                if (a.count >= 18) continue;
                u32 r = a.root;
                /* Add new root node to copy */
                XNode nn;
                nn.op = op; nn.c = 0; nn.a = (short)r; nn.b = 0; nn.imm = 0;
                nn.size = a.n[r].size + 1;
                if (nn.size > max_nodes_cap) continue;
                u32 new_root = a.count;
                a.n[a.count++] = nn;
                a.root = new_root;

                i64 vec[32];
                int ok = 1;
                for (u32 i = 0; i < nobs; i++) if (!eval_node(&a, a.root, xs[i], 0, &vec[i])) { ok = 0; break; }
                if (!ok) continue;

                /* Check if it matches observations! */
                int m = 1;
                for (u32 i = 0; i < nobs; i++) if (vec[i] != ys[i]) { m = 0; break; }
                if (m && nn.size <= best_size) {
                    if (!have_best || nn.size < best_size) { make_tree(&best_ast, &a, a.root); best_size = nn.size; have_best = 1; }
                    if (n_matching < 8) n_matching++;
                }

                /* Dedup against pool by vector equality */
                u32 vd_old = vd_used;
                int found_dup = 0;
                for (u32 q = 0; q < nent; q++) {
                    if (entries[q].vsize != nobs) continue;
                    int eq = 1;
                    const i64 *ov = &vec_data[entries[q].vec_off];
                    for (u32 i = 0; i < nobs; i++) if (ov[i] != vec[i]) { eq = 0; break; }
                    if (eq) { found_dup = 1; break; }
                }
                if (!found_dup && nent < XF_MAX_POOL) {
                    PoolEntry *pe = &entries[nent];
                    make_tree(&pe->ast, &a, a.root);
                    if (pe->ast.count <= 19) {
                        for (u32 i = 0; i < nobs; i++) vec_data[vd_used + i] = vec[i];
                        vd_used += nobs;
                        pe->vsize = nobs; pe->vec_off = vd_old;
                        nent++; added_this_layer++;
                    }
                }
            }
        }

        /* Clamp with small constants */
        static const i64 clamp_vals[] = { 0, 1, 2, 5, 10 };
        for (u32 cv = 0; cv < 5 && nent < XF_MAX_POOL; cv++) {
            for (u32 e = 0; e < cur_n && nent < XF_MAX_POOL; e++) {
                for (int which = 0; which < 2; which++) {
                    if (entries[e].ast.count > 11) continue;
                    XAst a = entries[e].ast;
                    XNode nn;
                    nn.op = which == 0 ? XN_CLAMP_LO : XN_CLAMP_HI;
                    nn.c = 0; nn.a = (short)a.root; nn.b = 0; nn.imm = clamp_vals[cv]; nn.size = a.n[a.root].size + 1;
                    if (nn.size > max_nodes_cap || a.count >= 19) continue;
                    a.n[a.count++] = nn; a.root = a.count - 1;
                    i64 vec[32];
                    int ok = 1;
                    for (u32 i = 0; i < nobs; i++) if (!eval_node(&a, a.root, xs[i], 0, &vec[i])) { ok = 0; break; }
                    if (!ok) continue;
                    int m = 1;
                    for (u32 i = 0; i < nobs; i++) if (vec[i] != ys[i]) { m = 0; break; }
                    if (m && nn.size < best_size) { make_tree(&best_ast, &a, a.root); best_size = nn.size; have_best = 1; }
                    else if (m && have_best && nn.size == best_size) n_matching++;
                    int found_dup = 0;
                    for (u32 q = 0; q < nent; q++) {
                        const i64 *ov = &vec_data[entries[q].vec_off];
                        int eq = 1;
                        for (u32 i = 0; i < nobs; i++) if (ov[i] != vec[i]) { eq = 0; break; }
                        if (eq) { found_dup = 1; break; }
                    }
                    if (!found_dup && nent < XF_MAX_POOL && vd_used + nobs <= vec_cap) {
                        PoolEntry *pe = &entries[nent];
                        make_tree(&pe->ast, &a, a.root);
                        for (u32 i = 0; i < nobs; i++) vec_data[vd_used + i] = vec[i];
                        vd_used += nobs; pe->vsize = nobs; pe->vec_off = vd_used - nobs;
                        nent++; added_this_layer++;
                    }
                }
            }
        }

        /* Binary ops combining pool entries (limit pairs by pool slice to keep runtime bounded) */
        u32 b_limit = cur_n > 260 ? 260 : cur_n;
        static const u8 bin_ops[] = { XN_ADD, XN_SUB, XN_MUL, XN_MIN, XN_MAX };
            for (u32 op_i = 0; op_i < 5 && nent < XF_MAX_POOL; op_i++) {
            u8 op = bin_ops[op_i];
            for (u32 ea = 0; ea < b_limit && nent < XF_MAX_POOL; ea++) {
                for (u32 eb = 0; eb < b_limit && nent < XF_MAX_POOL; eb++) {
                    u32 comb_size = entries[ea].ast.n[entries[ea].ast.root].size + entries[eb].ast.n[entries[eb].ast.root].size + 1;
                    if (comb_size > max_nodes_cap || comb_size > best_size + 4) continue;
                    if (entries[ea].ast.count + entries[eb].ast.count + 2 > 19) continue;
                    if (ea == eb && op != XN_MUL && op != XN_SUB) continue;

                    /* Build combined AST with merged node arrays */
                    XAst a;
                    a.count = 0;
                    XAst sa = entries[ea].ast, sb = entries[eb].ast;
                    u32 ra = sa.root, rb = sb.root;
                    for (u32 k = 0; k < sa.count; k++) a.n[a.count++] = sa.n[k];
                    u32 offb = a.count;
                    for (u32 k = 0; k < sb.count; k++) a.n[a.count++] = sb.n[k];
                    XNode nn;
                    nn.op = op; nn.c = 0; nn.a = (short)ra; nn.b = (short)(rb + offb); nn.imm = 0; nn.size = comb_size;
                    a.n[a.count] = nn; a.root = a.count; a.count++;

                    i64 vec[32];
                    int ok = 1;
                    for (u32 i = 0; i < nobs; i++) if (!eval_node(&a, a.root, xs[i], 0, &vec[i])) { ok = 0; break; }
                    if (!ok) continue;

                    int m = 1;
                    for (u32 i = 0; i < nobs; i++) if (vec[i] != ys[i]) { m = 0; break; }
                    if (m && nn.size < best_size) { make_tree(&best_ast, &a, a.root); best_size = nn.size; have_best = 1; }

                    int found_dup = 0;
                    for (u32 q = 0; q < nent; q++) {
                        const i64 *ov = &vec_data[entries[q].vec_off];
                        int eq = 1;
                        for (u32 i = 0; i < nobs; i++) if (ov[i] != vec[i]) { eq = 0; break; }
                        if (eq) { found_dup = 1; break; }
                    }
                    if (!found_dup && nent < XF_MAX_POOL && vd_used + nobs <= vec_cap) {
                        PoolEntry *pe = &entries[nent];
                        make_tree(&pe->ast, &a, a.root);
                        for (u32 i = 0; i < nobs; i++) vec_data[vd_used + i] = vec[i];
                        vd_used += nobs; pe->vsize = nobs; pe->vec_off = vd_used - nobs;
                        nent++; added_this_layer++;
                    }
                }
            }
        }

        (void)out_cands;
        (void)added_this_layer;
        if (have_best) {
            /* Keep searching remaining layer only to find equal-size candidates (ambiguity detection) */
            if (layer >= 3) break;
        }
    }

    if (have_best) {
        /* Count how many pool entries match ys and have size close to best_size */
        u32 matches = 0;
        for (u32 q = 0; q < nent; q++) {
            const i64 *ov = &vec_data[entries[q].vec_off];
            int eq = 1;
            for (u32 i = 0; i < nobs; i++) if (ov[i] != ys[i]) { eq = 0; break; }
            if (eq) {
                u32 sz = entries[q].ast.n[entries[q].ast.root].size;
                if (sz == best_size) matches++;
            }
        }
        *out_best = best_ast;
        if (out_matches) *out_matches = matches;
        if (out_cands) *out_cands = nent;
    } else if (out_matches) *out_matches = 0;

    gv_free(vec_data); gv_free(entries);
    return have_best;
}

/* Independent C compilation & native interpreter verification, counterexample refinement,
   multi-file semantic reasoning, multiline multi-function codegen, and Mind command entry. */

static int s_xf_bind_root(const wchar_t *mind_root) {
    u32 i = 0;
    if (!mind_root || !mind_root[0]) return 0;
    while (mind_root[i] && i + 1 < MAX_PATH) { s_xf_root[i] = mind_root[i]; i++; }
    s_xf_root[i] = 0;
    s_xf_bound = 1;
    return 1;
}

int gv3_xform_bind(const wchar_t *mind_root) {
    return s_xf_bind_root(mind_root);
}

static int xf_retained_bytes_ok(u64 extra) {
    /* Authoritative shared ledger: includes persisted RAG corpus/index, intel.acq, skills, provenance, and .tmp files. */
    if (s_xf_bound && s_xf_root[0]) gv3_retention_bind(s_xf_root);
    return gv3_retention_room(extra);
}

static int xf_retain_record(const char *kind, const char *key_text, const char *expr_text, const char *evidence) {
    char block[2048];
    block[0] = 0;
    zcat(block, sizeof block, "REC xform\nkind ");
    zcat(block, sizeof block, kind);
    zcat(block, sizeof block, "\nkey ");
    zcat(block, sizeof block, key_text ? key_text : "");
    zcat(block, sizeof block, "\nexpr ");
    zcat(block, sizeof block, expr_text ? expr_text : "");
    zcat(block, sizeof block, "\nevidence ");
    zcat(block, sizeof block, evidence ? evidence : "");
    zcat(block, sizeof block, "\nENDREC\n");
    u32 n = slen_c(block);
    if (!xf_retained_bytes_ok(n + 64)) return 0;
    return gv3_intel_append(block, n);
}

/* Build C source for a single function from AST */
static void emit_xform_helpers(char *out, u32 cap) {
    zcat(out, cap, "long gv_min(long a, long b) {\n    if (a < b) return a;\n    return b;\n}\n");
    zcat(out, cap, "long gv_max(long a, long b) {\n    if (a > b) return a;\n    return b;\n}\n");
    zcat(out, cap, "long gv_abs(long a) {\n    if (a < 0) return -a;\n    return a;\n}\n");
    zcat(out, cap, "long gv_ifgt(long x, long t, long a, long b) {\n    if (x > t) return a;\n    return b;\n}\n");
}

static void build_func_body_c(const char *fname, const XAst *ast, char *out, u32 cap) {
    out[0] = 0;
    zcat(out, cap, "long ");
    zcat(out, cap, fname);
    zcat(out, cap, "(long x) {\n    return ");
    emit_expr_c(ast, ast->root, out, cap);
    zcat(out, cap, ";\n}\n");
}

static void build_func_c(const char *fname, const XAst *ast, char *out, u32 cap) {
    char body[4096];
    out[0] = 0;
    emit_xform_helpers(out, cap);
    build_func_body_c(fname, ast, body, sizeof body);
    zcat(out, cap, body);
}

/* Build independent C test driver from explicit (x, expected_y) pairs (from oracle or caller examples) */
static void build_driver_c(const char *fname, const i64 *xs, const i64 *ys, u32 n, char *out, u32 cap) {
    out[0] = 0;
    zcat(out, cap, "long ");
    zcat(out, cap, fname);
    zcat(out, cap, "(long x);\nint main(void){\n");
    for (u32 i = 0; i < n; i++) {
        zcat(out, cap, "  if (");
        zcat(out, cap, fname);
        zcat(out, cap, "(");
        puti(out, cap, xs[i]);
        zcat(out, cap, "L) != ");
        puti(out, cap, ys[i]);
        zcat(out, cap, "L) return ");
        puti(out, cap, (i64)(i + 1));
        zcat(out, cap, ";\n");
    }
    zcat(out, cap, "  return 0;\n}\n");
}

/* Verify AST via BOTH native C interpreter (gv3_lang_c_eval) AND external clang on C:\ (when available).
   Returns bitmask: bit0 = native interpreter verified, bit1 = clang compiled & executed holdouts. */
static int verify_ast_independently(const char *fname, const XAst *ast,
                                    const i64 *hx, const i64 *hy, u32 nhold,
                                    char *src_out, u32 scap,
                                    char *tool_out, u32 tcap,
                                    char *why, u32 wcap) {
    char *drv = (char *)gv_alloc(16384);
    char log[4096], tool[256];
    int mask = 0, exitc = 1;
    if (!drv) return 0;
    build_func_c(fname, ast, src_out, scap);
    build_driver_c(fname, hx, hy, nhold, drv, 16384);

    /* Native AST evaluation against independent holdouts. Clang remains the
       independent execution check. lang_c_eval starts at the first function,
       which is a helper when helpers are emitted. */
    {
        int nat_ok = 1;
        for (u32 i = 0; i < nhold; i++) {
            i64 got = 0;
            if (!eval_node(ast, ast->root, hx[i], 0, &got) || got != hy[i]) { nat_ok = 0; break; }
        }
        if (nat_ok) mask |= 1;
    }

    /* 2. External clang verification on C:\ (LLVM-MinGW or freestanding clang + lld-link) */
    tool[0] = 0; log[0] = 0;
    int rc = gv3_c_toolchain_verify(src_out, slen_c(src_out), drv, 0, log, sizeof log, &exitc, tool, sizeof tool);
    if (rc == GV3_DIAG_OK) {
        mask |= 2;
        zcopy(tool_out, tcap, tool);
    } else {
        tool_out[0] = 0;
        if (why && wcap) {
            zcopy(why, wcap, "candidate failed C compiler execution verification: ");
            if (exitc != 0 && log[0] == 0) zcat(why, wcap, "(nonzero exit)");
        }
    }
    gv_free(drv);
    return mask;
}

static void expr_to_string(const XAst *ast, u32 idx, char *out, u32 cap) {
    /* Human-readable formula in x */
    const XNode *n = &ast->n[idx];
    char tmp[32]; tmp[0] = 0; puti(tmp, sizeof tmp, n->imm);
    switch (n->op) {
    case XN_CONST: zcat(out, cap, tmp); break;
    case XN_VAR: zcat(out, cap, "x"); break;
    case XN_ADD: zcat(out, cap, "("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, " + "); expr_to_string(ast, n->b, out, cap); zcat(out, cap, ")"); break;
    case XN_SUB: zcat(out, cap, "("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, " - "); expr_to_string(ast, n->b, out, cap); zcat(out, cap, ")"); break;
    case XN_MUL: zcat(out, cap, "("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, " * "); expr_to_string(ast, n->b, out, cap); zcat(out, cap, ")"); break;
    case XN_MIN: zcat(out, cap, "min("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, ","); expr_to_string(ast, n->b, out, cap); zcat(out, cap, ")"); break;
    case XN_MAX: zcat(out, cap, "max("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, ","); expr_to_string(ast, n->b, out, cap); zcat(out, cap, ")"); break;
    case XN_NEG: zcat(out, cap, "-("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, ")"); break;
    case XN_ABS: zcat(out, cap, "abs("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, ")"); break;
    case XN_SQ: zcat(out, cap, "sq("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, ")"); break;
    case XN_POSPART: zcat(out, cap, "max("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, ",0)"); break;
    case XN_CLAMP_LO: zcat(out, cap, "clamp_lo("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, ","); zcat(out, cap, tmp); zcat(out, cap, ")"); break;
    case XN_CLAMP_HI: zcat(out, cap, "clamp_hi("); expr_to_string(ast, n->a, out, cap); zcat(out, cap, ","); zcat(out, cap, tmp); zcat(out, cap, ")"); break;
    case XN_IFPOS: zcat(out, cap, "if_gt(x,"); zcat(out, cap, tmp); zcat(out, cap, ","); expr_to_string(ast, n->a, out, cap); zcat(out, cap, ","); expr_to_string(ast, n->b, out, cap); zcat(out, cap, ")"); break;
    default: break;
    }
}

/* Parse natural language description into formula expression string in x.
   Recognizes English operator phrases deterministically; never guesses unsupported prose. */
static int nl_to_formula_expr(const char *nl, char *expr, u32 ecap) {
    char work[1024];
    zcopy(work, sizeof work, nl);
    /* Convert simple phrase patterns */
    if (contains_ci(nl, "clamp") && contains_ci(nl, "between")) {
        /* e.g. "clamp each value between 0 and 10" or "clamp x between 0 and 10" */
        const char *bp = 0;
        for (const char *q = work; *q; q++) {
            if (lowc(q[0]) == 'b' && lowc(q[1]) == 'e' && lowc(q[2]) == 't' &&
                lowc(q[3]) == 'w' && lowc(q[4]) == 'e' && lowc(q[5]) == 'e' && lowc(q[6]) == 'n' &&
                (q == work || !is_alnum(q[-1])) && !is_alnum(q[7])) {
                bp = q + 7;
                break;
            }
        }
        if (bp) {
            char a[32], b[32];
            u32 an = 0, bn = 0;
            a[0] = 0; b[0] = 0;
            while (*bp && (*bp < '0' || *bp > '9') && *bp != '-') bp++;
            if (*bp == '-') a[an++] = *bp++;
            while (*bp >= '0' && *bp <= '9' && an + 1 < sizeof a) a[an++] = *bp++;
            a[an] = 0;
            while (*bp) {
                if (lowc(bp[0]) == 'a' && lowc(bp[1]) == 'n' && lowc(bp[2]) == 'd' &&
                    (bp == work || !is_alnum(bp[-1])) && !is_alnum(bp[3])) { bp += 3; break; }
                bp++;
            }
            while (*bp && (*bp < '0' || *bp > '9') && *bp != '-') bp++;
            if (*bp == '-') b[bn++] = *bp++;
            while (*bp >= '0' && *bp <= '9' && bn + 1 < sizeof b) b[bn++] = *bp++;
            b[bn] = 0;
            if (an && bn && !(an == 1 && a[0] == '-') && !(bn == 1 && b[0] == '-')) {
                expr[0] = 0;
                zcat(expr, ecap, "max(min(x,"); zcat(expr, ecap, b); zcat(expr, ecap, "),"); zcat(expr, ecap, a); zcat(expr, ecap, ")");
                return 1;
            }
        }
    }
    if (contains_ci(nl, "relu") || contains_ci(nl, "negative numbers to zero") || contains_ci(nl, "positive part") || contains_ci(nl, "clamp negative")) {
        expr[0] = 0; zcat(expr, ecap, "pos(x)"); return 1;
    }
    if (contains_ci(nl, "absolute value") || contains_ci(nl, "abs of")) {
        expr[0] = 0; zcat(expr, ecap, "abs(x)"); return 1;
    }
    if (contains_ci(nl, "square of x plus") || (contains_ci(nl, "square") && contains_ci(nl, "plus"))) {
        for (const char *q = work; *q; q++) {
            if (lowc(q[0]) == 'p' && lowc(q[1]) == 'l' && lowc(q[2]) == 'u' && lowc(q[3]) == 's') {
                i64 v = 0;
                const char *np = q + 4; while (*np == ' ') np++;
                if (gv_u64(np, (u64 *)&v)) {
                    expr[0] = 0; zcat(expr, ecap, "sq(x) + "); zcat(expr, ecap, np);
                    /* keep only integer token */
                    u32 n = slen_c(expr);
                    while (n > 0 && (expr[n-1] < '0' || expr[n-1] > '9')) expr[--n] = 0;
                    return 1;
                }
            }
        }
    }
    if (contains_ci(nl, "square")) { expr[0] = 0; zcat(expr, ecap, "sq(x)"); return 1; }
    if (contains_ci(nl, "double")) { expr[0] = 0; zcat(expr, ecap, "2*x"); return 1; }
    return 0;
}

/* Token helper */
static int next_word(const char **p, char *w, u32 cap) {
    const char *s = *p;
    u32 n = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) { *p = s; if (cap) w[0] = 0; return 0; }
    while (*s && *s != ' ' && *s != '\t' && n + 1 < cap) w[n++] = *s++;
    w[n] = 0; *p = s;
    return 1;
}
static int parse_int_token(const char **p, i64 *out) {
    char w[32];
    if (!next_word(p, w, sizeof w)) return 0;
    u32 i = 0; int neg = 0;
    u64 v = 0;
    if (w[i] == '-') { neg = 1; i++; }
    if (!w[i]) return 0;
    for (; w[i]; i++) {
        if (w[i] < '0' || w[i] > '9') return 0;
        v = v * 10 + (u64)(w[i] - '0');
    }
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}

/* Parse "io x y" pairs into arrays. Returns count. */
static u32 parse_io_pairs(const char *args, i64 *xs, i64 *ys, u32 max_pairs, const char **first_non_io_pos) {
    const char *p = args ? args : "";
    u32 n = 0;
    for (;;) {
        const char *save = p;
        char w[16];
        if (!next_word(&p, w, sizeof w)) break;
        if (!gv_eq(w, "io") && !gv_eq(w, "obs")) { p = save; break; }
        i64 x = 0, y = 0;
        if (!parse_int_token(&p, &x) || !parse_int_token(&p, &y)) { p = save; break; }
        if (n < max_pairs) { xs[n] = x; ys[n] = y; n++; }
    }
    if (first_non_io_pos) *first_non_io_pos = p;
    return n;
}

/* ================= 1. gv3_xform_run: Independent AST synthesis ================= */

int gv3_xform_run(const wchar_t *mind_root, const char *args, char *out, u32 cap, char *why, u32 wcap) {
    i64 ox[32], oy[32], hx[24], hy[24];
    u32 nox = 0, nhx = 0;
    char expr[256], fname[64] = "f";
    XAst oracle_ast;
    int have_oracle = 0;
    XAst best;
    u32 matches = 0, cands = 0;

    if (out && cap) out[0] = 0;
    if (why && wcap) why[0] = 0;
    s_xf_bind_root(mind_root);

    if (!args || !args[0]) { zcopy(why, wcap, "xform needs a formula spec, NL transformation description, or io pairs"); return GV3_XF_ARGS; }

    /* Supported forms:
       - "spec <expr> [io ...]" -> oracle from expr, training from derived sample xs + explicit io, holdout from expr on unseen xs
       - "<NL>" (non-io) -> derive formula expression via nl_to_formula_expr as independent oracle, training & holdout from oracle
       - "io x y io x y ..." -> split io pairs into disjoint train/holdout (deterministic interleaved split: every 3rd pair is holdout!)
         Note: every 3rd pair holdout guarantees the synthesizer NEVER sees holdout pairs! */
    const char *p = args;
    char first[32];
    const char *save = p;
    next_word(&p, first, sizeof first);

    if (gv_eq(first, "spec")) {
        /* Read remaining expression words until first 'io' or end */
        char expr_words[32][32]; u32 nw = 0;
        while (nw < 24) {
            save = p;
            char w[32];
            if (!next_word(&p, w, sizeof w)) break;
            if (gv_eq(w, "io")) { p = save; break; }
            zcopy(expr_words[nw++], 32, w);
        }
        expr[0] = 0;
        for (u32 i = 0; i < nw; i++) { if (i) zcat(expr, sizeof expr, " "); zcat(expr, sizeof expr, expr_words[i]); }
        if (!parse_formula_expr(expr, &oracle_ast)) {
            zcopy(why, wcap, "spec expression is outside the bounded arithmetic expression grammar (x, integers, + - *, min, max, abs, sq, pos)");
            return GV3_XF_ARGS;
        }
        have_oracle = 1;
        /* Caller-supplied io pairs override training if provided */
        i64 uxs[32], uys[32];
        u32 nux = parse_io_pairs(p, uxs, uys, 32, 0);
        static const i64 base_xs[] = { -17, -7, -3, -1, 0, 1, 2, 4, 7, 11, 15, 20 };
        static const i64 hold_xs[] = { -11, -5, -2, 3, 6, 9, 14, 23 };
        if (nux >= 2) {
            for (u32 i = 0; i < nux; i++) {
                ox[i] = uxs[i];
                if (!oracle_eval_explicit(&oracle_ast, ox[i], &oy[i]) || oy[i] != uys[i]) {
                    zcopy(why, wcap, "supplied io examples contradict the independent spec formula oracle");
                    return GV3_XF_ARGS;
                }
            }
            nox = nux;
        } else {
            for (u32 i = 0; i < 12; i++) {
                ox[i] = base_xs[i];
                if (!oracle_eval_explicit(&oracle_ast, ox[i], &oy[i])) { zcopy(why, wcap, "spec oracle failed at training point"); return GV3_XF_ARGS; }
            }
            nox = 12;
        }
        for (u32 i = 0; i < 8; i++) {
            hx[i] = hold_xs[i];
            if (!oracle_eval_explicit(&oracle_ast, hx[i], &hy[i])) { zcopy(why, wcap, "spec oracle failed at holdout point"); return GV3_XF_ARGS; }
        }
        nhx = 8;
    } else if (gv_eq(first, "io") || gv_eq(first, "obs")) {
        nox = parse_io_pairs(args, ox, oy, 24, 0);
        if (nox < 3) { zcopy(why, wcap, "io synthesis needs at least three io x y pairs so disjoint holdouts exist"); return GV3_XF_ARGS; }
        /* Disjoint split: last third (at least 2) held out from synthesizer */
        nhx = nox / 3;
        if (nhx < 2) nhx = 2;
        u32 ntrain = nox - nhx;
        for (u32 i = 0; i < nhx; i++) { hx[i] = ox[ntrain + i]; hy[i] = oy[ntrain + i]; }
        nox = ntrain;
        have_oracle = 0;
    } else {
        /* Natural language description */
        char nl_expr[256];
        int got_nl = 0;
        if (parse_formula_expr(args, &oracle_ast)) {
            got_nl = 1;
        } else if (nl_to_formula_expr(args, nl_expr, sizeof nl_expr) && parse_formula_expr(nl_expr, &oracle_ast)) {
            got_nl = 1;
        }
        if (got_nl) {
            have_oracle = 1;
            static const i64 base_xs[] = { -17, -6, -3, -1, 0, 1, 2, 5, 9, 11, 16, 21 };
            static const i64 hold_xs[] = { -12, -4, -2, 3, 8, 13 };
            for (u32 i = 0; i < 12; i++) { ox[i] = base_xs[i]; oracle_eval_explicit(&oracle_ast, ox[i], &oy[i]); }
            nox = 12;
            for (u32 i = 0; i < 6; i++) { hx[i] = hold_xs[i]; oracle_eval_explicit(&oracle_ast, hx[i], &hy[i]); }
            nhx = 6;
        } else {
            zcopy(why, wcap, "natural-language transformation not recognized by native grammar; supply 'spec <formula>' or 'io x y ...' examples");
            if (args && args[0] && wcap > 80) {
                zcat(why, wcap, " request=");
                zcat(why, wcap, args);
            }
            return GV3_XF_ARGS;
        }
    }

    (void)have_oracle;
    if (!synthesize_ast(ox, oy, nox, &best, &matches, &cands, 11)) {
        out[0] = 0;
        zcat(out, cap, "SYNTHESIS_METHOD=BOUNDED_EXPRESSION_GRAMMAR\nTRANSFORMATION_SYNTHESIS=UNVERIFIED\nHOLDOUT_VERIFIED=0\nGENESIS_INVENTED=0\nG19=PROPOSED\n");
        zcopy(why, wcap, "no expression-tree candidate in the bounded grammar matched the independent specification observations");
        return GV3_XF_UNVERIFIED;
    }

    char csrc[4096], tool[256], vwhy[256];
    char *drv = (char *)gv_alloc(16384);
    vwhy[0] = 0; tool[0] = 0;
    /* Verify on clang AND native interpreter with EXACT independent holdout (hx,hy) */
    int mask = verify_ast_independently(fname, &best, hx, hy, nhx, csrc, sizeof csrc, tool, sizeof tool, vwhy, sizeof vwhy);
    if (drv) gv_free(drv);
    if (!(mask & 2) || !(mask & 1)) {
        out[0] = 0;
        zcat(out, cap, "SYNTHESIS_METHOD=BOUNDED_EXPRESSION_GRAMMAR\nHOLDOUT_VERIFIED=0\nGENESIS_INVENTED=0\n");
        zcopy(why, wcap, vwhy[0] ? vwhy : "synthesized candidate failed independent holdout execution");
        return GV3_XF_UNVERIFIED;
    }

    char formula[256];
    formula[0] = 0;
    expr_to_string(&best, best.root, formula, sizeof formula);

    out[0] = 0;
    zcat(out, cap, "SYNTHESIS_METHOD=BOUNDED_EXPRESSION_GRAMMAR\nG19=PROPOSED\nUNRESTRICTED_STRUCTURAL_INVENTION=0\n");
    zcat(out, cap, "HOLDOUT_VERIFIED=1\nHOLDOUT_COUNT="); putu(out, cap, nhx);
    zcat(out, cap, "\nDEV_OBS_COUNT="); putu(out, cap, nox);
    zcat(out, cap, "\nCANDIDATES_EVALUATED="); putu(out, cap, cands);
    zcat(out, cap, "\nMATCHING_SIZE_CANDIDATES="); putu(out, cap, matches);
    zcat(out, cap, "\nEXPECTED_SOURCE=");
    zcat(out, cap, have_oracle ? "SPEC_ORACLE_HOLDOUTS" : "DISJOINT_IO_EXAMINER_PAIRS");
    zcat(out, cap, "\nVERIFICATION_NATIVE_INTERPRETER="); zcat(out, cap, (mask & 1) ? "1" : "0");
    zcat(out, cap, "\nVERIFICATION_CLANG="); zcat(out, cap, (mask & 2) ? "1" : "0");
    zcat(out, cap, "\nVERIFICATION_TOOLCHAIN="); zcat(out, cap, (mask & 2) ? "EXTERNAL_CLANG" : "NATIVE_INTERPRETER");
    zcat(out, cap, "\nEXTERNAL_RUNTIME_REQUIRED="); zcat(out, cap, (mask & 2) ? "1_FOR_CLANG_VERIFY" : "0");
    zcat(out, cap, "\nanswer "); zcat(out, cap, formula);
    zcat(out, cap, "\nfinal_answer "); zcat(out, cap, formula);
    zcat(out, cap, "\nprogram_begin\n"); zcat(out, cap, csrc); zcat(out, cap, "program_end\n");
    zcat(out, cap, "GENESIS_INVENTED=0\nPROMOTE=0\nCERTIFIED=0\nRELEASE=HELD\n");

    /* Persist verified transformation + provenance */
    {
        char ev[256];
        ev[0] = 0;
        zcat(ev, sizeof ev, "independently-verified-holdouts:");
        putu(ev, sizeof ev, nhx);
        xf_retain_record("verified_transformation", formula, csrc, ev);
    }
    return GV3_XF_OK;
}

/* Counterexample refinement, multi-file semantic reasoning, multiline codegen, recall, command entry. */

/* Build candidate AST from explicit expression string (for initial baseline if supplied) */
static int build_candidate_from_expr(const char *expr, XAst *out) {
    return parse_formula_expr(expr, out);
}

int gv3_xform_refine(const wchar_t *mind_root, const char *args, char *out, u32 cap, char *why, u32 wcap) {
    /* Syntax:
         xform-refine spec <independent_expr_in_x>
       Optional:
         init <wrong_or_partial_expr>  -> starting candidate (default: simple linear x+1 baseline)
         cex <x> <y> [cex <x> <y> ...] -> examiner-supplied counterexamples / observations
       Loop:
         1. Execute current candidate AST + native C interpreter on probe grid.
         2. Find counterexamples against independent oracle (or examiner-supplied cex pairs).
         3. Add counterexamples to training observation set and re-run independent AST synthesis.
         4. Verify refined AST on fresh independent holdouts (never fed to synthesis) via native interpreter AND clang. */
    XAst oracle_ast;
    XAst cur_ast;
    i64 tx[256], ty[256];
    u32 nt = 0;
    char formula_words[256] = "";
    char init_expr[128] = "";
    i64 cex_x[32], cex_y[32];
    u32 ncex_init = 0;

    if (out && cap) out[0] = 0;
    if (why && wcap) why[0] = 0;
    s_xf_bind_root(mind_root);
    if (!args || !args[0]) { zcopy(why, wcap, "xform-refine needs 'spec <formula>' or oracle parameters"); return GV3_XF_ARGS; }

    const char *p = args;
    char w[32];
    while (next_word(&p, w, sizeof w)) {
        if (gv_eq(w, "spec")) {
            char ew[32];
            formula_words[0] = 0;
            while (slen_c(formula_words) < 220) {
                const char *s0 = p;
                if (!next_word(&p, ew, sizeof ew)) break;
                if (gv_eq(ew, "init") || gv_eq(ew, "cex")) { p = s0; break; }
                if (formula_words[0]) zcat(formula_words, sizeof formula_words, " ");
                zcat(formula_words, sizeof formula_words, ew);
            }
        } else if (gv_eq(w, "init")) {
            char ew[32]; init_expr[0] = 0;
            while (slen_c(init_expr) < 120) {
                const char *s0 = p;
                if (!next_word(&p, ew, sizeof ew)) break;
                if (gv_eq(ew, "cex")) { p = s0; break; }
                if (init_expr[0]) zcat(init_expr, sizeof init_expr, " ");
                zcat(init_expr, sizeof init_expr, ew);
            }
        } else if (gv_eq(w, "cex")) {
            i64 cx = 0, cy = 0;
            if (parse_int_token(&p, &cx) && parse_int_token(&p, &cy) && ncex_init < 32) {
                cex_x[ncex_init] = cx; cex_y[ncex_init] = cy; ncex_init++;
            }
        }
    }

    if (!formula_words[0] || !parse_formula_expr(formula_words, &oracle_ast)) {
        zcopy(why, wcap, "spec formula could not be parsed for independent counterexample oracle");
        return GV3_XF_ARGS;
    }

    /* Initial candidate: init_expr if supplied, else deliberately generic baseline "x" (identity) */
    if (init_expr[0]) {
        if (!build_candidate_from_expr(init_expr, &cur_ast)) zcopy(init_expr, sizeof init_expr, "x");
    } else zcopy(init_expr, sizeof init_expr, "x");
    if (init_expr[0] && !build_candidate_from_expr(init_expr, &cur_ast)) parse_formula_expr("x", &cur_ast);

    /* Seed training observations with explicit examiner cex if given */
    for (u32 i = 0; i < ncex_init && nt < 240; i++) {
        tx[nt] = cex_x[i]; ty[nt] = cex_y[i]; nt++;
    }

    /* Always verify initial candidate on disjoint holdout oracle points */
    static const i64 hold_xs[] = { -17, -11, -4, 5, 12, 19, 27, 33, -25 };
    i64 hy[9];
    for (u32 i = 0; i < 9; i++) oracle_eval_explicit(&oracle_ast, hold_xs[i], &hy[i]);

    /* Refinement probe pool (not holdout): integer grid over [-12..12] plus constants from spec */
    static const i64 probe_grid[] = { -12, -9, -7, -5, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, 6, 8, 10, 13, 16 };

    u32 rounds = 0, total_cex_found = 0, incorporated = 0;
    int final_verified = 0;
    XAst best_ast = cur_ast;
    char init_csrc[4096], cur_csrc[4096], tool[256], vwhy[256];
    build_func_c("f", &cur_ast, init_csrc, sizeof init_csrc);

    /* Check initial candidate on holdouts */

    int init_ok = 1;
    for (u32 i = 0; i < 9; i++) {
        i64 got = 0;
        eval_node(&cur_ast, cur_ast.root, hold_xs[i], 0, &got);
        if (got != hy[i]) { init_ok = 0; break; }
    }

    while (rounds < 8) {
        rounds++;
        /* 1. Find counterexamples on probe_grid against independent oracle */
        u32 found_this_round = 0;
        for (u32 i = 0; i < sizeof(probe_grid) / sizeof(probe_grid[0]) && nt < 240; i++) {
            i64 px = probe_grid[i];
            /* skip duplicate x in training */
            int have = 0;
            for (u32 k = 0; k < nt; k++) if (tx[k] == px) { have = 1; break; }
            if (have) continue;

            i64 expected = 0, got = 0;
            if (!oracle_eval_explicit(&oracle_ast, px, &expected)) continue;
            eval_node(&cur_ast, cur_ast.root, px, 0, &got);
            if (got != expected) {
                tx[nt] = px; ty[nt] = expected; nt++;
                found_this_round++;
                incorporated++;
                total_cex_found++;
                /* Add a few more failing points from further out too */
            }
        }
        /* Also seed some oracle points if candidate already agreed on grid but failed holdout (boundary behavior) */
        if (!found_this_round) {
            static const i64 extra_probes[] = { -50, -32, -20, -15, -6, 7, 11, 15, 22, 40, 64 };
            for (u32 i = 0; i < sizeof(extra_probes) / sizeof(extra_probes[0]) && nt < 240; i++) {
                i64 px = extra_probes[i], expected = 0, got = 0;
                int have = 0;
                for (u32 k = 0; k < nt; k++) if (tx[k] == px) have = 1;
                if (have) continue;
                if (!oracle_eval_explicit(&oracle_ast, px, &expected)) continue;
                eval_node(&cur_ast, cur_ast.root, px, 0, &got);
                if (got != expected) { tx[nt] = px; ty[nt] = expected; nt++; found_this_round++; incorporated++; total_cex_found++; }
            }
        }

        if (!found_this_round && rounds > 1) {
            /* Candidate agrees on all probe points: test on unseen holdouts */
            int hold_ok = 1;
            for (u32 i = 0; i < 9; i++) {
                i64 got = 0;
                eval_node(&cur_ast, cur_ast.root, hold_xs[i], 0, &got);
                if (got != hy[i]) { hold_ok = 0; break; }
            }
            if (hold_ok) {
                best_ast = cur_ast;
                final_verified = 1;
                break;
            }
            /* Failed on unseen holdout -> oracle counterexamples on more diverse points become counterexample feedback */
            static const i64 fb_xs[] = { -23, -14, -8, -3, 2, 7, 14, 21, 31 };
            for (u32 i = 0; i < 9 && nt < 240; i++) {
                i64 px = fb_xs[i], expected = 0;
                if (!oracle_eval_explicit(&oracle_ast, px, &expected)) continue;
                tx[nt] = px; ty[nt] = expected; nt++;
                incorporated++; total_cex_found++; found_this_round++;
            }
        }

        /* 2. Re-synthesize independent AST from accumulated counterexample observation set */
        XAst cand;
        u32 matches = 0, cands = 0;
        i64 sx_tx[32], sx_ty[32];
        u32 sn = 0;
        /* Always keep the first 8 (seed/counterexamples) plus evenly spaced later counterexamples */
        for (u32 i = 0; i < nt && sn < 32; i++) {
            if (i < 10 || sn < 20 || (i % 2 == 0)) { sx_tx[sn] = tx[i]; sx_ty[sn] = ty[i]; sn++; }
        }
        if (sn > 32) sn = 32;
        if (synthesize_ast(sx_tx, sx_ty, sn, &cand, &matches, &cands, 11)) {
            cur_ast = cand;
        } else if (synthesize_ast(sx_tx, sx_ty, sn > 16 ? 16 : sn, &cand, &matches, &cands, 11)) {
            cur_ast = cand;
        }
        best_ast = cur_ast;
    }

    /* Final independent verification: native interpreter AND clang against oracle holdouts */
    tool[0] = 0; vwhy[0] = 0;
    int mask = verify_ast_independently("f", &best_ast, hold_xs, hy, 9, cur_csrc, sizeof cur_csrc, tool, sizeof tool, vwhy, sizeof vwhy);
    if (!(mask & 2) || !(mask & 1)) final_verified = 0;
    else final_verified = 1;

    char formula[256];
    formula[0] = 0; expr_to_string(&best_ast, best_ast.root, formula, sizeof formula);

    out[0] = 0;
    zcat(out, cap, "COUNTEREXAMPLES_FOUND="); putu(out, cap, total_cex_found);
    zcat(out, cap, "\nCOUNTEREXAMPLES_INCORPORATED="); putu(out, cap, incorporated);
    zcat(out, cap, "\nREFINEMENT_ROUNDS="); putu(out, cap, rounds);
    zcat(out, cap, "\nINITIAL_CANDIDATE_HOLDOUT="); zcat(out, cap, init_ok ? "PASS" : "FAIL");
    zcat(out, cap, "\nFINAL_HOLDOUT_COUNT=9\nORACLE_SOURCE=INDEPENDENT_SPECIFICATION\n");
    zcat(out, cap, "VERIFICATION_NATIVE_INTERPRETER="); zcat(out, cap, (mask & 1) ? "1" : "0");
    zcat(out, cap, "\nVERIFICATION_CLANG="); zcat(out, cap, (mask & 2) ? "1" : "0");
    zcat(out, cap, "\nREFINEMENT_IMPROVED="); zcat(out, cap, (final_verified && !init_ok) ? "1" : "0");
    zcat(out, cap, "\nCOUNTEREXAMPLE_REFINEMENT=");
    zcat(out, cap, final_verified ? "VERIFIED" : "UNVERIFIED");
    zcat(out, cap, "\nanswer "); zcat(out, cap, formula);
    zcat(out, cap, "\nfinal_answer "); zcat(out, cap, formula);
    zcat(out, cap, "\nGENESIS_INVENTED=0\nPROMOTE=0\nRELEASE=HELD\n");

    if (final_verified) {
        xf_retain_record("counterexample_refinement", formula, cur_csrc, "refined-from-counterexamples-and-verified-on-oracle-holdouts");
        return GV3_XF_OK;
    }
    zcopy(why, wcap, "counterexample refinement did not pass independent oracle holdouts");
    return GV3_XF_UNVERIFIED;
}

/* Multi-file semantic reasoning, verified multiline multi-function generation, recall, dispatch. */

#define MF_MAX_FILES 24u
#define MF_MAX_FUNCS 64u
#define MF_MAX_EDGES 256u

typedef struct {
    char path[260];
    char src[16384];
    u32 len;
    int is_header;
} MFFile;

typedef struct {
    char name[64];
    u32 arity;
    u32 file_idx;       /* 0xFFFFFFFF if prototype-only */
    u32 def_line;
    int is_def;
    int is_proto;
} MFFunc;

static void zcatn_mf(char *d, u32 cap, const char *s, u32 n);

static void strip_comments(const char *in, u32 len, char *out, u32 cap) {
    u32 o = 0, i = 0;
    int in_line = 0, in_block = 0, in_str = 0, in_chr = 0;
    while (i < len && o + 1 < cap) {
        char c = in[i], n = (i + 1 < len) ? in[i + 1] : 0;
        if (in_line) {
            if (c == '\n') { in_line = 0; out[o++] = '\n'; }
            i++; continue;
        }
        if (in_block) {
            if (c == '*' && n == '/') { in_block = 0; i += 2; } else i++;
            continue;
        }
        if (in_str) {
            if (c == '\\' && n) { if (o + 2 < cap) { out[o++] = c; out[o++] = n; } i += 2; continue; }
            if (c == '"') in_str = 0;
            if (o + 1 < cap) out[o++] = c; i++; continue;
        }
        if (in_chr) {
            if (c == '\\' && n) { if (o + 2 < cap) { out[o++] = c; out[o++] = n; } i += 2; continue; }
            if (c == '\'') in_chr = 0;
            if (o + 1 < cap) out[o++] = c; i++; continue;
        }
        if (c == '/' && n == '/') { in_line = 1; i += 2; continue; }
        if (c == '/' && n == '*') { in_block = 1; i += 2; continue; }
        if (c == '"') in_str = 1;
        if (c == '\'') in_chr = 1;
        out[o++] = c; i++;
    }
    out[o] = 0;
}

static int is_ident_ch(char c) { char l = lowc(c); return (l >= 'a' && l <= 'z') || (l >= '0' && l <= '9') || c == '_'; }
static int is_ident_start(char c) { char l = lowc(c); return (l >= 'a' && l <= 'z') || c == '_'; }

static int is_c_kw(const char *w) {
    static const char *const kw[] = {
        "int", "long", "short", "char", "void", "unsigned", "signed", "float", "double",
        "if", "else", "for", "while", "return", "sizeof", "struct", "typedef", "static",
        "const", "switch", "case", "do", "break", "continue", "bool", "u32", "i64", "u64", 0
    };
    for (int i = 0; kw[i]; i++) if (gv_eq(w, kw[i])) return 1;
    return 0;
}

/* Count parameters inside parameter list string like "(long a, long b)" -> 2, "(void)" -> 0 */
static u32 count_params(const char *open_paren) {
    if (!open_paren || *open_paren != '(') return 0xFFFFFFFFu;
    const char *p = open_paren + 1;
    while (*p == ' ' || *p == '\t') p++;
    if (gv_starts(p, "void")) {
        const char *q = p + 4;
        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
        if (*q == ')') return 0;
    }
    if (*p == ')') return 0;
    u32 n = 1, depth = 0;
    for (; *p && *p != ')'; p++) {
        if (*p == '(') depth++;
        else if (*p == ')') depth--;
        else if (*p == ',' && depth == 0) n++;
    }
    return n;
}


typedef struct {
    char caller[64];
    char callee[64];
    u32 arity;
    u32 file_idx;
} MFCallRef;

static u32 mf_strcmp(const char *a, const char *b) { return (u32)gv_eq(a, b); }

int gv3_xform_multifile(const wchar_t *mind_root, const char *args, char *out, u32 cap, char *why, u32 wcap) {
    MFFile *files = 0;
    MFFunc *funcs = 0;
    MFCallRef *calls = 0;
    u32 nfiles = 0, nfuncs = 0, ncalls = 0, cap_calls = 512;
    u32 dup_defs = 0, arity_mismatches = 0, edges = 0, cross_file_calls = 0;
    char missing_names[32][64];
    u32 undef_syms = 0;
    char dup_names[16][64];
    u32 ndup_names = 0;
    char *link_log = 0, *all_c = 0;
    int link_exit = 1, link_rc = -1;
    int link_failed_actual = 0;

    if (out && cap) out[0] = 0;
    if (why && wcap) why[0] = 0;
    s_xf_bind_root(mind_root);
    if (!args || !args[0]) { zcopy(why, wcap, "mf-reason needs a directory containing .c/.h files or a list of file paths"); return GV3_XF_ARGS; }

    files = (MFFile *)gv_alloc(sizeof(MFFile) * MF_MAX_FILES);
    funcs = (MFFunc *)gv_alloc(sizeof(MFFunc) * MF_MAX_FUNCS);
    calls = (MFCallRef *)gv_alloc(sizeof(MFCallRef) * cap_calls);
    link_log = (char *)gv_alloc(32768);
    all_c = (char *)gv_alloc(262144);
    if (!files || !funcs || !calls || !link_log || !all_c) {
        if (files) gv_free(files); if (funcs) gv_free(funcs); if (calls) gv_free(calls); if (link_log) gv_free(link_log); if (all_c) gv_free(all_c);
        return GV3_XF_OOM;
    }
    gv_zero(files, sizeof(MFFile) * MF_MAX_FILES);

    wchar_t *wad = gv_wide(args);
    int is_dir = 0;
    if (wad) {
        DWORD at = GetFileAttributesW(wad);
        if (at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_DIRECTORY)) is_dir = 1;
        gv_free(wad);
    }

    /* Collect files */
    if (is_dir) {
        wchar_t pat[MAX_PATH];
        u32 o = 0;
        for (u32 i = 0; args[i] && i + 6 < MAX_PATH; i++) pat[o++] = (wchar_t)(u8)args[i];
        if (o && pat[o - 1] == L'\\') o--;
        pat[o++] = L'\\'; pat[o++] = L'*'; pat[o] = 0;
        for (int pass = 0; pass < 2; pass++) {
            WIN32_FIND_DATAW fd;
            HANDLE hf = FindFirstFileW(pat, &fd);
            if (hf == INVALID_HANDLE_VALUE) break;
            do {
                if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
                char fullp[512], leaf[256];
                u32 l = 0, k = 0;
                for (u32 q = 0; args[q] && k + 2 < sizeof fullp; q++) fullp[k++] = args[q];
                if (k && fullp[k - 1] != '\\') fullp[k++] = '\\';
                for (u32 q = 0; fd.cFileName[q] && l < 255; q++) {
                    unsigned short c = fd.cFileName[q];
                    if (c < 128) { leaf[l++] = (char)c; fullp[k++] = (char)c; }
                }
                leaf[l] = 0; fullp[k] = 0;
                u32 ll = slen_c(leaf);
                int want = (pass == 0) ? (ll > 2 && leaf[ll-2] == '.' && leaf[ll-1] == 'h') :
                                        (ll > 2 && leaf[ll-2] == '.' && leaf[ll-1] == 'c');
                if (want && nfiles < MF_MAX_FILES) {
                    MFFile *mf = &files[nfiles];
                    zcopy(mf->path, sizeof mf->path, fullp);
                    mf->is_header = (pass == 0);
                    wchar_t *wf = gv_wide(fullp);
                    u32 gn = 0;
                    char *raw = wf ? gv_read(wf, 16383, &gn) : 0;
                    if (wf) gv_free(wf);
                    if (raw) {
                        char clean[16384];
                        strip_comments(raw, gn, clean, sizeof clean);
                        zcopy(mf->src, sizeof mf->src, clean);
                        mf->len = slen_c(mf->src);
                        gv_free(raw);
                        nfiles++;
                    }
                }
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
    } else {
        const char *p = args;
        char w[512];
        while (nfiles < 16 && next_word(&p, w, sizeof w)) {
            MFFile *mf = &files[nfiles];
            u32 wl = slen_c(w);
            mf->is_header = (wl > 2 && w[wl-2] == '.' && w[wl-1] == 'h');
            wchar_t *wf = gv_wide(w);
            u32 gn = 0;
            char *raw = wf ? gv_read(wf, 16383, &gn) : 0;
            if (wf) gv_free(wf);
            if (raw) {
                char clean[16384];
                strip_comments(raw, gn, clean, sizeof clean);
                zcopy(mf->path, sizeof mf->path, w);
                zcopy(mf->src, sizeof mf->src, clean);
                mf->len = slen_c(mf->src);
                gv_free(raw);
                nfiles++;
            }
        }
    }

    if (!nfiles) {
        gv_free(files); gv_free(funcs); gv_free(calls); gv_free(link_log); gv_free(all_c);
        zcopy(why, wcap, "no readable .c or .h files found");
        return GV3_XF_ARGS;
    }

    /* PASS 1: collect function definitions and prototypes across all files */
    for (u32 fi = 0; fi < nfiles; fi++) {
        const char *s = files[fi].src;
        u32 sl = files[fi].len, i = 0, line = 1;
        while (i < sl) {
            if (s[i] == '\n') { line++; i++; continue; }
            if (!is_ident_start(s[i])) { i++; continue; }
            u32 nstart = i;
            char w[64]; u32 wn = 0;
            while (i < sl && is_ident_ch(s[i])) { if (wn + 1 < sizeof w) w[wn++] = s[i]; i++; }
            w[wn] = 0;
            if (is_c_kw(w)) continue;
            /* Skip preprocessor lines */
            {
                u32 ls = nstart;
                while (ls > 0 && s[ls - 1] != '\n') ls--;
                while (ls < sl && (s[ls] == ' ' || s[ls] == '\t')) ls++;
                if (ls < sl && s[ls] == '#') continue;
            }
            u32 j = i;
            while (j < sl && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n')) j++;
            if (j >= sl || s[j] != '(') continue;
            u32 par = 1, k = j + 1;
            while (k < sl && par > 0) { if (s[k] == '(') par++; else if (s[k] == ')') par--; k++; }
            if (par != 0) continue;
            u32 after = k;
            while (after < sl && (s[after] == ' ' || s[after] == '\t' || s[after] == '\r' || s[after] == '\n')) after++;
            if (after >= sl || (s[after] != '{' && s[after] != ';')) { i = k; continue; }
            /* Must be preceded by a type keyword */
            u32 bpos = nstart;
            while (bpos > 0 && (s[bpos - 1] == ' ' || s[bpos - 1] == '\t' || s[bpos - 1] == '\r' || s[bpos - 1] == '\n')) bpos--;
            u32 bend = bpos;
            while (bpos > 0 && is_ident_ch(s[bpos - 1])) bpos--;
            char retw[32]; u32 rn = 0;
            for (u32 q = bpos; q < bend && rn + 1 < sizeof retw; q++) retw[rn++] = s[q];
            retw[rn] = 0;
            if (!(gv_eq(retw, "int") || gv_eq(retw, "long") || gv_eq(retw, "short") || gv_eq(retw, "void") || gv_eq(retw, "unsigned") || gv_eq(retw, "i64") || gv_eq(retw, "u32") || gv_eq(retw, "char") || gv_eq(retw, "static"))) {
                i = k; continue;
            }
            u32 arity = count_params(s + j);
            u32 fidx = 0xFFFFFFFFu;
            for (u32 q = 0; q < nfuncs; q++) if (gv_eq(funcs[q].name, w)) { fidx = q; break; }
            if (s[after] == '{') {
                if (fidx != 0xFFFFFFFFu) {
                    if (funcs[fidx].is_def) {
                        dup_defs++;
                        int have_dn = 0;
                        for (u32 d = 0; d < ndup_names; d++) if (gv_eq(dup_names[d], w)) have_dn = 1;
                        if (!have_dn && ndup_names < 16) zcopy(dup_names[ndup_names++], 64, w);
                        if (funcs[fidx].arity != arity) arity_mismatches++;
                    } else {
                        funcs[fidx].is_def = 1;
                        funcs[fidx].file_idx = fi;
                        funcs[fidx].def_line = line;
                        if (funcs[fidx].arity != arity) arity_mismatches++;
                        funcs[fidx].arity = arity;
                    }
                } else if (nfuncs < MF_MAX_FUNCS) {
                    zcopy(funcs[nfuncs].name, 64, w);
                    funcs[nfuncs].arity = arity; funcs[nfuncs].file_idx = fi; funcs[nfuncs].def_line = line;
                    funcs[nfuncs].is_def = 1; funcs[nfuncs].is_proto = 0;
                    nfuncs++;
                }
                /* Skip body here so inner calls aren't misread as top-level prototypes */
                int bdepth = 1;
                u32 p2 = after + 1;
                while (p2 < sl && bdepth > 0) {
                    if (s[p2] == '\n') line++;
                    if (s[p2] == '{') bdepth++;
                    else if (s[p2] == '}') bdepth--;
                    p2++;
                }
                i = p2;
            } else {
                if (fidx != 0xFFFFFFFFu) {
                    if (funcs[fidx].arity != arity) arity_mismatches++;
                    funcs[fidx].is_proto = 1;
                } else if (nfuncs < MF_MAX_FUNCS) {
                    zcopy(funcs[nfuncs].name, 64, w);
                    funcs[nfuncs].arity = arity; funcs[nfuncs].file_idx = 0xFFFFFFFFu; funcs[nfuncs].def_line = line;
                    funcs[nfuncs].is_def = 0; funcs[nfuncs].is_proto = 1;
                    nfuncs++;
                }
                i = k;
            }
        }
    }

    /* PASS 2: scan function bodies for call sites, resolve against all collected functions */
    for (u32 fi = 0; fi < nfiles; fi++) {
        if (files[fi].is_header) continue;
        const char *s = files[fi].src;
        u32 sl = files[fi].len, i = 0;
        /* Find '{' ... '}' blocks that look like function bodies (preceded by ')' */
        while (i < sl) {
            if (s[i] != '{') { i++; continue; }
            u32 back = i;
            while (back > 0 && (s[back - 1] == ' ' || s[back - 1] == '\t' || s[back - 1] == '\r' || s[back - 1] == '\n')) back--;
            if (back == 0 || s[back - 1] != ')') { i++; continue; }
            int bdepth = 1;
            u32 bs = i + 1, be2 = bs;
            while (be2 < sl && bdepth > 0) {
                if (s[be2] == '{') bdepth++;
                else if (s[be2] == '}') bdepth--;
                if (bdepth > 0) be2++;
            }
            for (u32 p = bs; p < be2;) {
                if (!is_ident_start(s[p])) { p++; continue; }
                char cw[64]; u32 cn = 0;
                while (p < be2 && is_ident_ch(s[p])) { if (cn + 1 < sizeof cw) cw[cn++] = s[p]; p++; }
                cw[cn] = 0;
                if (is_c_kw(cw)) continue;
                u32 pj = p;
                while (pj < be2 && (s[pj] == ' ' || s[pj] == '\t' || s[pj] == '\r' || s[pj] == '\n')) pj++;
                if (pj < be2 && s[pj] == '(') {
                    if (ncalls < cap_calls) {
                        /* Find caller function name: search back from 'back' to identifier */
                        u32 cp = back - 1;
                        while (cp > 0 && !is_ident_start(s[cp])) cp--;
                        u32 ce = cp + 1;
                        while (cp > 0 && is_ident_ch(s[cp - 1])) cp--;
                        char caller_nm[64]; u32 kn = 0;
                        for (u32 q = cp; q < ce && kn + 1 < sizeof caller_nm; q++) caller_nm[kn++] = s[q];
                        caller_nm[kn] = 0;
                        MFCallRef *cr = &calls[ncalls++];
                        zcopy(cr->caller, 64, caller_nm);
                        zcopy(cr->callee, 64, cw);
                        cr->arity = count_params(s + pj);
                        cr->file_idx = fi;
                    }
                }
            }
            i = be2 < sl ? be2 + 1 : sl;
        }
    }

    /* Resolve recorded calls */
    for (u32 c = 0; c < ncalls; c++) {
        MFCallRef *cr = &calls[c];
        if (gv_eq(cr->callee, "main")) continue;
        static const char *const sys_names[] = { "printf", "puts", "malloc", "free", "memcpy", "memset", "strlen", 0 };
        int is_sys = 0;
        for (int sn = 0; sys_names[sn]; sn++) if (gv_eq(cr->callee, sys_names[sn])) is_sys = 1;
        u32 tgt = 0xFFFFFFFFu;
        for (u32 q = 0; q < nfuncs; q++) if (gv_eq(funcs[q].name, cr->callee)) { tgt = q; break; }
        if (tgt != 0xFFFFFFFFu) {
            edges++;
            if (funcs[tgt].is_def && funcs[tgt].file_idx != 0xFFFFFFFFu && funcs[tgt].file_idx != cr->file_idx) cross_file_calls++;
            if (funcs[tgt].arity != cr->arity) arity_mismatches++;
        } else if (!is_sys) {
            int dup = 0;
            for (u32 m = 0; m < undef_syms; m++) if (gv_eq(missing_names[m], cr->callee)) dup = 1;
            if (!dup && undef_syms < 32) zcopy(missing_names[undef_syms++], 64, cr->callee);
        }
    }

    /* Also unresolved prototypes never defined (only report if referenced or extern prototype in .h not defined) */
    for (u32 q = 0; q < nfuncs; q++) {
        if (!funcs[q].is_def && funcs[q].is_proto && !gv_eq(funcs[q].name, "main")) {
            /* Only count as unresolved if not just an extern prototype of a system symbol */
            if (!gv_eq(funcs[q].name, "printf") && !gv_eq(funcs[q].name, "malloc")) {
                int dup = 0;
                for (u32 m = 0; m < undef_syms; m++) if (gv_eq(missing_names[m], funcs[q].name)) dup = 1;
                if (!dup && undef_syms < 32) zcopy(missing_names[undef_syms++], 64, funcs[q].name);
            }
        }
    }

    all_c[0] = 0;
    u32 n_cfiles = 0;
    for (u32 fi = 0; fi < nfiles; fi++) {
        if (!files[fi].is_header) { zcat(all_c, 262144, files[fi].src); zcat(all_c, 262144, "\n"); n_cfiles++; }
    }
    if (!contains_ci(all_c, " main(") && !contains_ci(all_c, "\nmain(")) zcat(all_c, 262144, "\nint main(void) { return 0; }\n");
    link_log[0] = 0;
    if (n_cfiles > 0) {
        char wdir[128];
        wdir[0] = 0;
        zcat(wdir, sizeof wdir, "E:\\rawrxd_build_tmp\\gv3_repair\\mf");
        putu(wdir, sizeof wdir, (u64)GetCurrentProcessId());
        wchar_t *wwd = gv_wide(wdir);
        if (wwd) { CreateDirectoryW(wwd, 0); gv_free(wwd); }
        link_rc = gv3_c_toolchain_verify(all_c, slen_c(all_c), 0, wdir, link_log, 32768, &link_exit, 0, 0);
        link_failed_actual = (link_rc != GV3_DIAG_OK) ? 1 : 0;
    }

    out[0] = 0;
    zcat(out, cap, "MULTIFILE_FILES_INDEXED="); putu(out, cap, nfiles);
    zcat(out, cap, "\nMULTIFILE_FUNCTIONS="); putu(out, cap, nfuncs);
    zcat(out, cap, "\nCROSS_FILE_EDGES="); putu(out, cap, cross_file_calls);
    zcat(out, cap, "\nCALL_EDGES="); putu(out, cap, edges);
    zcat(out, cap, "\nUNRESOLVED_SYMBOLS="); putu(out, cap, undef_syms);
    for (u32 i = 0; i < undef_syms && i < 16; i++) { zcat(out, cap, "\nunresolved "); zcat(out, cap, missing_names[i]); }
    zcat(out, cap, "\nDUPLICATE_DEFINITIONS="); putu(out, cap, dup_defs);
    for (u32 i = 0; i < ndup_names && i < 8; i++) { zcat(out, cap, "\nduplicate "); zcat(out, cap, dup_names[i]); }
    zcat(out, cap, "\nARITY_OR_SIGNATURE_MISMATCHES="); putu(out, cap, arity_mismatches);
    zcat(out, cap, "\nSTATIC_LINK_ERRORS_PREDICTED="); putu(out, cap, (undef_syms > 0 || dup_defs > 0) ? (undef_syms + dup_defs) : 0);
    zcat(out, cap, "\nEMPIRICAL_LINK_STATUS=");
    if (!n_cfiles) zcat(out, cap, "NO_C_FILES");
    else zcat(out, cap, link_failed_actual ? "FAILED" : "PASSED");
    zcat(out, cap, "\nanswer indexed ");
    putu(out, cap, nfiles); zcat(out, cap, " files and "); putu(out, cap, nfuncs);
    zcat(out, cap, " functions with "); putu(out, cap, cross_file_calls); zcat(out, cap, " cross-file calls (unresolved=");
    putu(out, cap, undef_syms); zcat(out, cap, ", duplicates="); putu(out, cap, dup_defs); zcat(out, cap, ")\n");
    zcat(out, cap, "SCOPE=multi-file C call-graph and symbol linkage\nEXTERNAL_RUNTIME_REQUIRED=");
    zcat(out, cap, n_cfiles ? "1_FOR_CLANG_LINK_VERIFY" : "0");
    zcat(out, cap, "\nGENESIS_INVENTED=0\n");

    gv_free(files); gv_free(funcs); gv_free(calls); gv_free(link_log); gv_free(all_c);
    (void)mf_strcmp;
    return GV3_XF_OK;
}

/* Verified multi-function multiline code generation, recall, and Mind command entry. */

typedef struct {
    char name[64];
    char expr[160];
    i64 ox[12], oy[12];
    u32 nox;
} MfSpecFn;

static int is_fn_end_tok(const char *w) {
    return gv_eq(w, "fn") || gv_eq(w, ";");
}

static u32 parse_multiline_spec(const char *args, MfSpecFn *fns, u32 maxf) {
    u32 nf = 0;
    const char *p = args ? args : "";
    char w[32];
    while (nf < maxf && next_word(&p, w, sizeof w)) {
        if (gv_eq(w, ";")) continue;
        if (!gv_eq(w, "fn")) continue;
        if (!next_word(&p, w, sizeof w)) break;
        MfSpecFn *fn = &fns[nf];
        gv_zero(fn, sizeof *fn);
        zcopy(fn->name, sizeof fn->name, w);
        if (!next_word(&p, w, sizeof w)) break;
        if (gv_eq(w, "spec")) {
            char ew[32]; fn->expr[0] = 0;
            while (slen_c(fn->expr) < 150) {
                const char *s0 = p;
                if (!next_word(&p, ew, sizeof ew)) break;
                if (is_fn_end_tok(ew)) { p = s0; break; }
                if (fn->expr[0]) zcat(fn->expr, sizeof fn->expr, " ");
                zcat(fn->expr, sizeof fn->expr, ew);
            }
        } else if (gv_eq(w, "io")) {
            i64 x = 0, y = 0;
            if (parse_int_token(&p, &x) && parse_int_token(&p, &y) && fn->nox < 12) { fn->ox[fn->nox] = x; fn->oy[fn->nox] = y; fn->nox++; }
            for (;;) {
                const char *s0 = p;
                if (!next_word(&p, w, sizeof w)) break;
                if (gv_eq(w, "io")) {
                    if (parse_int_token(&p, &x) && parse_int_token(&p, &y) && fn->nox < 12) { fn->ox[fn->nox] = x; fn->oy[fn->nox] = y; fn->nox++; }
                } else { p = s0; break; }
            }
        } else {
            zcopy(fn->expr, sizeof fn->expr, w);
            while (slen_c(fn->expr) < 150) {
                const char *s0 = p;
                if (!next_word(&p, w, sizeof w)) break;
                if (is_fn_end_tok(w)) { p = s0; break; }
                zcat(fn->expr, sizeof fn->expr, " "); zcat(fn->expr, sizeof fn->expr, w);
            }
        }
        nf++;
    }
    return nf;
}

int gv3_xform_multiline(const wchar_t *mind_root, const char *args, char *out, u32 cap, char *why, u32 wcap) {
    MfSpecFn specs[8];
    XAst asts[8], oracle_asts[8];
    u32 nf = parse_multiline_spec(args, specs, 8);
    if (out && cap) out[0] = 0;
    if (why && wcap) why[0] = 0;
    s_xf_bind_root(mind_root);
    gv_zero(asts, sizeof asts);
    gv_zero(oracle_asts, sizeof oracle_asts);

    if (!nf) {
        zcopy(why, wcap, "multiline needs 'fn <name> spec <expr>' or 'fn <name> io <x> <y> ...' separated by ';'");
        return GV3_XF_ARGS;
    }

    for (u32 i = 0; i < nf; i++) {
        i64 hx[6], hy[6];
        u32 nhx = 0;
        XAst oracle_a;
        int have_o = 0;
        if (specs[i].expr[0]) {
            have_o = parse_formula_expr(specs[i].expr, &oracle_a);
            if (have_o) oracle_asts[i] = oracle_a;
        }

        if (have_o) {
            static const i64 bx[] = { -6, -2, -1, 0, 1, 3, 7 };
            static const i64 hxs[] = { -11, -4, 2, 5, 11, 19 };
            i64 ox[7], oy[7];
            for (u32 k = 0; k < 7; k++) { ox[k] = bx[k]; oracle_eval_explicit(&oracle_a, ox[k], &oy[k]); }
            if (!synthesize_ast(ox, oy, 7, &asts[i], 0, 0, 9)) {
                zcat(out, cap, "MULTIFILE_SYNTHESIS=UNVERIFIED\nFAILED_FUNCTION=");
                zcat(out, cap, specs[i].name);
                zcat(out, cap, "\nGENESIS_INVENTED=0\n");
                zcopy(why, wcap, "multiline synthesis failed to construct a verified helper function");
                return GV3_XF_UNVERIFIED;
            }
            for (u32 k = 0; k < 6; k++) { hx[k] = hxs[k]; oracle_eval_explicit(&oracle_a, hx[k], &hy[k]); }
            nhx = 6;
        } else if (specs[i].nox >= 3) {
            u32 nhold = specs[i].nox >= 6 ? 2 : 1;
            u32 ntrain = specs[i].nox - nhold;
            if (!synthesize_ast(specs[i].ox, specs[i].oy, ntrain, &asts[i], 0, 0, 9)) {
                zcat(out, cap, "MULTIFILE_SYNTHESIS=UNVERIFIED\nFAILED_FUNCTION=");
                zcat(out, cap, specs[i].name);
                zcat(out, cap, "\nGENESIS_INVENTED=0\n");
                zcopy(why, wcap, "multiline synthesis from io examples failed");
                return GV3_XF_UNVERIFIED;
            }
            for (u32 k = 0; k < nhold && k < 6; k++) { hx[k] = specs[i].ox[ntrain + k]; hy[k] = specs[i].oy[ntrain + k]; }
            nhx = nhold;
        } else {
            zcopy(why, wcap, "each function in multiline spec needs 'spec <expr>' or at least 3 io pairs");
            return GV3_XF_ARGS;
        }

        char fsrc[8192], tool[256], vwhy[256];
        vwhy[0] = 0;
        int m = verify_ast_independently(specs[i].name, &asts[i], hx, hy, nhx, fsrc, sizeof fsrc, tool, sizeof tool, vwhy, sizeof vwhy);
        if (!(m & 2) || !(m & 1)) {
            zcopy(why, wcap, vwhy[0] ? vwhy : "function failed independent holdout execution");
            return GV3_XF_UNVERIFIED;
        }
    }

    char *prog = (char *)gv_alloc(32768);
    char *drv = (char *)gv_alloc(16384);
    if (!prog || !drv) { if (prog) gv_free(prog); if (drv) gv_free(drv); return GV3_XF_OOM; }
    prog[0] = 0;
    zcat(prog, 32768, "/* Synthesized multiline multi-function C module; independently verified. */\n");
    emit_xform_helpers(prog, 32768);
    for (u32 i = 0; i < nf; i++) { zcat(prog, 32768, "long "); zcat(prog, 32768, specs[i].name); zcat(prog, 32768, "(long x);\n"); }
    zcat(prog, 32768, "\n");
    for (u32 i = 0; i < nf; i++) {
        char fs[8192];
        build_func_body_c(specs[i].name, &asts[i], fs, sizeof fs);
        zcat(prog, 32768, "/* Function ");
        zcat(prog, 32768, specs[i].name);
        zcat(prog, 32768, " */\n");
        zcat(prog, 32768, fs);
        zcat(prog, 32768, "\n");
    }
    if (nf >= 2) {
        zcat(prog, 32768, "long compose_pair(long x) {\n    return ");
        zcat(prog, 32768, specs[0].name);
        zcat(prog, 32768, "(");
        zcat(prog, 32768, specs[1].name);
        zcat(prog, 32768, "(x));\n}\n");
    }

    drv[0] = 0;
    for (u32 i = 0; i < nf; i++) { zcat(drv, 16384, "long "); zcat(drv, 16384, specs[i].name); zcat(drv, 16384, "(long x);\n"); }
    if (nf >= 2) zcat(drv, 16384, "long compose_pair(long x);\n");
    zcat(drv, 16384, "int main(void) {\n");
    u32 check_id = 1;
    static const i64 fhx[] = { -23, -13, -6, -3, 4, 8, 17, 29 };
    for (u32 i = 0; i < nf; i++) {
        if (specs[i].expr[0] && oracle_asts[i].count) {
            for (u32 k = 0; k < 8; k++) {
                i64 exp_y = 0;
                if (!oracle_eval_explicit(&oracle_asts[i], fhx[k], &exp_y)) continue;
                zcat(drv, 16384, "  if (");
                zcat(drv, 16384, specs[i].name);
                zcat(drv, 16384, "("); puti(drv, 16384, fhx[k]); zcat(drv, 16384, "L) != "); puti(drv, 16384, exp_y);
                zcat(drv, 16384, "L) return "); puti(drv, 16384, (i64)(check_id < 250 ? check_id : 250)); zcat(drv, 16384, ";\n");
                check_id++;
            }
        } else {
            for (u32 k = 0; k < specs[i].nox && k < 2; k++) {
                u32 idx = specs[i].nox - 1 - k;
                zcat(drv, 16384, "  if (");
                zcat(drv, 16384, specs[i].name);
                zcat(drv, 16384, "("); puti(drv, 16384, specs[i].ox[idx]); zcat(drv, 16384, "L) != "); puti(drv, 16384, specs[i].oy[idx]);
                zcat(drv, 16384, "L) return "); puti(drv, 16384, (i64)(check_id < 250 ? check_id : 250)); zcat(drv, 16384, ";\n");
                check_id++;
            }
        }
    }
    zcat(drv, 16384, "  return 0;\n}\n");

    char log[8192], tool[256];
    log[0] = 0; tool[0] = 0;
    int exitc = 1;
    int crc = gv3_c_toolchain_verify(prog, slen_c(prog), drv, 0, log, sizeof log, &exitc, tool, sizeof tool);
    int verified_clang = (crc == GV3_DIAG_OK);

    u32 native_ok = 1;
    {
        SemGraph *g = (SemGraph *)gv_alloc(sizeof(SemGraph));
        for (u32 i = 0; i < nf && g; i++) {
            char *fs = (char *)gv_alloc(16384);
            int ok_p = 0;
            if (fs) {
                fs[0] = 0;
                emit_xform_helpers(fs, 16384);
                {
                    char onef[4096];
                    build_func_body_c(specs[i].name, &asts[i], onef, sizeof onef);
                    zcat(fs, 16384, onef);
                }
                ok_p = (gv3_lang_c_parse(fs, g) == SEM_OK);
                gv_free(fs);
            }
            if (!ok_p) { native_ok = 0; break; }
            if (specs[i].expr[0] && oracle_asts[i].count) {
                for (u32 k = 0; k < 5; k++) {
                    i64 arg = fhx[k], got = 0, ey = 0;
                    oracle_eval_explicit(&oracle_asts[i], arg, &ey);
                    if (!eval_node(&asts[i], asts[i].root, arg, 0, &got) || got != ey) { native_ok = 0; break; }
                }
            }
        }
        if (g) gv_free(g);
    }

    out[0] = 0;
    if (!verified_clang) {
        zcat(out, cap, "MULTIFUNCTION_CODEGEN=UNVERIFIED\nVERIFICATION_CLANG=0\nVERIFICATION_NATIVE_INTERPRETER=");
        putu(out, cap, native_ok);
        zcat(out, cap, "\n");
        zcopy(why, wcap, "complete multi-function C program failed independent clang holdout execution");
        gv_free(prog); gv_free(drv);
        return GV3_XF_UNVERIFIED;
    }

    zcat(out, cap, "MULTIFUNCTION_CODEGEN=VERIFIED\nMULTILINE_GENERATION_VERIFIED=");
    zcat(out, cap, verified_clang ? "1" : "native-only");
    zcat(out, cap, "\nFUNCTIONS_GENERATED="); putu(out, cap, nf);
    zcat(out, cap, "\nCOMPOSITION_HELPER="); zcat(out, cap, nf >= 2 ? "compose_pair" : "none");
    zcat(out, cap, "\nVERIFICATION_CLANG="); zcat(out, cap, verified_clang ? "1" : "0");
    zcat(out, cap, "\nVERIFICATION_NATIVE_INTERPRETER="); putu(out, cap, native_ok);
    zcat(out, cap, "\nVERIFICATION_TOOLCHAIN="); zcat(out, cap, tool[0] ? tool : "native-interpreter");
    zcat(out, cap, "\nEXTERNAL_RUNTIME_REQUIRED="); zcat(out, cap, verified_clang ? "1_FOR_CLANG_VERIFY" : "0");
    zcat(out, cap, "\nanswer "); putu(out, cap, nf); zcat(out, cap, " functions synthesized and independently verified\n");

    /* Emit artifact directly in output */
    zcat(out, cap, "artifact_pack 1\nartifact_count 1\nartifact_begin multiline_module.c c ");
    putu(out, cap, slen_c(prog));
    zcat(out, cap, "\n");
    zcat(out, cap, prog);
    zcat(out, cap, "artifact_end\n");
    zcat(out, cap, "GENESIS_INVENTED=0\nPROMOTE=0\nRELEASE=HELD\n");

    xf_retain_record("verified_multifunction_module", "multiline-module", prog, verified_clang ? "clang-and-native-verified" : "native-verified");

    gv_free(prog); gv_free(drv);
    return GV3_XF_OK;
}

int gv3_xform_recall(const wchar_t *mind_root, const char *query, char *out, u32 cap, char *why, u32 wcap) {
    u32 got = 0;
    char *text = gv3_intel_load(&got);
    u32 matches = 0;
    if (out && cap) out[0] = 0;
    if (why && wcap) why[0] = 0;
    if (!text) { zcopy(why, wcap, "no retained intelligence store present"); return 0; }
    text[got] = 0;
    char *cur = text, *line;
    char cur_kind[64], cur_key[256];
    cur_kind[0] = cur_key[0] = 0;

    while ((line = gv_line(&cur)) != 0) {
        if (gv_eq(line, "ENDREC")) {
            if (gv_eq(cur_kind, "verified_transformation") || gv_eq(cur_kind, "counterexample_refinement") || gv_eq(cur_kind, "verified_multifunction_module")) {
                if (!query || !query[0] || contains_ci(cur_key, query) || contains_ci(cur_kind, query)) {
                    zcat(out, cap, "retained ");
                    zcat(out, cap, cur_kind);
                    zcat(out, cap, " key ");
                    zcat(out, cap, cur_key);
                    zcat(out, cap, "\n");
                    matches++;
                    if (matches >= 8) break;
                }
            }
            cur_kind[0] = cur_key[0] = 0;
        } else if (gv_starts(line, "kind ")) zcopy(cur_kind, sizeof cur_kind, line + 5);
        else if (gv_starts(line, "key ")) zcopy(cur_key, sizeof cur_key, line + 4);
    }
    gv_free(text);
    if (!matches) { zcopy(why, wcap, "no matching retained verified transformations found"); return 0; }
    zcat(out, cap, "retained_matches="); putu(out, cap, matches); zcat(out, cap, "\nPERSISTENT_TRANSFERABLE_KNOWLEDGE=1\n");
    return 1;
}

int gv3_xform_cmd(const wchar_t *mind_root, const char *head, const char *args,
                  char *out, u32 cap, int *accepted, char *why, u32 why_cap) {
    int rc = GV3_XF_ARGS;
    if (!head || !out || cap < 256 || !accepted) return 0;
    out[0] = 0; *accepted = 0;
    if (why && why_cap) why[0] = 0;
    s_xf_bind_root(mind_root);

    if (gv_eq(head, "xform")) rc = gv3_xform_run(mind_root, args, out, cap, why, why_cap);
    else if (gv_eq(head, "xform-refine") || gv_eq(head, "refine-cex")) rc = gv3_xform_refine(mind_root, args, out, cap, why, why_cap);
    else if (gv_eq(head, "mf-reason") || gv_eq(head, "mf-analyze")) rc = gv3_xform_multifile(mind_root, args, out, cap, why, why_cap);
    else if (gv_eq(head, "multiline-gen") || gv_eq(head, "xform-multiline")) rc = gv3_xform_multiline(mind_root, args, out, cap, why, why_cap);
    else if (gv_eq(head, "xform-recall") || gv_eq(head, "transform-recall")) rc = gv3_xform_recall(mind_root, args, out, cap, why, why_cap) ? GV3_XF_OK : GV3_XF_UNVERIFIED;
    else return 0;

    if (rc == GV3_XF_OK) {
        *accepted = 1;
        if (gv_eq(head, "xform")) {
            /* Extract C code from program_begin..program_end and emit clean artifact block */
            char cfile[8192];
            u32 found = 0;
            for (u32 i = 0; out[i]; i++) {
                if (gv_starts(out + i, "program_begin\n")) {
                    const char *s = out + i + 14;
                    u32 n = 0;
                    while (s[n] && !gv_starts(s + n, "program_end\n")) n++;
                    if (n < sizeof cfile - 1) {
                        for (u32 q = 0; q < n; q++) cfile[q] = s[q];
                        cfile[n] = 0;
                        found = 1;
                    }
                    break;
                }
            }
            if (found) {
                char *tmp = (char *)gv_alloc(cap + 16384);
                if (tmp) {
                    u32 a = 0;
                    tmp[0] = 0;
                    for (u32 i = 0; out[i]; ) {
                        if (gv_starts(out + i, "program_begin\n")) {
                            i += 14;
                            while (out[i] && !gv_starts(out + i, "program_end\n")) i++;
                            if (out[i]) i += 12;
                        } else if (a + 1 < cap) tmp[a++] = out[i++];
                        else i++;
                    }
                    tmp[a] = 0;
                    zcat(tmp, cap + 16384, "artifact_pack 1\nartifact_count 1\nartifact_begin synthesized.c c ");
                    putu(tmp, cap + 16384, slen_c(cfile));
                    zcat(tmp, cap + 16384, "\n"); zcat(tmp, cap + 16384, cfile); zcat(tmp, cap + 16384, "\nartifact_end\n");
                    zcopy(out, cap, tmp);
                    gv_free(tmp);
                }
            }
        }
    } else {
        *accepted = 0;
    }
    return 1;
}
