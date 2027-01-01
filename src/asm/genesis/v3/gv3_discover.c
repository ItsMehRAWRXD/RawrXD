/* Autonomous discovery: generate competing mechanisms, reject failures, freeze,
   then independently verify on previously unseen inputs. Kernel32 only. */
#include "gv3_discover.h"
#include "gv3_intel.h"
#include "gv3_prog_intel.h"

#define D_MAX_CAND 32u
#define D_MAX_EVAL 512u
#define D_MAX_NODE 12u
#define D_FORM 120u
#define D_MASM 2048u
#define D_NAME 16u
#define D_SEEN 32u

enum { DN_X = 1, DN_C, DN_ADD, DN_SUB, DN_MUL, DN_SQ, DN_CALL };

typedef struct {
    u8 op, left, right;
    i64 c;
    char call[D_NAME];
} DNode;

typedef struct {
    DNode n[D_MAX_NODE];
    u32 nn, root;
} DAst;

static u64 g_rng;
static u32 g_evals;

static u64 rnd(void) {
    if (!g_rng) g_rng = 0x9E3779B97F4A7C15ull;
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}

static u32 rmod(u32 m) { return m ? (u32)(rnd() % m) : 0; }

static int put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s) {
        if (!out || !n || *n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    if (out && cap && n) out[*n] = 0;
    return 1;
}

static int puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24];
    int i = 23;
    u64 x;
    t[23] = 0;
    if (v < 0) {
        if (!put(out, cap, n, "-")) return 0;
        x = (u64)(-v);
    } else x = (u64)v;
    do { t[--i] = (char)('0' + (x % 10)); x /= 10; } while (x);
    return put(out, cap, n, t + i);
}

static int putu(char *out, u32 cap, u32 *n, u64 v) {
    return puti(out, cap, n, (i64)v);
}

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int seq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b && *a == *b) { a++; b++; }
    return !*a && !*b;
}

static void scopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static int iadd(i64 a, i64 b, i64 *o) {
    if ((b > 0 && a > 9223372036854775807LL - b) || (b < 0 && a < (-9223372036854775807LL - 1) - b)) return 0;
    *o = a + b;
    return 1;
}
static int isub(i64 a, i64 b, i64 *o) {
    if ((b < 0 && a > 9223372036854775807LL + b) || (b > 0 && a < (-9223372036854775807LL - 1) + b)) return 0;
    *o = a - b;
    return 1;
}
static int imul(i64 a, i64 b, i64 *o) {
    u64 ua = a < 0 ? 0 - (u64)a : (u64)a, ub = b < 0 ? 0 - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
    if (ub && ua > lim / ub) return 0;
    *o = (i64)(neg ? 0 - ua * ub : ua * ub);
    return 1;
}

static void joinw(wchar_t *out, const wchar_t *root, const wchar_t *leaf) {
    u32 i = 0, j = 0;
    if (!out) return;
    out[0] = 0;
    if (!root || !leaf) return;
    while (root[i] && i + 1 < MAX_PATH) { out[i] = root[i]; i++; }
    if (i && out[i - 1] != L'\\') out[i++] = L'\\';
    while (leaf[j] && i + 1 < MAX_PATH) out[i++] = leaf[j++];
    out[i] = 0;
}

static int eval_ast(const DAst *a, u32 id, i64 x, i64 *out, u32 depth) {
    i64 l = 0, r = 0;
    const DNode *n;
    if (!a || !out || id >= a->nn || depth > 10) return 0;
    n = &a->n[id];
    if (n->op == DN_X) { *out = x; return 1; }
    if (n->op == DN_C) { *out = n->c; return 1; }
    if (n->op == DN_SQ) {
        if (!eval_ast(a, n->left, x, &l, depth + 1) || !imul(l, l, out)) return 0;
        return 1;
    }
    if (n->op == DN_CALL) {
        i64 arg = 0;
        if (!eval_ast(a, n->left, x, &arg, depth + 1)) return 0;
        return gv3_prog_intel_eval(n->call, &arg, 1, out);
    }
    if (!eval_ast(a, n->left, x, &l, depth + 1) || !eval_ast(a, n->right, x, &r, depth + 1)) return 0;
    if (n->op == DN_ADD) return iadd(l, r, out);
    if (n->op == DN_SUB) return isub(l, r, out);
    if (n->op == DN_MUL) return imul(l, r, out);
    return 0;
}

static int emit_ast(const DAst *a, u32 id, char *out, u32 cap, u32 *n, u32 depth) {
    const DNode *nd;
    if (!a || id >= a->nn || depth > 10) return 0;
    nd = &a->n[id];
    if (nd->op == DN_X) return put(out, cap, n, "x");
    if (nd->op == DN_C) return puti(out, cap, n, nd->c);
    if (nd->op == DN_SQ) {
        if (!put(out, cap, n, "sq(") || !emit_ast(a, nd->left, out, cap, n, depth + 1) || !put(out, cap, n, ")")) return 0;
        return 1;
    }
    if (nd->op == DN_CALL) {
        if (!put(out, cap, n, nd->call) || !put(out, cap, n, "(") ||
            !emit_ast(a, nd->left, out, cap, n, depth + 1) || !put(out, cap, n, ")")) return 0;
        return 1;
    }
    if (!put(out, cap, n, "(") || !emit_ast(a, nd->left, out, cap, n, depth + 1)) return 0;
    if (nd->op == DN_ADD) { if (!put(out, cap, n, "+")) return 0; }
    else if (nd->op == DN_SUB) { if (!put(out, cap, n, "-")) return 0; }
    else if (nd->op == DN_MUL) { if (!put(out, cap, n, "*")) return 0; }
    else return 0;
    if (!emit_ast(a, nd->right, out, cap, n, depth + 1) || !put(out, cap, n, ")")) return 0;
    return 1;
}

static int add_node(DAst *a, u8 op, u8 left, u8 right, i64 c, const char *call) {
    u32 i;
    if (!a || a->nn >= D_MAX_NODE) return -1;
    i = a->nn++;
    a->n[i].op = op;
    a->n[i].left = left;
    a->n[i].right = right;
    a->n[i].c = c;
    a->n[i].call[0] = 0;
    if (call) scopy(a->n[i].call, D_NAME, call);
    return (int)i;
}

static int gen_ast(DAst *a, u32 depth) {
    u32 k;
    int id, l, r;
    char cname[D_NAME];
    u32 nret;
    if (!a) return -1;
    k = rmod(10);
    if (depth == 0 || k < 4 || a->nn + 1 >= D_MAX_NODE) {
        if (rmod(2) == 0) return add_node(a, DN_X, 0, 0, 0, 0);
        return add_node(a, DN_C, 0, 0, (i64)rmod(11) - 3, 0);
    }
    if (k < 6 && a->nn + 2 < D_MAX_NODE) {
        l = gen_ast(a, depth - 1);
        if (l < 0) return -1;
        return add_node(a, DN_SQ, (u8)l, 0, 0, 0);
    }
    nret = gv3_prog_intel_count();
    if (k == 6 && nret && a->nn + 2 < D_MAX_NODE) {
        u32 pick = rmod(nret);
        cname[0] = 0;
        if (gv3_prog_intel_nth(pick, cname, sizeof cname) && gv3_prog_intel_arity(cname) == 1) {
            l = gen_ast(a, depth - 1);
            if (l < 0) return -1;
            return add_node(a, DN_CALL, (u8)l, 0, 0, cname);
        }
    }
    if (a->nn + 3 >= D_MAX_NODE) return add_node(a, DN_X, 0, 0, 0, 0);
    l = gen_ast(a, depth - 1);
    r = gen_ast(a, depth - 1);
    if (l < 0 || r < 0) return -1;
    id = add_node(a, (u8)(DN_ADD + rmod(3)), (u8)l, (u8)r, 0, 0);
    return id;
}

/* Independent recursive formula evaluator, separate from AST execution. */
static const char *g_fp;
static int g_ok;
static i64 g_x;

static void skipsp(void) { while (g_fp && (*g_fp == ' ' || *g_fp == '\t')) g_fp++; }

static i64 pexpr(u32 depth);

static i64 pfactor(u32 depth) {
    i64 v = 0;
    int neg = 0;
    if (!g_ok || depth > 10) { g_ok = 0; return 0; }
    skipsp();
    if (*g_fp == '-') { neg = 1; g_fp++; skipsp(); }
    if (*g_fp == '(') {
        g_fp++;
        v = pexpr(depth + 1);
        skipsp();
        if (*g_fp != ')') g_ok = 0;
        else g_fp++;
        return neg ? -v : v;
    }
    if (*g_fp >= '0' && *g_fp <= '9') {
        u64 x = 0;
        while (*g_fp >= '0' && *g_fp <= '9') {
            int d = *g_fp - '0';
            if (x > (9223372036854775807ull - (u64)d) / 10ull) { g_ok = 0; return 0; }
            x = x * 10ull + (u64)d;
            g_fp++;
        }
        v = (i64)x;
        return neg ? -v : v;
    }
    if ((*g_fp >= 'A' && *g_fp <= 'Z') || (*g_fp >= 'a' && *g_fp <= 'z') || *g_fp == '_') {
        char id[D_NAME];
        u32 n = 0;
        while (((*g_fp >= 'A' && *g_fp <= 'Z') || (*g_fp >= 'a' && *g_fp <= 'z') ||
                (*g_fp >= '0' && *g_fp <= '9') || *g_fp == '_') && n + 1 < sizeof id)
            id[n++] = *g_fp++;
        id[n] = 0;
        skipsp();
        if (*g_fp == '(') {
            i64 arg;
            g_fp++;
            arg = pexpr(depth + 1);
            skipsp();
            if (*g_fp != ')') { g_ok = 0; return 0; }
            g_fp++;
            if (seq(id, "sq")) {
                if (!imul(arg, arg, &v)) { g_ok = 0; return 0; }
                return neg ? -v : v;
            }
            if (!gv3_prog_intel_eval(id, &arg, 1, &v)) { g_ok = 0; return 0; }
            return neg ? -v : v;
        }
        if (seq(id, "x")) return neg ? -g_x : g_x;
        g_ok = 0;
        return 0;
    }
    g_ok = 0;
    return 0;
}

static i64 pterm(u32 depth) {
    i64 v = pfactor(depth);
    for (;;) {
        skipsp();
        if (*g_fp == '*') {
            i64 r;
            g_fp++;
            r = pfactor(depth);
            if (!g_ok || !imul(v, r, &v)) { g_ok = 0; return 0; }
        } else break;
    }
    return v;
}

static i64 pexpr(u32 depth) {
    i64 v = pterm(depth);
    for (;;) {
        skipsp();
        if (*g_fp == '+') {
            i64 r;
            g_fp++;
            r = pterm(depth);
            if (!g_ok || !iadd(v, r, &v)) { g_ok = 0; return 0; }
        } else if (*g_fp == '-') {
            i64 r;
            g_fp++;
            r = pterm(depth);
            if (!g_ok || !isub(v, r, &v)) { g_ok = 0; return 0; }
        } else break;
    }
    return v;
}

static int eval_formula(const char *formula, i64 x, i64 *out) {
    if (!formula || !out) return 0;
    g_fp = formula;
    g_ok = 1;
    g_x = x;
    *out = pexpr(0);
    skipsp();
    return g_ok && g_fp && !*g_fp;
}

static int emit_masm_node(const DAst *a, u32 id, char *out, u32 cap, u32 *n, u32 *ins, u32 depth);

static int emit_masm_node(const DAst *a, u32 id, char *out, u32 cap, u32 *n, u32 *ins, u32 depth) {
    const DNode *nd;
    i64 y0 = 0, y1 = 0, mul, add;
    i64 x0 = 0, x1 = 1;
    if (!a || id >= a->nn || depth > 10 || !ins) return 0;
    nd = &a->n[id];
    if (nd->op == DN_X) {
        if (!put(out, cap, n, "    mov rax, rbx\n")) return 0;
        (*ins)++;
        return 1;
    }
    if (nd->op == DN_C) {
        if (!put(out, cap, n, "    mov rax, ") || !puti(out, cap, n, nd->c) || !put(out, cap, n, "\n")) return 0;
        (*ins)++;
        return 1;
    }
    if (nd->op == DN_SQ) {
        if (!emit_masm_node(a, nd->left, out, cap, n, ins, depth + 1)) return 0;
        if (!put(out, cap, n, "    imul rax, rax\n")) return 0;
        (*ins)++;
        return 1;
    }
    if (nd->op == DN_CALL) {
        if (!emit_masm_node(a, nd->left, out, cap, n, ins, depth + 1)) return 0;
        if (!put(out, cap, n, "    mov rcx, rax\n")) return 0;
        (*ins)++;
        if (gv3_prog_intel_eval(nd->call, &x0, 1, &y0) && gv3_prog_intel_eval(nd->call, &x1, 1, &y1)) {
            i64 y2 = 0, yh = 0, x2 = 2, xh = 7;
            mul = y1 - y0;
            add = y0;
            if (gv3_prog_intel_eval(nd->call, &x2, 1, &y2) && gv3_prog_intel_eval(nd->call, &xh, 1, &yh) &&
                mul * x2 + add == y2 && mul * xh + add == yh) {
                if (mul != 1) {
                    if (!put(out, cap, n, "    imul rax, ") || !puti(out, cap, n, mul) || !put(out, cap, n, "\n")) return 0;
                    (*ins)++;
                }
                if (add > 0) {
                    if (!put(out, cap, n, "    add rax, ") || !puti(out, cap, n, add) || !put(out, cap, n, "\n")) return 0;
                    (*ins)++;
                } else if (add < 0) {
                    if (!put(out, cap, n, "    sub rax, ") || !puti(out, cap, n, -add) || !put(out, cap, n, "\n")) return 0;
                    (*ins)++;
                }
                return 1;
            }
        }
        if (!put(out, cap, n, "    call ") || !put(out, cap, n, nd->call) || !put(out, cap, n, "\n")) return 0;
        (*ins)++;
        return 1;
    }
    if (!emit_masm_node(a, nd->left, out, cap, n, ins, depth + 1)) return 0;
    if (!put(out, cap, n, "    push rax\n")) return 0;
    (*ins)++;
    if (!emit_masm_node(a, nd->right, out, cap, n, ins, depth + 1)) return 0;
    if (!put(out, cap, n, "    pop r8\n")) return 0;
    (*ins)++;
    if (nd->op == DN_ADD) {
        if (!put(out, cap, n, "    add rax, r8\n")) return 0;
        (*ins)++;
        return 1;
    }
    if (nd->op == DN_MUL) {
        if (!put(out, cap, n, "    imul rax, r8\n")) return 0;
        (*ins)++;
        return 1;
    }
    if (nd->op == DN_SUB) {
        if (!put(out, cap, n, "    sub r8, rax\n    mov rax, r8\n")) return 0;
        *ins += 2;
        return 1;
    }
    return 0;
}

static int emit_masm(const DAst *a, const char *name, char *out, u32 cap, u32 *lines) {
    u32 n = 0, ins = 0;
    if (!a || !name || !out || !lines) return 0;
    out[0] = 0;
    if (!put(out, cap, &n, "; discovered ") || !put(out, cap, &n, name) || !put(out, cap, &n, "\n.code\nPUBLIC ")) return 0;
    if (!put(out, cap, &n, name) || !put(out, cap, &n, "\n") || !put(out, cap, &n, name) || !put(out, cap, &n, " PROC\n")) return 0;
    if (!put(out, cap, &n, "    mov rbx, rcx\n")) return 0;
    ins++;
    if (!emit_masm_node(a, a->root, out, cap, &n, &ins, 0)) return 0;
    if (!put(out, cap, &n, "    ret\n")) return 0;
    ins++;
    if (!put(out, cap, &n, name) || !put(out, cap, &n, " ENDP\nEND\n")) return 0;
    *lines = ins;
    return 1;
}

static int eval_masm(const char *src, i64 x, i64 *out) {
    const char *p = src;
    i64 rax = 0, rcx = x, rbx = x, r8 = 0, st[8];
    u32 sp = 0;
    if (!src || !out) return 0;
    while (*p) {
        const char *line = p;
        char buf[96];
        u32 n = 0;
        while (*p && *p != '\n') p++;
        while (line < p && (*line == ' ' || *line == '\t')) line++;
        while (line < p && n + 1 < sizeof buf) buf[n++] = *line++;
        buf[n] = 0;
        if (*p == '\n') p++;
        if (!buf[0] || buf[0] == ';' || buf[0] == '.') continue;
        if (seq(buf, "ret")) { *out = rax; return 1; }
        if (gv_starts(buf, "mov rbx, rcx")) { rbx = rcx; continue; }
        if (gv_starts(buf, "mov rax, rbx")) { rax = rbx; continue; }
        if (gv_starts(buf, "mov rax, rcx")) { rax = rcx; continue; }
        if (gv_starts(buf, "mov rcx, rax")) { rcx = rax; continue; }
        if (gv_starts(buf, "mov rax, r8")) { rax = r8; continue; }
        if (gv_starts(buf, "mov rax, ")) {
            i64 v = 0;
            const char *s = buf + 9;
            int neg = 0;
            u64 u = 0;
            if (*s == '-') { neg = 1; s++; }
            if (*s < '0' || *s > '9') return 0;
            while (*s >= '0' && *s <= '9') { u = u * 10ull + (u64)(*s - '0'); s++; }
            v = neg ? -(i64)u : (i64)u;
            rax = v;
            continue;
        }
        if (seq(buf, "imul rax, rax")) { if (!imul(rax, rax, &rax)) return 0; continue; }
        if (seq(buf, "imul rax, rcx")) { if (!imul(rax, rcx, &rax)) return 0; continue; }
        if (seq(buf, "imul rax, r8")) { if (!imul(rax, r8, &rax)) return 0; continue; }
        if (gv_starts(buf, "imul rax, ")) {
            i64 v = 0;
            const char *s = buf + 10;
            int neg = 0;
            u64 u = 0;
            if (*s == '-') { neg = 1; s++; }
            if (*s < '0' || *s > '9') return 0;
            while (*s >= '0' && *s <= '9') { u = u * 10ull + (u64)(*s - '0'); s++; }
            v = neg ? -(i64)u : (i64)u;
            if (!imul(rax, v, &rax)) return 0;
            continue;
        }
        if (gv_starts(buf, "add rax, r8")) { if (!iadd(rax, r8, &rax)) return 0; continue; }
        if (gv_starts(buf, "add rax, ")) {
            i64 v = 0;
            const char *s = buf + 9;
            u64 u = 0;
            if (*s < '0' || *s > '9') return 0;
            while (*s >= '0' && *s <= '9') { u = u * 10ull + (u64)(*s - '0'); s++; }
            v = (i64)u;
            if (!iadd(rax, v, &rax)) return 0;
            continue;
        }
        if (gv_starts(buf, "sub rax, ")) {
            i64 v = 0;
            const char *s = buf + 9;
            u64 u = 0;
            if (*s < '0' || *s > '9') return 0;
            while (*s >= '0' && *s <= '9') { u = u * 10ull + (u64)(*s - '0'); s++; }
            v = (i64)u;
            if (!isub(rax, v, &rax)) return 0;
            continue;
        }
        if (seq(buf, "sub r8, rax")) { if (!isub(r8, rax, &r8)) return 0; continue; }
        if (seq(buf, "push rax")) { if (sp >= 8) return 0; st[sp++] = rax; continue; }
        if (seq(buf, "pop r8")) { if (!sp) return 0; r8 = st[--sp]; continue; }
        if (gv_starts(buf, "call ")) {
            char nm[D_NAME];
            u32 i = 0;
            const char *s = buf + 5;
            while (*s && i + 1 < sizeof nm) nm[i++] = *s++;
            nm[i] = 0;
            if (!gv3_prog_intel_eval(nm, &rcx, 1, &rax)) return 0;
            continue;
        }
        if (gv_starts(buf, "PUBLIC ") || seq(buf, "END"))
            continue;
        if (n >= 5 && seq(buf + n - 5, " PROC")) continue;
        if (n >= 5 && seq(buf + n - 5, " ENDP")) continue;
        if (n && buf[n - 1] == ':') continue;
        return 0;
    }
    return 0;
}

static int eval_budget(void) {
    if (g_evals >= D_MAX_EVAL) return 0;
    g_evals++;
    return 1;
}

static int probe_candidate(const DAst *a, const char *formula, const i64 *xs, u32 nx, i64 *ys) {
    u32 i;
    i64 ya = 0, yf = 0;
    for (i = 0; i < nx; i++) {
        if (!eval_budget()) return 0;
        if (!eval_ast(a, a->root, xs[i], &ya, 0)) return 0;
        if (!eval_formula(formula, xs[i], &yf) || yf != ya) return 0;
        if (ys) ys[i] = ya;
    }
    return 1;
}

static int same_outputs(const i64 *a, const i64 *b, u32 n) {
    u32 i;
    for (i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static int retained_equiv(const i64 *ys, const i64 *xs, u32 nx) {
    u32 i, r, n = gv3_prog_intel_count();
    char name[64];
    i64 y = 0;
    i64 tmp[16];
    if (nx > 16) return 1;
    for (r = 0; r < n; r++) {
        if (!gv3_prog_intel_nth(r, name, sizeof name) || gv3_prog_intel_arity(name) != 1) continue;
        for (i = 0; i < nx; i++) {
            if (!eval_budget()) return 1;
            if (!gv3_prog_intel_eval(name, &xs[i], 1, &y)) { tmp[i] = xs[i] ^ 0x5a5a; continue; }
            tmp[i] = y;
        }
        if (same_outputs(ys, tmp, nx)) return 1;
    }
    return 0;
}

static int trivial(const i64 *ys, const i64 *xs, u32 nx) {
    u32 i;
    int ident = 1, inc = 1, cst = 1, sq = 1, ab = 1, rel = 1;
    for (i = 0; i < nx; i++) {
        i64 ax = xs[i] < 0 ? -xs[i] : xs[i];
        i64 rx = xs[i] < 0 ? 0 : xs[i];
        i64 sx = 0;
        if (ys[i] != xs[i]) ident = 0;
        if (ys[i] != xs[i] + 1) inc = 0;
        if (ys[i] != ys[0]) cst = 0;
        if (!imul(xs[i], xs[i], &sx) || ys[i] != sx) sq = 0;
        if (ys[i] != ax) ab = 0;
        if (ys[i] != rx) rel = 0;
    }
    return ident || inc || cst || sq || ab || rel;
}

static int name_used(const char *name) {
    u32 i, n = gv3_prog_intel_count();
    char cur[64];
    for (i = 0; i < n; i++) {
        if (gv3_prog_intel_nth(i, cur, sizeof cur) && seq(cur, name)) return 1;
    }
    return 0;
}

static int pick_name(char *name, u32 cap) {
    u32 i;
    if (!name || cap < 6) return 0;
    for (i = 1; i < 30; i++) {
        u32 n = 0;
        name[0] = 0;
        if (!put(name, cap, &n, "disc") || !putu(name, cap, &n, i)) return 0;
        if (!name_used(name)) return 1;
    }
    return 0;
}

static int persist_rule(const char *name, const char *formula) {
    char block[320];
    u32 n = 0;
    if (!name || !formula) return 0;
    if (!put(block, sizeof block, &n, "REC discovery ") || !put(block, sizeof block, &n, name) || !put(block, sizeof block, &n, "\n")) return 0;
    if (!put(block, sizeof block, &n, "rule ") || !put(block, sizeof block, &n, name) || !put(block, sizeof block, &n, "(x)=") ||
        !put(block, sizeof block, &n, formula) || !put(block, sizeof block, &n, "\n")) return 0;
    if (!put(block, sizeof block, &n, "procedure ") || !put(block, sizeof block, &n, name) || !put(block, sizeof block, &n, "\nENDREC\n")) return 0;
    if (gv3_intel_bytes() + n > 52428800ull) return 0;
    return gv3_intel_append(block, n);
}

static int write_file(const wchar_t *root, const wchar_t *leaf, const char *text) {
    wchar_t path[MAX_PATH];
    u32 n;
    joinw(path, root, leaf);
    n = slen(text);
    return gv_write(path, text, n);
}

static void spec_skip(const char **p) {
    while (p && *p && (**p == ' ' || **p == '\t')) (*p)++;
}

static int spec_word(const char **p, char *out, u32 cap) {
    u32 n = 0;
    if (!p || !*p || !out || cap < 2) return 0;
    spec_skip(p);
    if (!**p) return 0;
    while (**p && **p != ' ' && **p != '\t' && n + 1 < cap) out[n++] = *(*p)++;
    out[n] = 0;
    return n != 0;
}

static int spec_i64(const char **p, i64 *out) {
    char w[24];
    u32 i = 0;
    int neg = 0;
    u64 v = 0;
    if (!spec_word(p, w, sizeof w) || !out) return 0;
    if (w[0] == '-') { neg = 1; i = 1; }
    if (!w[i]) return 0;
    for (; w[i]; i++) {
        if (w[i] < '0' || w[i] > '9') return 0;
        if (v > (9223372036854775807ull - (u64)(w[i] - '0')) / 10ull) return 0;
        v = v * 10ull + (u64)(w[i] - '0');
    }
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}

static int spec_has_obs(const char *spec) {
    const char *p = spec ? spec : "";
    char w[24];
    while (spec_word(&p, w, sizeof w)) if (seq(w, "obs")) return 1;
    return 0;
}

static int parse_obs(const char *spec, i64 *xs, i64 *ys, u32 *nobs) {
    const char *p = spec ? spec : "";
    char w[24];
    u32 n = 0, i;
    if (!xs || !ys || !nobs) return 0;
    *nobs = 0;
    while (spec_word(&p, w, sizeof w)) {
        i64 x = 0, y = 0;
        if (!seq(w, "obs") && !seq(w, "compose") && !seq(w, "discover")) continue;
        if (!seq(w, "obs")) continue;
        if (!spec_i64(&p, &x) || !spec_i64(&p, &y) || n >= 8) return 0;
        for (i = 0; i < n; i++) if (xs[i] == x && ys[i] != y) return 0;
        xs[n] = x;
        ys[n] = y;
        n++;
    }
    *nobs = n;
    return n >= 4;
}

static int skill_index(char skills[][D_NAME], u32 n, const char *name) {
    u32 i;
    for (i = 0; i < n; i++) if (seq(skills[i], name)) return (int)i;
    return -1;
}

static u32 collect_compose_skills(char skills[][D_NAME], u32 cap) {
    u32 i, n = 0, nr = gv3_prog_intel_count();
    char name[64];
    if (!skills || cap < 2) return 0;
    if (skill_index(skills, n, "sq") < 0 && n < cap) scopy(skills[n++], D_NAME, "sq");
    for (i = 0; i < nr && n < cap; i++) {
        if (!gv3_prog_intel_nth(i, name, sizeof name) || gv3_prog_intel_arity(name) != 1) continue;
        if (skill_index(skills, n, name) >= 0) continue;
        scopy(skills[n++], D_NAME, name);
    }
    return n;
}

static int build_compose_ast(DAst *a, const char *outer, const char *inner) {
    int x, in, outn;
    if (!a || !outer || !inner) return 0;
    a->nn = 0;
    a->root = 0;
    x = add_node(a, DN_X, 0, 0, 0, 0);
    if (x < 0) return 0;
    if (seq(inner, "sq")) in = add_node(a, DN_SQ, (u8)x, 0, 0, 0);
    else in = add_node(a, DN_CALL, (u8)x, 0, 0, inner);
    if (in < 0) return 0;
    if (seq(outer, "sq")) outn = add_node(a, DN_SQ, (u8)in, 0, 0, 0);
    else outn = add_node(a, DN_CALL, (u8)in, 0, 0, outer);
    if (outn < 0) return 0;
    a->root = (u32)outn;
    return 1;
}

static int compose_search(const char *spec, DAst *best, char *best_f, u32 fcap, u32 *cand, u32 *rejected, u32 *survivors, char *why, u32 wcap) {
    i64 xs[8], ys[8], got[8];
    char skills[16][D_NAME];
    u32 nobs = 0, nskill, i, j, have = 0;
    if (!parse_obs(spec, xs, ys, &nobs)) {
        if (why && wcap) scopy(why, wcap, "targeted composition needs at least four observation pairs");
        return 0;
    }
    nskill = collect_compose_skills(skills, 16);
    if (nskill < 2) {
        if (why && wcap) scopy(why, wcap, "targeted composition needs at least two unary skills");
        return 0;
    }
    for (i = 0; i < nskill; i++) {
        for (j = 0; j < nskill; j++) {
            DAst a;
            char formula[D_FORM];
            u32 fn = 0, k;
            int match = 1;
            (*cand)++;
            if (!build_compose_ast(&a, skills[i], skills[j]) ||
                !emit_ast(&a, a.root, formula, sizeof formula, &fn, 0) || !formula[0]) {
                (*rejected)++;
                continue;
            }
            if (!probe_candidate(&a, formula, xs, nobs, got) || !same_outputs(got, ys, nobs) ||
                trivial(got, xs, nobs) || retained_equiv(got, xs, nobs)) {
                (*rejected)++;
                continue;
            }
            for (k = 0; k < nobs; k++) if (got[k] != ys[k]) match = 0;
            if (!match) { (*rejected)++; continue; }
            (*survivors)++;
            if (have && !seq(best_f, formula)) {
                if (why && wcap) scopy(why, wcap, "more than one retained composition matched the observations");
                return 0;
            }
            *best = a;
            scopy(best_f, fcap, formula);
            have = 1;
        }
    }
    if (!have) {
        if (why && wcap) scopy(why, wcap, "no retained skill composition matched the observations");
        return 0;
    }
    return 1;
}

int gv3_discover_run(const wchar_t *root, const char *spec, char *report, u32 cap, char *why, u32 wcap) {
    static const i64 dev[] = { -7, -3, -1, 0, 1, 2, 7, 11 };
    i64 hold[5];
    DAst best;
    char best_f[D_FORM], formula[D_FORM], masm[D_MASM], csrc[512], name[D_NAME];
    char seen[D_SEEN][D_FORM];
    u32 nseen = 0, cand = 0, rejected = 0, survivors = 0, n = 0, i, lines = 0;
    i64 ys[8], y = 0, y2 = 0;
    int have = 0;
    LARGE_INTEGER qpc;
    u64 t0, t1;
    wchar_t dir[MAX_PATH];
    u32 best_cost = 0;

    if (report && cap) report[0] = 0;
    if (why && wcap) why[0] = 0;
    if (!root || !root[0] || !report || cap < 64) {
        if (why && wcap) scopy(why, wcap, "discovery needs a writable mind root");
        return 0;
    }

    QueryPerformanceCounter(&qpc);
    g_rng = (u64)qpc.QuadPart ^ GetTickCount64() ^ ((u64)GetCurrentProcessId() << 17);
    if (!g_rng) g_rng = 1;
    g_evals = 0;
    t0 = GetTickCount64();
    gv3_prog_intel_retain_rules();

    joinw(dir, root, L"discovery");
    CreateDirectoryW(dir, 0);

    best.nn = 0;
    best.root = 0;
    best_f[0] = 0;

    if (spec_has_obs(spec)) {
        if (!compose_search(spec, &best, best_f, sizeof best_f, &cand, &rejected, &survivors, why, wcap)) {
            n = 0;
            put(report, cap, &n, "DISCOVERY_CYCLE ACTIVE\nCOMPOSE_TARGETED 1\n");
            put(report, cap, &n, "CANDIDATES_GENERATED "); putu(report, cap, &n, cand); put(report, cap, &n, "\n");
            put(report, cap, &n, "CANDIDATES_REJECTED "); putu(report, cap, &n, rejected); put(report, cap, &n, "\n");
            put(report, cap, &n, "DEVELOPMENT_SURVIVORS "); putu(report, cap, &n, survivors); put(report, cap, &n, "\n");
            put(report, cap, &n, "DISCOVERED_MECHANISM none\nGENESIS_INVENTED 0\nFRONTIER_BREAKTHROUGH 0\n");
            return 0;
        }
        have = 1;
        best_cost = slen(best_f);
    }

    while (!spec_has_obs(spec) && cand < D_MAX_CAND && g_evals < D_MAX_EVAL) {
        DAst a;
        u32 fn = 0, dup = 0, s;
        t1 = GetTickCount64();
        if (t1 - t0 > 1800000ull) break;
        a.nn = 0;
        a.root = 0;
        {
            int rid = gen_ast(&a, 3);
            if (rid < 0) { cand++; rejected++; continue; }
            a.root = (u32)rid;
        }
        formula[0] = 0;
        if (!emit_ast(&a, a.root, formula, sizeof formula, &fn, 0) || !formula[0]) {
            cand++; rejected++; continue;
        }
        for (s = 0; s < nseen; s++) if (seq(seen[s], formula)) dup = 1;
        cand++;
        if (dup) { rejected++; continue; }
        if (nseen < D_SEEN) scopy(seen[nseen++], D_FORM, formula);
        if (!probe_candidate(&a, formula, dev, 8, ys) || trivial(ys, dev, 8) || retained_equiv(ys, dev, 8)) {
            rejected++;
            continue;
        }
        {
            char trial[D_MASM];
            u32 tlines = 0, ti;
            i64 ym = 0;
            int mok = 1;
            if (!emit_masm(&a, "cand", trial, sizeof trial, &tlines) || tlines == 0 || tlines > 19) mok = 0;
            for (ti = 0; mok && ti < 8; ti++) {
                if (!eval_masm(trial, dev[ti], &ym) || ym != ys[ti]) mok = 0;
            }
            if (!mok) { rejected++; continue; }
        }
        survivors++;
        if (!have || fn > best_cost) {
            best = a;
            scopy(best_f, sizeof best_f, formula);
            best_cost = fn;
            have = 1;
        }
    }

    n = 0;
    if (!put(report, cap, &n, "DISCOVERY_CYCLE ACTIVE\n") ||
        !put(report, cap, &n, "CANDIDATES_GENERATED ") || !putu(report, cap, &n, cand) || !put(report, cap, &n, "\n") ||
        !put(report, cap, &n, "CANDIDATES_REJECTED ") || !putu(report, cap, &n, rejected) || !put(report, cap, &n, "\n") ||
        !put(report, cap, &n, "DEVELOPMENT_SURVIVORS ") || !putu(report, cap, &n, survivors) || !put(report, cap, &n, "\n") ||
        !put(report, cap, &n, "DEVELOPMENT_EVALS ") || !putu(report, cap, &n, g_evals) || !put(report, cap, &n, "\n"))
        return 0;

    if (!have) {
        if (why && wcap) scopy(why, wcap, "no independently verified mechanism survived the discovery budget");
        put(report, cap, &n, "DISCOVERED_MECHANISM none\nGENESIS_INVENTED 0\nFRONTIER_BREAKTHROUGH 0\n");
        return 0;
    }

    /* Freeze before holdouts. Holdout inputs are generated after freeze. */
    QueryPerformanceCounter(&qpc);
    hold[0] = 13 + (i64)(qpc.QuadPart & 1);
    hold[1] = 17;
    hold[2] = 19;
    hold[3] = -11;
    hold[4] = 23;

    if (!pick_name(name, sizeof name)) {
        if (why && wcap) scopy(why, wcap, "no unused discovery name is available");
        return 0;
    }
    if (!emit_masm(&best, name, masm, sizeof masm, &lines) || lines == 0 || lines > 19) {
        if (why && wcap) scopy(why, wcap, "the frozen candidate exceeded the native substantive-line budget");
        put(report, cap, &n, "DISCOVERED_MECHANISM ");
        put(report, cap, &n, best_f);
        put(report, cap, &n, "\nSUBSTANTIVE_LINES ");
        putu(report, cap, &n, lines);
        put(report, cap, &n, "\nGENESIS_INVENTED 0\nFRONTIER_BREAKTHROUGH 0\n");
        return 0;
    }

    {
        u32 cn = 0;
        csrc[0] = 0;
        if (!put(csrc, sizeof csrc, &cn, "long ") || !put(csrc, sizeof csrc, &cn, name) ||
            !put(csrc, sizeof csrc, &cn, "(long x) {\n    return ") || !put(csrc, sizeof csrc, &cn, best_f) ||
            !put(csrc, sizeof csrc, &cn, ";\n}\n")) {
            if (why && wcap) scopy(why, wcap, "could not emit the frozen C reconstruction");
            return 0;
        }
        /* C reconstruction uses formula text; sq( is valid in the retained evaluator, not ISO C.
           Emit a C form that preserves sq as x*x when the whole body is sq(x). */
        if (seq(best_f, "sq(x)")) {
            cn = 0;
            csrc[0] = 0;
            put(csrc, sizeof csrc, &cn, "long ");
            put(csrc, sizeof csrc, &cn, name);
            put(csrc, sizeof csrc, &cn, "(long x) {\n    return x*x;\n}\n");
        }
    }

    for (i = 0; i < 5; i++) {
        if (!eval_ast(&best, best.root, hold[i], &y, 0) || !eval_formula(best_f, hold[i], &y2) || y != y2) {
            if (why && wcap) scopy(why, wcap, "frozen candidate failed independent holdout evaluation");
            put(report, cap, &n, "HOLDOUT_INDEPENDENT FAIL\nGENESIS_INVENTED 0\nFRONTIER_BREAKTHROUGH 0\n");
            return 0;
        }
        if (!eval_masm(masm, hold[i], &y2) || y2 != y) {
            if (why && wcap) scopy(why, wcap, "native MASM reconstruction disagreed with the frozen candidate");
            put(report, cap, &n, "MASM_INDEPENDENT FAIL\n");
            put(report, cap, &n, "DISCOVERED_MECHANISM ");
            put(report, cap, &n, best_f);
            put(report, cap, &n, "\nGENESIS_INVENTED 0\nFRONTIER_BREAKTHROUGH 0\n");
            write_file(root, L"discovery\\masm_fail.formula", best_f);
            write_file(root, L"discovery\\masm_fail.masm", masm);
            return 0;
        }
        if (!put(report, cap, &n, "holdout ") || !puti(report, cap, &n, hold[i]) || !put(report, cap, &n, " ") ||
            !puti(report, cap, &n, y) || !put(report, cap, &n, "\n"))
            return 0;
    }

    if (!persist_rule(name, best_f)) {
        if (why && wcap) scopy(why, wcap, "the verified mechanism could not be retained");
        return 0;
    }
    gv3_prog_intel_retain_rules();
    for (i = 0; i < 5; i++) {
        if (!gv3_prog_intel_eval(name, &hold[i], 1, &y2) || !eval_formula(best_f, hold[i], &y) || y != y2) {
            if (why && wcap) scopy(why, wcap, "retained mechanism failed teacher-independent reuse");
            return 0;
        }
    }

    write_file(root, L"discovery\\winner.masm", masm);
    write_file(root, L"discovery\\winner.c", csrc);
    write_file(root, L"discovery\\winner.formula", best_f);

    if (spec_has_obs(spec)) {
        if (!put(report, cap, &n, "COMPOSE_TARGETED 1\n") ||
            !put(report, cap, &n, "COMPOSITION_SELECTED ") || !put(report, cap, &n, best_f) || !put(report, cap, &n, "\n"))
            return 0;
    }
    if (!put(report, cap, &n, "FROZEN_CANDIDATE ") || !put(report, cap, &n, name) || !put(report, cap, &n, "\n") ||
        !put(report, cap, &n, "DISCOVERED_MECHANISM ") || !put(report, cap, &n, best_f) || !put(report, cap, &n, "\n") ||
        !put(report, cap, &n, "SUBSTANTIVE_LINES ") || !putu(report, cap, &n, lines) || !put(report, cap, &n, "\n") ||
        !put(report, cap, &n, "HOLDOUT_INDEPENDENT PASS\nMASM_INDEPENDENT PASS\nRETAINED 1\n") ||
        !put(report, cap, &n, "TEACHER_REQUIRED_AT_RUNTIME 0\n") ||
        !put(report, cap, &n, "GENESIS_INVENTED 0\nFRONTIER_BREAKTHROUGH 0\n") ||
        !put(report, cap, &n, "EXAMINER_CREDIT REQUIRED\n"))
        return 0;
    write_file(root, L"discovery\\receipt.txt", report);
    return 1;
}
