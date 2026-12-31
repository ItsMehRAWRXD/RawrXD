/* Bounded generalization synthesizer for Genesis autonomy.
   Learns scalar, branching, iterative, recursive and array programs from
   examples. No answers are stored here; a candidate is kept only when it
   matches every supplied example. */
#include "gv3.h"

#define GEN_MAGIC 0x314E4547u
#define GEN_MAXEX 32
#define GEN_BANK 160
#define GEN_COST 9
#define GEN_BUDGET 80000u
#define GEN_ITERS 128u
#define GEN_REC 24u

enum {
    OP_X, OP_Y, OP_C, OP_ADD, OP_SUB, OP_MUL, OP_XOR, OP_AND, OP_OR, OP_MIN, OP_MAX,
    OP_DIV, OP_MOD, OP_SHL, OP_SHR
};

static int apply(u32 op, u64 a, u64 b, u64 *o) {
    switch (op) {
    case OP_ADD: *o = a + b; return 1;
    case OP_SUB: *o = a - b; return 1;
    case OP_MUL: *o = a * b; return 1;
    case OP_XOR: *o = a ^ b; return 1;
    case OP_AND: *o = a & b; return 1;
    case OP_OR: *o = a | b; return 1;
    case OP_MIN: *o = a < b ? a : b; return 1;
    case OP_MAX: *o = a > b ? a : b; return 1;
    case OP_DIV: if (!b) return 0; *o = a / b; return 1;
    case OP_MOD: if (!b) return 0; *o = a % b; return 1;
    case OP_SHL: if (b > 63) return 0; *o = a << b; return 1;
    case OP_SHR: if (b > 63) return 0; *o = a >> b; return 1;
    default: return 0;
    }
}

static int eval_ins(const u32 ins[][2], u32 n, u64 x, u64 y, u64 *out) {
    u64 st[16]; u32 sp = 0, i;
    if (!n || n > 24) return 0;
    for (i = 0; i < n; i++) {
        u32 op = ins[i][0], imm = ins[i][1];
        if (op == OP_X) { if (sp == 16) return 0; st[sp++] = x; }
        else if (op == OP_Y) { if (sp == 16) return 0; st[sp++] = y; }
        else if (op == OP_C) { if (sp == 16) return 0; st[sp++] = imm; }
        else {
            u64 v;
            if (sp < 2) return 0;
            if (!apply(op, st[sp - 2], st[sp - 1], &v)) v = 0;
            st[sp - 2] = v; sp--;
        }
    }
    if (sp != 1) return 0;
    *out = st[0];
    return 1;
}

static int pred_eval(u32 pred, u64 x, u64 y) {
    switch (pred) {
    case 0: return x < y;
    case 1: return x > y;
    case 2: return x == y;
    case 3: return x == 0;
    case 4: return y == 0;
    case 5: return (x & 1) == 0;
    default: return 0;
    }
}

static int loop_eval(const GvGen *g, u64 x, u64 y, u64 *out) {
    u64 a, b, na, nb; u32 i;
    switch (g->init) {
    case 0: a = x; b = y; break;
    case 1: a = y; b = x; break;
    case 2: a = 0; b = x; break;
    case 3: a = 1; b = x; break;
    case 4: a = x; b = 0; break;
    case 5: a = 1; b = y; break;
    default: return 0;
    }
    for (i = 0; i < GEN_ITERS; i++) {
        int stop = 0;
        switch (g->stop) {
        case 0: stop = b == 0; break;
        case 1: stop = a == 0; break;
        case 2: stop = a == b; break;
        case 3: stop = b == 1; break;
        case 4: stop = b == 0 || i >= x; break;
        default: return 0;
        }
        if (stop) break;
        switch (g->update) {
        case 0: if (!b) return 0; na = b; nb = a % b; break; /* keep: a,b = b, a%b */
        case 1:
            if (a >= b) { na = b; nb = a - b; }
            else { na = a; nb = b - a; }
            break;
        case 2: if (!b) return 0; na = a + b; nb = b - 1; break;
        case 3:
            if (b > 20 && g->update == 3) { /* mul growth */ }
            if (!b) return 0;
            na = a * b; nb = b - 1; break;
        case 4: na = a + 1; nb = b ? b - 1 : 0; break;
        case 5: na = a + b; nb = b; break;
        case 6: na = a << 1; nb = b ? b - 1 : 0; break;
        case 7: na = a < b ? a : b; nb = (a < b ? b : a) - (a < b ? a : b); break;
        default: return 0;
        }
        a = na; b = nb;
    }
    if (i == GEN_ITERS) { *out = 0; return 1; }
    switch (g->result) {
    case 0: *out = a; return 1;
    case 1: *out = b; return 1;
    case 2: *out = a + b; return 1;
    default: return 0;
    }
}

static int recur_step(const GvGen *g, u64 n, u32 depth, u64 *out) {
    u64 prev;
    if (depth > GEN_REC) return 0;
    if (n == g->aux) { *out = g->fold; return 1; }
    if (!n) { *out = 0; return 1; }
    if (!recur_step(g, n - 1, depth + 1, &prev)) return 0;
    if (g->update == 0) *out = n + prev;
    else if (g->update == 1) *out = n * prev;
    else return 0;
    return 1;
}

int gen_eval(const GvGen *g, u64 x, u64 y, u64 *out) {
    u64 a, b;
    if (!g || !out || g->magic != GEN_MAGIC) return 0;
    if (g->kind == GEN_SCALAR) return gs_eval(&g->left, x, y, out);
    if (g->kind == GEN_EXT) return eval_ins(g->ins, g->nins, x, y, out);
    if (g->kind == GEN_BRANCH) {
        return gs_eval(pred_eval(g->pred, x, y) ? &g->left : &g->right, x, y, out);
    }
    if (g->kind == GEN_LOOP) return loop_eval(g, x, y, out);
    if (g->kind == GEN_RECUR) {
        if (g->arity != 1) return 0;
        return recur_step(g, x, 0, out);
    }
    if (g->kind == GEN_PAIR) {
        if (!gs_eval(&g->left, x, y, &a)) return 0;
        b = g->arity == 1 ? 0 : y;
        return gs_eval(&g->right, a, b, out);
    }
    return 0;
}

int gen_eval_vec(const GvGen *g, const u64 *v, u32 n, u64 *out) {
    u64 acc; u32 i;
    if (!g || !v || !out || !n || n > 16 || g->kind != GEN_FOLD) return 0;
    if (g->fold == GF_COUNT) { *out = n; return 1; }
    if (g->fold == GF_FIRST) { *out = v[0]; return 1; }
    if (g->fold == GF_LAST) { *out = v[n - 1]; return 1; }
    acc = v[0];
    for (i = 1; i < n; i++) {
        if (g->fold == GF_SUM) acc += v[i];
        else if (g->fold == GF_PROD) acc *= v[i];
        else if (g->fold == GF_MIN) { if (v[i] < acc) acc = v[i]; }
        else if (g->fold == GF_MAX) { if (v[i] > acc) acc = v[i]; }
        else if (g->fold == GF_XOR) acc ^= v[i];
        else return 0;
    }
    *out = acc;
    return 1;
}

int gen_valid(const GvGen *g) {
    u64 v;
    if (!g || g->magic != GEN_MAGIC || g->kind == GEN_NONE) return 0;
    if (g->kind == GEN_FOLD) return g->fold <= GF_COUNT;
    if (g->kind == GEN_CHAIN) return g->nins >= 2 && g->nins <= 8;
    if (g->kind == GEN_RECUR) return gen_eval(g, g->aux ? g->aux : 1, 0, &v);
    return gen_eval(g, 2, 3, &v);
}

static int fits_scalar(const GvGen *g, const GvEx *ex, u32 n) {
    u32 i; u64 v;
    for (i = 0; i < n; i++) if (!gen_eval(g, ex[i].x, ex[i].y, &v) || v != ex[i].out) return 0;
    return n > 0;
}

static void from_prog(GvGen *g, const GvProg *p, u32 arity) {
    u32 i;
    gv_zero(g, sizeof *g);
    g->magic = GEN_MAGIC; g->kind = GEN_SCALAR; g->arity = arity; g->left = *p;
    g->nins = p->count;
    for (i = 0; i < p->count && i < 7; i++) { g->ins[i][0] = p->ins[i].op; g->ins[i][1] = p->ins[i].imm; }
}

static int try_gs(const GvEx *ex, u32 n, u32 arity, GvGen *g) {
    GvDesc d; GvProg p; u32 i, seen = 0;
    gv_zero(&d, sizeof d);
    for (i = 0; i < n; i++) {
        u32 j, dup = 0;
        for (j = 0; j < d.ntrain; j++) if (d.train[j].x == ex[i].x && (arity == 1 || d.train[j].y == ex[i].y)) { dup = 1; break; }
        for (j = 0; !dup && j < d.ntest; j++) if (d.test[j].x == ex[i].x && (arity == 1 || d.test[j].y == ex[i].y)) { dup = 1; break; }
        if (dup) continue;
        seen++;
        if (d.ntrain < 8) d.train[d.ntrain++] = ex[i];
        else if (d.ntest < 8) d.test[d.ntest++] = ex[i];
    }
    if (d.ntrain >= 2 && !d.ntest) d.test[d.ntest++] = d.train[--d.ntrain];
    if (seen < 3 || d.ntrain < 2 || d.ntest < 1) return 0;
    if (gs_fit(&d, sizeof d, &p) != 1) return 0;
    for (i = 0; i < n; i++) {
        u64 v;
        if (!gs_eval(&p, ex[i].x, ex[i].y, &v) || v != ex[i].out) return 0;
    }
    from_prog(g, &p, arity);
    return 1;
}

typedef struct { u32 nins; u32 ins[GEN_COST][2]; u64 val[GEN_MAXEX]; } Cand;

static int same_sig(const Cand *a, const Cand *b, u32 n) {
    u32 i; for (i = 0; i < n; i++) if (a->val[i] != b->val[i]) return 0; return 1;
}

static int bank_has(const Cand *bank, u32 nb, const Cand *c, u32 n) {
    u32 i; for (i = 0; i < nb; i++) if (same_sig(&bank[i], c, n)) return 1; return 0;
}

static int target_sig(const Cand *c, const GvEx *ex, u32 n) {
    u32 i; for (i = 0; i < n; i++) if (c->val[i] != ex[i].out) return 0; return 1;
}

static void take(GvGen *g, const Cand *c, u32 arity) {
    u32 i;
    gv_zero(g, sizeof *g);
    g->magic = GEN_MAGIC; g->kind = GEN_EXT; g->arity = arity; g->nins = c->nins;
    for (i = 0; i < c->nins; i++) { g->ins[i][0] = c->ins[i][0]; g->ins[i][1] = c->ins[i][1]; }
}

static int push_leaf(Cand *bank, u32 *nb, u32 n, const GvEx *ex, u32 op, u32 imm) {
    Cand c; u32 i;
    if (*nb == GEN_BANK) return 0;
    gv_zero(&c, sizeof c);
    c.nins = 1; c.ins[0][0] = op; c.ins[0][1] = imm;
    for (i = 0; i < n; i++) {
        if (op == OP_X) c.val[i] = ex[i].x;
        else if (op == OP_Y) c.val[i] = ex[i].y;
        else c.val[i] = imm;
    }
    if (bank_has(bank, *nb, &c, n)) return 0;
    bank[(*nb)++] = c;
    return 1;
}

static int try_ext(const GvEx *ex, u32 n, u32 arity, GvGen *g) {
    static Cand bank[GEN_BANK]; u32 nb = 0, i, j, k, op, budget = 0;
    u32 consts[12], nc = 0;
    if (n > GEN_MAXEX) n = GEN_MAXEX;
    push_leaf(bank, &nb, n, ex, OP_X, 0);
    if (arity == 2) push_leaf(bank, &nb, n, ex, OP_Y, 0);
    consts[nc++] = 0; consts[nc++] = 1; consts[nc++] = 2;
    for (i = 0; i < n && nc < 12; i++) {
        u32 t, seen = 0;
        if (ex[i].out > 32) continue;
        for (t = 0; t < nc; t++) if (consts[t] == (u32)ex[i].out) seen = 1;
        if (!seen) consts[nc++] = (u32)ex[i].out;
    }
    for (i = 0; i < nc; i++) push_leaf(bank, &nb, n, ex, OP_C, consts[i]);
    for (i = 0; i < nb; i++) if (target_sig(&bank[i], ex, n)) { take(g, &bank[i], arity); return 1; }
    for (k = 2; k <= GEN_COST; k++) {
        u32 start = 0, end = nb;
        for (i = start; i < end; i++) for (j = 0; j < end; j++) {
            if (bank[i].nins + bank[j].nins + 1 != k) continue;
            for (op = OP_ADD; op <= OP_SHR; op++) {
                Cand c; u32 t, ok = 1;
                if (++budget > GEN_BUDGET || nb == GEN_BANK) return 0;
                gv_zero(&c, sizeof c);
                c.nins = k;
                gv_copy(c.ins, bank[i].ins, bank[i].nins * sizeof c.ins[0]);
                gv_copy(c.ins + bank[i].nins, bank[j].ins, bank[j].nins * sizeof c.ins[0]);
                c.ins[k - 1][0] = op;
                for (t = 0; t < n; t++) if (!apply(op, bank[i].val[t], bank[j].val[t], &c.val[t])) { ok = 0; break; }
                if (!ok || bank_has(bank, nb, &c, n)) continue;
                bank[nb++] = c;
                if (target_sig(&c, ex, n)) { take(g, &c, arity); return 1; }
            }
        }
    }
    return 0;
}

static int split_fit(const GvEx *ex, u32 n, u32 arity, u32 pred, GvGen *g) {
    GvEx a[GEN_MAXEX], b[GEN_MAXEX]; u32 na = 0, nb = 0, i; GvGen ga, gb;
    for (i = 0; i < n; i++) {
        if (pred_eval(pred, ex[i].x, ex[i].y)) { if (na < GEN_MAXEX) a[na++] = ex[i]; }
        else if (nb < GEN_MAXEX) b[nb++] = ex[i];
    }
    if (na < 2 || nb < 2) return 0;
    if (!try_gs(a, na, arity, &ga) && !try_ext(a, na, arity, &ga)) return 0;
    if (!try_gs(b, nb, arity, &gb) && !try_ext(b, nb, arity, &gb)) return 0;
    gv_zero(g, sizeof *g);
    g->magic = GEN_MAGIC; g->kind = GEN_BRANCH; g->arity = arity; g->pred = pred;
    if (ga.kind == GEN_SCALAR) g->left = ga.left;
    else if (ga.kind == GEN_EXT && ga.nins <= 7) {
        g->left.count = ga.nins;
        for (i = 0; i < ga.nins; i++) { g->left.ins[i].op = ga.ins[i][0] > OP_MAX ? 0 : ga.ins[i][0]; g->left.ins[i].imm = ga.ins[i][1]; }
        if (ga.ins[0][0] > OP_MAX) return 0;
        for (i = 0; i < ga.nins; i++) if (ga.ins[i][0] > OP_MAX) return 0;
    } else return 0;
    if (gb.kind == GEN_SCALAR) g->right = gb.left;
    else if (gb.kind == GEN_EXT) {
        if (gb.nins > 7) return 0;
        for (i = 0; i < gb.nins; i++) if (gb.ins[i][0] > OP_MAX) return 0;
        g->right.count = gb.nins;
        for (i = 0; i < gb.nins; i++) { g->right.ins[i].op = gb.ins[i][0]; g->right.ins[i].imm = gb.ins[i][1]; }
    } else return 0;
    return fits_scalar(g, ex, n);
}

static int try_branch(const GvEx *ex, u32 n, u32 arity, GvGen *g) {
    u32 p;
    for (p = 0; p < 6; p++) if (split_fit(ex, n, arity, p, g)) return 1;
    return 0;
}

static int try_loop(const GvEx *ex, u32 n, u32 arity, GvGen *g) {
    u32 init, stop, upd, res;
    if (arity != 2 && arity != 1) return 0;
    for (init = 0; init < 6; init++) for (stop = 0; stop < 5; stop++)
        for (upd = 0; upd < 8; upd++) for (res = 0; res < 3; res++) {
            GvGen c; u32 i, ok = 1;
            if (arity == 1 && (init == 0 || init == 1 || init == 5)) continue;
            gv_zero(&c, sizeof c);
            c.magic = GEN_MAGIC; c.kind = GEN_LOOP; c.arity = arity;
            c.init = init; c.stop = stop; c.update = upd; c.result = res;
            for (i = 0; i < n; i++) {
                u64 v;
                if (!loop_eval(&c, ex[i].x, arity == 1 ? 0 : ex[i].y, &v) || v != ex[i].out) { ok = 0; break; }
            }
            if (ok) { *g = c; return 1; }
        }
    return 0;
}

static int try_recur(const GvEx *ex, u32 n, u32 arity, GvGen *g) {
    u32 base, val, op, i, j;
    if (arity != 1) return 0;
    for (base = 0; base < 3; base++) for (val = 0; val < 3; val++) for (op = 0; op < 2; op++) {
        GvGen c; int ok = 1, saw = 0;
        gv_zero(&c, sizeof c);
        c.magic = GEN_MAGIC; c.kind = GEN_RECUR; c.arity = 1; c.aux = base; c.fold = val; c.update = op;
        for (i = 0; i < n; i++) {
            u64 v;
            if (ex[i].x == base) saw = 1;
            if (!recur_step(&c, ex[i].x, 0, &v) || v != ex[i].out) { ok = 0; break; }
        }
        if (ok && saw) {
            for (j = 0; j < n; j++) if (ex[j].x > GEN_REC) ok = 0;
            if (ok) { *g = c; return 1; }
        }
    }
    return 0;
}

int gen_fit(const GvEx *ex, u32 n, u32 arity, GvGen *g) {
    if (!ex || !g || n < 3 || n > 128 || arity < 1 || arity > 2) return 0;
    gv_zero(g, sizeof *g);
    if (try_gs(ex, n, arity, g)) return 1;
    if (try_ext(ex, n, arity, g)) return 1;
    if (try_branch(ex, n, arity, g)) return 1;
    if (arity == 1 && try_recur(ex, n, arity, g)) return 1;
    if (try_loop(ex, n, arity, g)) return 1;
    return 0;
}

int gen_fit_fold(const u32 *lens, const u64 *outs, const u64 *vals, u32 rows, u32 width, GvGen *g) {
    u32 fold, r;
    if (!lens || !outs || !vals || !g || rows < 3 || !width || width > 16) return 0;
    for (fold = 0; fold <= GF_COUNT; fold++) {
        int ok = 1;
        gv_zero(g, sizeof *g);
        g->magic = GEN_MAGIC; g->kind = GEN_FOLD; g->arity = 1; g->fold = fold;
        for (r = 0; r < rows; r++) {
            u64 v;
            if (!lens[r] || lens[r] > width || !gen_eval_vec(g, vals + r * width, lens[r], &v) || v != outs[r]) { ok = 0; break; }
        }
        if (ok) return 1;
    }
    gv_zero(g, sizeof *g);
    return 0;
}

static void emit_s(char **o, u32 *left, const char *s) {
    while (*s && *left > 1) { *(*o)++ = *s++; (*left)--; }
    **o = 0;
}

static void emit_u(char **o, u32 *left, u64 v) {
    char t[24]; int i = 24;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    while (i < 24 && *left > 1) { *(*o)++ = t[i++]; (*left)--; }
    **o = 0;
}

static const char *opasm(u32 op) {
    switch (op) {
    case OP_ADD: return "    add rax, r10\r\n";
    case OP_SUB: return "    sub rax, r10\r\n";
    case OP_MUL: return "    imul rax, r10\r\n";
    case OP_XOR: return "    xor rax, r10\r\n";
    case OP_AND: return "    and rax, r10\r\n";
    case OP_OR: return "    or rax, r10\r\n";
    case OP_MIN: return "    cmp rax, r10\r\n    cmova rax, r10\r\n";
    case OP_MAX: return "    cmp rax, r10\r\n    cmovb rax, r10\r\n";
    case OP_DIV: return "    test r10, r10\r\n    jz gen_fail\r\n    xor rdx, rdx\r\n    div r10\r\n";
    case OP_MOD: return "    test r10, r10\r\n    jz gen_fail\r\n    xor rdx, rdx\r\n    div r10\r\n    mov rax, rdx\r\n";
    case OP_SHL: return "    mov rcx, r10\r\n    shl rax, cl\r\n";
    case OP_SHR: return "    mov rcx, r10\r\n    shr rax, cl\r\n";
    default: return 0;
    }
}

static u32 emit_stack(const u32 ins[][2], u32 n, char *out, u32 cap, const char *proc) {
    char *o = out; u32 left = cap, i;
    if (!out || cap < 64) return 0;
    out[0] = 0;
    emit_s(&o, &left, "option casemap:none\r\n.code\r\nPUBLIC ");
    emit_s(&o, &left, proc);
    emit_s(&o, &left, "\r\n");
    emit_s(&o, &left, proc);
    emit_s(&o, &left, " PROC FRAME\r\n    push rbx\r\n    .pushreg rbx\r\n    sub rsp, 80h\r\n    .allocstack 80h\r\n    .endprolog\r\n    mov rbx, rcx\r\n    xor r9d, r9d\r\n");
    for (i = 0; i < n; i++) {
        u32 op = ins[i][0], imm = ins[i][1];
        if (op == OP_X) emit_s(&o, &left, "    mov rax, rbx\r\n");
        else if (op == OP_Y) emit_s(&o, &left, "    mov rax, rdx\r\n");
        else if (op == OP_C) { emit_s(&o, &left, "    mov rax, "); emit_u(&o, &left, imm); emit_s(&o, &left, "\r\n"); }
        else {
            const char *a = opasm(op);
            if (!a) return 0;
            emit_s(&o, &left, "    dec r9d\r\n    mov r10, [rsp+r9*8]\r\n    dec r9d\r\n    mov rax, [rsp+r9*8]\r\n");
            emit_s(&o, &left, a);
        }
        if (op <= OP_C) emit_s(&o, &left, "    mov [rsp+r9*8], rax\r\n    inc r9d\r\n");
        else emit_s(&o, &left, "    mov [rsp+r9*8], rax\r\n    inc r9d\r\n");
    }
    emit_s(&o, &left, "    mov rax, [rsp]\r\n    jmp gen_ok\r\ngen_fail:\r\n    xor eax, eax\r\ngen_ok:\r\n    add rsp, 80h\r\n    pop rbx\r\n    ret\r\n");
    emit_s(&o, &left, proc);
    emit_s(&o, &left, " ENDP\r\nEND\r\n");
    return left > 1 ? (u32)(o - out) : 0;
}

static u32 emit_loop(const GvGen *g, char *out, u32 cap) {
    char *o = out; u32 left = cap;
    if (!out || cap < 64) return 0;
    out[0] = 0;
    emit_s(&o, &left,
        "option casemap:none\r\n.code\r\nPUBLIC genesis_generated\r\ngenesis_generated PROC FRAME\r\n"
        "    push rbx\r\n    .pushreg rbx\r\n    push rsi\r\n    .pushreg rsi\r\n    sub rsp, 28h\r\n    .allocstack 28h\r\n    .endprolog\r\n");
    if (g->init == 0) emit_s(&o, &left, "    mov rax, rcx\r\n    mov rbx, rdx\r\n");
    else if (g->init == 1) emit_s(&o, &left, "    mov rax, rdx\r\n    mov rbx, rcx\r\n");
    else if (g->init == 2) emit_s(&o, &left, "    xor eax, eax\r\n    mov rbx, rcx\r\n");
    else if (g->init == 3) emit_s(&o, &left, "    mov eax, 1\r\n    mov rbx, rcx\r\n");
    else if (g->init == 4) emit_s(&o, &left, "    mov rax, rcx\r\n    xor ebx, ebx\r\n");
    else emit_s(&o, &left, "    mov eax, 1\r\n    mov rbx, rdx\r\n");
    emit_s(&o, &left, "    mov esi, 128\r\ngen_loop:\r\n    test esi, esi\r\n    jz gen_fail\r\n    dec esi\r\n");
    if (g->stop == 0) emit_s(&o, &left, "    test rbx, rbx\r\n    jz gen_done\r\n");
    else if (g->stop == 1) emit_s(&o, &left, "    test rax, rax\r\n    jz gen_done\r\n");
    else if (g->stop == 2) emit_s(&o, &left, "    cmp rax, rbx\r\n    je gen_done\r\n");
    else if (g->stop == 3) emit_s(&o, &left, "    cmp rbx, 1\r\n    je gen_done\r\n");
    else emit_s(&o, &left, "    test rbx, rbx\r\n    jz gen_done\r\n");
    if (g->update == 0) emit_s(&o, &left, "    test rbx, rbx\r\n    jz gen_fail\r\n    mov r8, rax\r\n    xor rdx, rdx\r\n    div rbx\r\n    mov rax, rbx\r\n    mov rbx, rdx\r\n");
    else if (g->update == 1) emit_s(&o, &left,
        "    cmp rax, rbx\r\n    jae gen_sub\r\n    sub rbx, rax\r\n    jmp gen_loop\r\ngen_sub:\r\n    sub rax, rbx\r\n    xchg rax, rbx\r\n");
    else if (g->update == 3) emit_s(&o, &left, "    imul rax, rbx\r\n    dec rbx\r\n");
    else if (g->update == 2) emit_s(&o, &left, "    add rax, rbx\r\n    dec rbx\r\n");
    else if (g->update == 4) emit_s(&o, &left, "    inc rax\r\n    test rbx, rbx\r\n    jz gen_done\r\n    dec rbx\r\n");
    else if (g->update == 6) emit_s(&o, &left, "    shl rax, 1\r\n    test rbx, rbx\r\n    jz gen_done\r\n    dec rbx\r\n");
    else if (g->update == 7) emit_s(&o, &left,
        "    cmp rax, rbx\r\n    jbe gen_mn\r\n    mov r8, rax\r\n    mov rax, rbx\r\n    mov rbx, r8\r\ngen_mn:\r\n    sub rbx, rax\r\n");
    else emit_s(&o, &left, "    add rax, rbx\r\n");
    emit_s(&o, &left, "    jmp gen_loop\r\ngen_done:\r\n");
    if (g->result == 1) emit_s(&o, &left, "    mov rax, rbx\r\n");
    else if (g->result == 2) emit_s(&o, &left, "    add rax, rbx\r\n");
    emit_s(&o, &left, "    jmp gen_ok\r\ngen_fail:\r\n    xor eax, eax\r\ngen_ok:\r\n    add rsp, 28h\r\n    pop rsi\r\n    pop rbx\r\n    ret\r\ngenesis_generated ENDP\r\nEND\r\n");
    return left > 1 ? (u32)(o - out) : 0;
}

static u32 emit_recur(const GvGen *g, char *out, u32 cap) {
    char *o = out; u32 left = cap;
    if (!out || cap < 64) return 0;
    out[0] = 0;
    emit_s(&o, &left,
        "option casemap:none\r\n.code\r\nPUBLIC genesis_generated\r\ngenesis_generated PROC FRAME\r\n"
        "    sub rsp, 28h\r\n    .allocstack 28h\r\n    .endprolog\r\n    call genesis_recur\r\n    add rsp, 28h\r\n    ret\r\ngenesis_generated ENDP\r\n"
        "genesis_recur PROC FRAME\r\n    push rbx\r\n    .pushreg rbx\r\n    sub rsp, 20h\r\n    .allocstack 20h\r\n    .endprolog\r\n"
        "    mov rbx, rcx\r\n    cmp rcx, ");
    emit_u(&o, &left, g->aux);
    emit_s(&o, &left, "\r\n    jne gen_step\r\n    mov eax, ");
    emit_u(&o, &left, g->fold);
    emit_s(&o, &left, "\r\n    jmp gen_ret\r\ngen_step:\r\n    test rcx, rcx\r\n    jz gen_zero\r\n    dec rcx\r\n    call genesis_recur\r\n");
    if (g->update == 0) emit_s(&o, &left, "    add rax, rbx\r\n");
    else emit_s(&o, &left, "    imul rax, rbx\r\n");
    emit_s(&o, &left, "    jmp gen_ret\r\ngen_zero:\r\n    xor eax, eax\r\ngen_ret:\r\n    add rsp, 20h\r\n    pop rbx\r\n    ret\r\ngenesis_recur ENDP\r\nEND\r\n");
    return left > 1 ? (u32)(o - out) : 0;
}

static void rename_proc(char *s, u32 cap, const char *from, const char *to) {
    char tmp[8192]; u32 fl = gv_len(from), tl = gv_len(to), n = 0;
    const char *p = s;
    if (cap > sizeof tmp) cap = sizeof tmp;
    while (*p && n + 1 < cap) {
        if (gv_starts(p, from)) {
            if (n + tl >= cap) break;
            gv_copy(tmp + n, to, tl); n += tl; p += fl;
        } else tmp[n++] = *p++;
    }
    tmp[n] = 0;
    gv_copy(s, tmp, n + 1);
}

static u32 emit_branch(const GvGen *g, char *out, u32 cap) {
    char lefts[4096], rights[4096], *o = out, *body; u32 left = cap, n1, n2;
    n1 = (u32)gd_emit_masm(&g->left, 64, lefts, sizeof lefts);
    n2 = (u32)gd_emit_masm(&g->right, 64, rights, sizeof rights);
    if (!n1 || !n2 || !out || cap < 64) return 0;
    rename_proc(lefts, sizeof lefts, "genesis_generated", "genesis_brancht");
    rename_proc(rights, sizeof rights, "genesis_generated", "genesis_branchf");
    out[0] = 0;
    emit_s(&o, &left,
        "option casemap:none\r\n.code\r\n"
        "PUBLIC genesis_generated\r\ngenesis_generated PROC FRAME\r\n    sub rsp, 28h\r\n    .allocstack 28h\r\n    .endprolog\r\n");
    if (g->pred == 0) emit_s(&o, &left, "    cmp rcx, rdx\r\n    jae gen_else\r\n");
    else if (g->pred == 1) emit_s(&o, &left, "    cmp rcx, rdx\r\n    jbe gen_else\r\n");
    else if (g->pred == 2) emit_s(&o, &left, "    cmp rcx, rdx\r\n    jne gen_else\r\n");
    else if (g->pred == 3) emit_s(&o, &left, "    test rcx, rcx\r\n    jnz gen_else\r\n");
    else if (g->pred == 4) emit_s(&o, &left, "    test rdx, rdx\r\n    jnz gen_else\r\n");
    else emit_s(&o, &left, "    test rcx, 1\r\n    jnz gen_else\r\n");
    emit_s(&o, &left, "    call genesis_brancht\r\n    jmp gen_out\r\ngen_else:\r\n    call genesis_branchf\r\ngen_out:\r\n    add rsp, 28h\r\n    ret\r\ngenesis_generated ENDP\r\n");
    body = lefts;
    while (*body && !gv_starts(body, "genesis_brancht PROC") && !gv_starts(body, "PUBLIC genesis_brancht")) body++;
    if (gv_starts(body, "PUBLIC genesis_brancht")) { while (*body && *body != '\n') body++; if (*body) body++; }
    emit_s(&o, &left, body);
    /* Drop the trailing END from the first helper. */
    if (o - out >= 5 && o[-5] == 'E' && o[-4] == 'N' && o[-3] == 'D') { o -= 5; *o = 0; left += 5; }
    body = rights;
    while (*body && !gv_starts(body, "genesis_branchf PROC") && !gv_starts(body, "PUBLIC genesis_branchf")) body++;
    if (gv_starts(body, "PUBLIC genesis_branchf")) { while (*body && *body != '\n') body++; if (*body) body++; }
    emit_s(&o, &left, body);
    return left > 1 ? (u32)(o - out) : 0;
}

static u32 emit_fold(const GvGen *g, char *out, u32 cap) {
    char *o = out; u32 left = cap;
    if (!out || cap < 64) return 0;
    out[0] = 0;
    emit_s(&o, &left,
        "option casemap:none\r\n.code\r\nPUBLIC genesis_fold\r\ngenesis_fold PROC FRAME\r\n"
        "    sub rsp, 28h\r\n    .allocstack 28h\r\n    .endprolog\r\n    test rdx, rdx\r\n    jz fold_zero\r\n");
    if (g->fold == GF_COUNT) emit_s(&o, &left, "    mov rax, rdx\r\n    jmp fold_ok\r\n");
    else if (g->fold == GF_FIRST) emit_s(&o, &left, "    mov rax, [rcx]\r\n    jmp fold_ok\r\n");
    else if (g->fold == GF_LAST) emit_s(&o, &left, "    mov rax, [rcx+rdx*8-8]\r\n    jmp fold_ok\r\n");
    else {
        emit_s(&o, &left, "    mov rax, [rcx]\r\n    mov r8, 1\r\nfold_loop:\r\n    cmp r8, rdx\r\n    jae fold_ok\r\n    mov r9, [rcx+r8*8]\r\n");
        if (g->fold == GF_SUM) emit_s(&o, &left, "    add rax, r9\r\n");
        else if (g->fold == GF_PROD) emit_s(&o, &left, "    imul rax, r9\r\n");
        else if (g->fold == GF_XOR) emit_s(&o, &left, "    xor rax, r9\r\n");
        else if (g->fold == GF_MIN) emit_s(&o, &left, "    cmp rax, r9\r\n    cmova rax, r9\r\n");
        else emit_s(&o, &left, "    cmp rax, r9\r\n    cmovb rax, r9\r\n");
        emit_s(&o, &left, "    inc r8\r\n    jmp fold_loop\r\n");
    }
    emit_s(&o, &left, "fold_zero:\r\n    xor eax, eax\r\nfold_ok:\r\n    add rsp, 28h\r\n    ret\r\ngenesis_fold ENDP\r\n"
        "PUBLIC genesis_generated\r\ngenesis_generated PROC\r\n    xor eax, eax\r\n    ret\r\ngenesis_generated ENDP\r\nEND\r\n");
    return left > 1 ? (u32)(o - out) : 0;
}

u32 gen_emit_chain(const GvProg *progs, u32 n, char *out, u32 cap) {
    char body[4096], name[16], *o = out, *p; u32 left = cap, i, nb;
    if (!progs || !out || n < 2 || n > 8 || cap < 64) return 0;
    out[0] = 0;
    emit_s(&o, &left,
        "option casemap:none\r\n.code\r\nPUBLIC genesis_generated\r\ngenesis_generated PROC FRAME\r\n"
        "    push rbx\r\n    .pushreg rbx\r\n    sub rsp, 20h\r\n    .allocstack 20h\r\n    .endprolog\r\n"
        "    mov rbx, rdx\r\n");
    for (i = 0; i < n; i++) {
        emit_s(&o, &left, "    mov rdx, rbx\r\n    call genesis_c");
        emit_u(&o, &left, i);
        emit_s(&o, &left, "\r\n    mov rcx, rax\r\n");
    }
    emit_s(&o, &left, "    add rsp, 20h\r\n    pop rbx\r\n    ret\r\ngenesis_generated ENDP\r\n");
    for (i = 0; i < n; i++) {
        nb = (u32)gd_emit_masm(&progs[i], 64, body, sizeof body);
        if (!nb) return 0;
        name[0] = 'g'; name[1] = 'e'; name[2] = 'n'; name[3] = 'e'; name[4] = 's'; name[5] = 'i'; name[6] = 's';
        name[7] = '_'; name[8] = 'c'; name[9] = (char)('0' + i); name[10] = 0;
        rename_proc(body, sizeof body, "genesis_generated", name);
        p = body;
        while (*p && !gv_starts(p, name) && !(p[0] == 'P' && gv_starts(p, "PUBLIC "))) p++;
        if (gv_starts(p, "PUBLIC ")) { while (*p && *p != '\n') p++; if (*p) p++; }
        emit_s(&o, &left, p);
        if (i + 1 < n && o - out >= 5 && o[-5] == 'E' && o[-4] == 'N' && o[-3] == 'D') { o -= 5; *o = 0; left += 5; }
        else if (i + 1 < n) {
            char *e = o;
            while (e > out && (e[-1] == '\n' || e[-1] == '\r')) e--;
            if (e - out >= 3 && e[-3] == 'E' && e[-2] == 'N' && e[-1] == 'D') { e -= 3; *e = 0; left += (u32)(o - e); o = e; emit_s(&o, &left, "\r\n"); }
        }
    }
    return left > 1 ? (u32)(o - out) : 0;
}

u32 gen_emit(const GvGen *g, char *out, u32 cap) {
    if (!gen_valid(g) || !out || cap < 32) return 0;
    if (g->kind == GEN_CHAIN) return 0;
    if (g->kind == GEN_SCALAR) return (u32)gd_emit_masm(&g->left, 64, out, cap);
    if (g->kind == GEN_EXT) return emit_stack(g->ins, g->nins, out, cap, "genesis_generated");
    if (g->kind == GEN_LOOP) return emit_loop(g, out, cap);
    if (g->kind == GEN_RECUR) return emit_recur(g, out, cap);
    if (g->kind == GEN_BRANCH) return emit_branch(g, out, cap);
    if (g->kind == GEN_FOLD) return emit_fold(g, out, cap);
    if (g->kind == GEN_PAIR) {
        char body[4096], *o = out, *p; u32 left = cap, n;
        n = (u32)gd_emit_masm(&g->right, 64, body, sizeof body);
        if (!n) return 0;
        rename_proc(body, sizeof body, "genesis_generated", "genesis_second");
        out[0] = 0;
        emit_s(&o, &left,
            "option casemap:none\r\n.code\r\nEXTERN genesis_helper:PROC\r\n"
            "PUBLIC genesis_generated\r\ngenesis_generated PROC FRAME\r\n"
            "    sub rsp, 28h\r\n    .allocstack 28h\r\n    .endprolog\r\n"
            "    mov [rsp+20h], rdx\r\n    call genesis_helper\r\n    mov rcx, rax\r\n    mov rdx, [rsp+20h]\r\n    call genesis_second\r\n"
            "    add rsp, 28h\r\n    ret\r\ngenesis_generated ENDP\r\n");
        p = body;
        while (*p && !gv_starts(p, "genesis_second PROC") && !gv_starts(p, "PUBLIC genesis_second")) p++;
        if (gv_starts(p, "PUBLIC genesis_second")) { while (*p && *p != '\n') p++; if (*p) p++; }
        emit_s(&o, &left, p);
        return left > 1 ? (u32)(o - out) : 0;
    }
    return 0;
}

u32 gen_emit_helper(const GvGen *g, const GvProg *p, u32 arity, char *out, u32 cap) {
    char tmp[8192]; u32 n;
    (void)g; (void)arity;
    n = (u32)gd_emit_masm(p, 64, tmp, sizeof tmp);
    if (!n || !out || cap <= n + 32) return 0;
    gv_copy(out, tmp, n + 1);
    rename_proc(out, cap, "genesis_generated", "genesis_helper");
    return gv_len(out);
}

u32 gen_explain(const GvGen *g, const char *skill, char *out, u32 cap) {
    char *o = out; u32 left = cap;
    if (!g || !skill || !out || cap < 32) return 0;
    out[0] = 0;
    emit_s(&o, &left, "The skill ");
    emit_s(&o, &left, skill);
    emit_s(&o, &left, " was learned from examples. ");
    if (g->kind == GEN_SCALAR || g->kind == GEN_EXT) {
        emit_s(&o, &left, "It evaluates a straight-line expression over its inputs");
        if (g->kind == GEN_EXT) emit_s(&o, &left, ", including division or remainder when those operations fit the examples");
        emit_s(&o, &left, ".");
    } else if (g->kind == GEN_BRANCH) {
        emit_s(&o, &left, "It first tests a condition on the inputs, then evaluates one of two learned expressions.");
    } else if (g->kind == GEN_LOOP) {
        emit_s(&o, &left, "It repeats a bounded update of two working values until a stop condition holds, then returns a selected result.");
    } else if (g->kind == GEN_RECUR) {
        emit_s(&o, &left, "It reduces the input by one until a base case, combining each step with addition or multiplication.");
    } else if (g->kind == GEN_FOLD) {
        emit_s(&o, &left, "It walks an input array and folds the elements with one learned reduction.");
    } else if (g->kind == GEN_PAIR) {
        emit_s(&o, &left, "It calls a helper function and then a second learned function.");
    } else if (g->kind == GEN_CHAIN) {
        emit_s(&o, &left, "It applies several independently learned skills in order, feeding each result into the next.");
    } else return 0;
    return left > 1 ? (u32)(o - out) : 0;
}

int gen_text(const GvGen *g, char *out, u32 cap) {
    static const char *const kn[] = { "none", "scalar", "ext", "branch", "loop", "recur", "fold", "pair", "chain" };
    char *o = out; u32 left = cap;
    if (!g || !out || cap < 8) return 0;
    out[0] = 0;
    emit_s(&o, &left, g->kind < 9 ? kn[g->kind] : "unknown");
    return 1;
}

static int read_u64(const char **s, u64 *v) {
    const char *p = *s; u64 n = 0; int any = 0;
    while (*p && (*p < '0' || *p > '9')) p++;
    if (*p < '0' || *p > '9') return 0;
    while (*p >= '0' && *p <= '9') {
        if (n > (~0ull - (*p - '0')) / 10) return 0;
        n = n * 10 + (*p - '0'); p++; any = 1;
    }
    if (!any) return 0;
    *v = n; *s = p;
    return 1;
}

int gen_extract_doc(const char *text, GvEx *ex, u32 cap, u32 *n) {
    const char *s = text; u32 got = 0;
    if (!text || !ex || !n || !cap) return 0;
    *n = 0;
    while (*s && got < cap) {
        const char *line = s, *e = s; u64 a, b, c; const char *p;
        while (*e && *e != '\n' && *e != '.' && *e != '!' && *e != '?') e++;
        p = line;
        if (read_u64(&p, &a) && p < e && read_u64(&p, &b) && p < e && read_u64(&p, &c) && p <= e + 1) {
            u32 i, dup = 0;
            for (i = 0; i < got; i++) if (ex[i].x == a && ex[i].y == b) {
                if (ex[i].out != c) return 0;
                dup = 1; break;
            }
            if (!dup) { ex[got].x = a; ex[got].y = b; ex[got].out = c; got++; }
        }
        s = *e ? e + 1 : e;
    }
    *n = got;
    return got >= 3;
}
