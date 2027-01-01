/* Genesis experimental structural intelligence kernel.
   Bounded symbolic induction, composition and prediction.
   Isolated research primitive. Frontier parity unproven.
   No CRT or external library calls. Kernel32 via gv3 only. */
#include "gv3.h"
#include "gv3_mind_priv.h"

#define ST_CAP 256
#define ST_DEPTH 8
#define ST_INVALID (-9223372036854775807LL - 1)

enum {
    ST_CONST, ST_VAR, ST_ADD, ST_SUB, ST_MUL, ST_DIV, ST_MOD,
    ST_MIN, ST_MAX, ST_EQ, ST_LT, ST_NEG, ST_ABS,
    ST_AND, ST_OR, ST_XOR, ST_SELECT
};

typedef struct { int op, a, b, c; i64 value; u32 cost; } StNode;
typedef struct { i64 x, y; } StObs;
typedef struct {
    StNode nodes[ST_CAP];
    StObs data[ST_CAP];
    u32 count, samples;
    int best;
    u64 best_error;
    u32 best_cost;
} StEngine;

static i64 st_add(i64 a, i64 b) {
    const i64 hi = 9223372036854775807LL, lo = ST_INVALID;
    if (b > 0 && a > hi - b) return ST_INVALID;
    if (b < 0 && a < lo - b) return ST_INVALID;
    return a + b;
}
static i64 st_neg(i64 a) { return a == ST_INVALID ? ST_INVALID : -a; }
static i64 st_mul(i64 a, i64 b) {
    const i64 hi = 9223372036854775807LL, lo = ST_INVALID;
    if (a == ST_INVALID || b == ST_INVALID) return ST_INVALID;
    if (!a || !b) return 0;
    if (a > 0) {
        if (b > 0 && a > hi / b) return ST_INVALID;
        if (b < 0 && b < lo / a) return ST_INVALID;
    } else {
        if (b > 0 && a < lo / b) return ST_INVALID;
        if (b < 0 && a < hi / b) return ST_INVALID;
    }
    return a * b;
}
static i64 st_eval(const StEngine *g, int id, i64 x, u32 depth) {
    StNode n; i64 a, b;
    if (depth > ST_DEPTH || id < 0 || (u32)id >= g->count) return ST_INVALID;
    n = g->nodes[id];
    if (n.op == ST_CONST) return n.value;
    if (n.op == ST_VAR) return x;
    a = st_eval(g, n.a, x, depth + 1);
    if (a == ST_INVALID) return ST_INVALID;
    if (n.op == ST_NEG) return st_neg(a);
    if (n.op == ST_ABS) return a < 0 ? st_neg(a) : a;
    if (n.op == ST_SELECT) return st_eval(g, a ? n.b : n.c, x, depth + 1);
    b = st_eval(g, n.b, x, depth + 1);
    if (b == ST_INVALID) return ST_INVALID;
    switch (n.op) {
        case ST_ADD: return st_add(a, b);
        case ST_SUB: return st_add(a, st_neg(b));
        case ST_MUL: return st_mul(a, b);
        case ST_DIV: return b ? a / b : ST_INVALID;
        case ST_MOD: return b ? a % b : ST_INVALID;
        case ST_MIN: return a < b ? a : b;
        case ST_MAX: return a > b ? a : b;
        case ST_EQ: return a == b;
        case ST_LT: return a < b;
        case ST_AND: return a & b;
        case ST_OR: return a | b;
        case ST_XOR: return a ^ b;
    }
    return ST_INVALID;
}
static int st_insert(StEngine *g, int op, int a, int b, int c, i64 value) {
    u32 i, cost = 1; StNode *n;
    if (op != ST_CONST && op != ST_VAR) {
        if (a < 0 || (u32)a >= g->count) return -1;
        cost += g->nodes[a].cost;
        if (op != ST_NEG && op != ST_ABS) {
            if (b < 0 || (u32)b >= g->count) return -1;
            cost += g->nodes[b].cost;
        }
        if (op == ST_SELECT) {
            if (c < 0 || (u32)c >= g->count) return -1;
            cost += g->nodes[c].cost;
        }
    }
    for (i = 0; i < g->count; i++) {
        n = &g->nodes[i];
        if (n->op == op && n->a == a && n->b == b && n->c == c && n->value == value) return (int)i;
    }
    if (g->count >= ST_CAP) return -1;
    i = g->count++; n = &g->nodes[i];
    n->op = op; n->a = a; n->b = b; n->c = c; n->value = value; n->cost = cost;
    return (int)i;
}
static u64 st_dist(i64 a, i64 b) { return a >= b ? (u64)a - (u64)b : (u64)b - (u64)a; }
static u64 st_error(const StEngine *g, int id) {
    u32 i; u64 total = 0, d; i64 prediction;
    for (i = 0; i < g->samples; i++) {
        prediction = st_eval(g, id, g->data[i].x, 0);
        if (prediction == ST_INVALID) return ~(u64)0;
        d = st_dist(prediction, g->data[i].y);
        if (d > ~(u64)0 - total) return ~(u64)0;
        total += d;
    }
    return total;
}
static void st_rank(StEngine *g, int id) {
    u64 e; u32 cost;
    if (id < 0) return;
    e = st_error(g, id); cost = g->nodes[id].cost;
    if (e == ~(u64)0) return;
    if (e < g->best_error || (e == g->best_error && cost < g->best_cost)) {
        g->best = id; g->best_error = e; g->best_cost = cost;
    }
}
static void st_init(StEngine *g) {
    i64 k;
    gv_zero(g, sizeof *g);
    g->best = -1; g->best_error = ~(u64)0; g->best_cost = ~0u;
    st_insert(g, ST_VAR, -1, -1, -1, 0);
    for (k = -8; k <= 8; k++) st_insert(g, ST_CONST, -1, -1, -1, k);
}
static int st_observe(StEngine *g, i64 x, i64 y) {
    u32 i;
    if (x == ST_INVALID || y == ST_INVALID) return 0;
    for (i = 0; i < g->samples; i++) if (g->data[i].x == x) return g->data[i].y == y;
    if (g->samples >= ST_CAP) return 0;
    g->data[g->samples].x = x; g->data[g->samples].y = y; g->samples++;
    g->best = -1; g->best_error = ~(u64)0; g->best_cost = ~0u;
    return 1;
}
static int st_compose(StEngine *g, int op, int a, int b) {
    int id = st_insert(g, op, a, b, -1, 0); st_rank(g, id); return id;
}
static void st_affine(StEngine *g) {
    i64 dx, dy, slope, offset; int a, b, c;
    if (g->samples < 2) return;
    dx = st_add(g->data[1].x, st_neg(g->data[0].x));
    dy = st_add(g->data[1].y, st_neg(g->data[0].y));
    if (dx == ST_INVALID || dy == ST_INVALID || !dx) return;
    if (dy % dx) return;
    slope = dy / dx;
    offset = st_add(g->data[0].y, st_neg(st_mul(slope, g->data[0].x)));
    if (offset == ST_INVALID) return;
    a = st_insert(g, ST_CONST, -1, -1, -1, slope);
    b = st_insert(g, ST_CONST, -1, -1, -1, offset);
    c = st_compose(g, ST_MUL, 0, a);
    st_compose(g, ST_ADD, c, b);
}
static void st_discover(StEngine *g, u32 effort) {
    static const int ops[] = {
        ST_ADD, ST_SUB, ST_MUL, ST_DIV, ST_MOD, ST_MIN, ST_MAX,
        ST_EQ, ST_LT, ST_AND, ST_OR, ST_XOR
    };
    u32 i, j, k, limit, round; int id, seed;
    if (!g->samples) return;
    g->best = -1; g->best_error = ~(u64)0; g->best_cost = ~0u;
    for (i = 0; i < g->count; i++) st_rank(g, (int)i);
    st_affine(g);
    for (round = 0; round < effort; round++) {
        limit = g->count; seed = g->best >= 0 ? g->best : 0;
        for (i = 0; i < limit && g->count < ST_CAP; i++) {
            for (k = 0; k < sizeof ops / sizeof ops[0]; k++) {
                if (g->count >= ST_CAP) break;
                st_compose(g, ops[k], seed, (int)i);
            }
        }
        for (i = 0; i < limit && g->count < ST_CAP; i++) {
            for (j = 0; j < limit && g->count < ST_CAP; j++) {
                for (k = 0; k < sizeof ops / sizeof ops[0]; k++) {
                    if (g->count >= ST_CAP) break;
                    id = st_insert(g, ops[k], (int)i, (int)j, -1, 0);
                    st_rank(g, id);
                }
            }
        }
        if (g->best_error == 0 || g->count >= ST_CAP) break;
    }
}
static int st_verify(const StEngine *g, i64 x, i64 expected) {
    if (g->best < 0 || expected == ST_INVALID) return 0;
    return st_eval(g, g->best, x, 0) == expected;
}
static int st_predict(const StEngine *g, i64 x, i64 *result) {
    i64 candidate, value; u32 i;
    if (!result || g->samples < 2 || g->best < 0 || g->best_error) return 0;
    value = st_eval(g, g->best, x, 0);
    if (value == ST_INVALID) return 0;
    for (i = 0; i < g->count; i++) {
        if (g->nodes[i].cost != g->best_cost) continue;
        if (st_error(g, (int)i) != 0) continue;
        candidate = st_eval(g, (int)i, x, 0);
        if (candidate != value) return 0;
    }
    *result = value; return 1;
}
static int st_reconstruct(const StEngine *g, i64 first, i64 last, i64 *output, u32 capacity) {
    u32 n = 0; i64 x = first;
    if (!output || first > last) return -1;
    while (n < capacity) {
        if (!st_predict(g, x, &output[n])) return -1;
        n++;
        if (x == last) return (int)n;
        x = st_add(x, 1);
        if (x == ST_INVALID) return -1;
    }
    return -1;
}
static int st_refine(StEngine *g, i64 x, i64 expected, u32 effort) {
    if (!st_observe(g, x, expected)) return 0;
    st_discover(g, effort);
    return g->best >= 0 && g->best_error == 0;
}
static u64 st_gcd(u64 a, u64 b) { u64 r; while (b) { r = a % b; a = b; b = r; } return a; }
static int st_invariant(const i64 *v, u32 n, i64 *out) {
    u32 i; u64 scale = 0; i64 d;
    if (!v || !out || !n) return 0;
    for (i = 0; i < n; i++) {
        d = st_add(v[i], st_neg(v[0]));
        if (d == ST_INVALID) return 0;
        out[i] = d; scale = st_gcd(scale, d < 0 ? (u64)(-d) : (u64)d);
    }
    if (scale) for (i = 0; i < n; i++) out[i] /= (i64)scale;
    return 1;
}
static int st_analogous(const i64 *a, const i64 *b, u32 n) {
    i64 x[ST_CAP], y[ST_CAP]; u32 i;
    if (!n || n > ST_CAP) return 0;
    if (!st_invariant(a, n, x) || !st_invariant(b, n, y)) return 0;
    for (i = 0; i < n; i++) if (x[i] != y[i]) return 0;
    return 1;
}

void genesis_structure_init(void *raw) { if (raw) st_init((StEngine *)raw); }
u32 genesis_structure_bytes(void) { return (u32)sizeof(StEngine); }
int genesis_structure_learn(void *raw, i64 x, i64 y, u32 effort) {
    return raw ? st_refine((StEngine *)raw, x, y, effort ? effort : 1) : 0;
}
int genesis_structure_observe(void *raw, i64 x, i64 y) {
    return raw ? st_observe((StEngine *)raw, x, y) : 0;
}
void genesis_structure_discover(void *raw, u32 effort) {
    if (raw) st_discover((StEngine *)raw, effort ? effort : 1);
}
int genesis_structure_predict(const void *raw, i64 x, i64 *result) {
    return raw ? st_predict((const StEngine *)raw, x, result) : 0;
}
int genesis_structure_verify(const void *raw, i64 x, i64 expected) {
    return raw ? st_verify((const StEngine *)raw, x, expected) : 0;
}
int genesis_structure_reconstruct(const void *raw, i64 first, i64 last, i64 *output, u32 capacity) {
    return raw ? st_reconstruct((const StEngine *)raw, first, last, output, capacity) : -1;
}
int genesis_structure_analogy(const i64 *a, const i64 *b, u32 n) { return st_analogous(a, b, n); }
u32 genesis_structure_samples(const void *raw) { return raw ? ((const StEngine *)raw)->samples : 0; }
u32 genesis_structure_nodes(const void *raw) { return raw ? ((const StEngine *)raw)->count : 0; }
u64 genesis_structure_error(const void *raw) { return raw ? ((const StEngine *)raw)->best_error : ~(u64)0; }
u32 genesis_structure_cost(const void *raw) { return raw ? ((const StEngine *)raw)->best_cost : ~0u; }
int genesis_structure_best(const void *raw) { return raw ? ((const StEngine *)raw)->best : -1; }
int genesis_structure_sort_obs(void *raw) {
    StEngine *g = (StEngine *)raw; u32 i, j;
    if (!g) return 0;
    for (i = 1; i < g->samples; i++) {
        StObs t = g->data[i];
        j = i;
        while (j && g->data[j - 1].x > t.x) { g->data[j] = g->data[j - 1]; j--; }
        g->data[j] = t;
    }
    return 1;
}
