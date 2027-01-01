/* Bounded structural induction extension. No CRT, external AI, or floating point. */
#include "gv3_structure_ext.h"

static GS_Value gs_value(i64 x) { GS_Value r; r.value = x; r.valid = 1; return r; }
static GS_Value gs_invalid(void) { GS_Value r; r.value = 0; r.valid = 0; return r; }
static GS_Value gs_add(i64 a, i64 b) {
    if (b > 0 && a > GS_HI - b) return gs_invalid();
    if (b < 0 && a < GS_LO - b) return gs_invalid();
    return gs_value(a + b);
}
static GS_Value gs_sub(i64 a, i64 b) {
    if (b > 0 && a < GS_LO + b) return gs_invalid();
    if (b < 0 && a > GS_HI + b) return gs_invalid();
    return gs_value(a - b);
}
static GS_Value gs_neg(i64 a) { return a == GS_LO ? gs_invalid() : gs_value(-a); }
static GS_Value gs_mul(i64 a, i64 b) {
    if (!a || !b) return gs_value(0);
    if (a > 0) {
        if (b > 0 && a > GS_HI / b) return gs_invalid();
        if (b < 0 && b < GS_LO / a) return gs_invalid();
    } else {
        if (b > 0 && a < GS_LO / b) return gs_invalid();
        if (b < 0 && a < GS_HI / b) return gs_invalid();
    }
    return gs_value(a * b);
}
static GS_Value gs_div(i64 a, i64 b) {
    if (!b || (a == GS_LO && b == -1)) return gs_invalid();
    return gs_value(a / b);
}
static u64 gs_magnitude(i64 a) { return a < 0 ? (u64)0 - (u64)a : (u64)a; }
static u64 gs_distance(i64 a, i64 b) { return a >= b ? (u64)a - (u64)b : (u64)b - (u64)a; }
static u64 gs_gcd(u64 a, u64 b) { while (b) { u64 t = a % b; a = b; b = t; } return a; }
static u32 gs_bits(u64 n) { u32 b = 1; while (n >>= 1) ++b; return b; }
static u32 gs_constant_cost(i64 n) { return 2 + gs_bits(gs_magnitude(n)); }

GS_Value gsk_eval(const GS_Kernel *g, int id, const i64 *x, u32 depth) {
    const GS_Node *n; GS_Value a, b;
    if (!g || !x || id < 0 || (u32)id >= g->nodes || depth > GS_MAX_DEPTH) return gs_invalid();
    n = &g->node[id];
    if (n->op == GS_CONST) return gs_value(n->value);
    if (n->op == GS_VAR) {
        if (n->value < 0 || (u64)n->value >= g->variables) return gs_invalid();
        return gs_value(x[n->value]);
    }
    a = gsk_eval(g, n->a, x, depth + 1);
    if (!a.valid) return a;
    if (n->op == GS_NEG) return gs_neg(a.value);
    if (n->op == GS_ABS) return a.value < 0 ? gs_neg(a.value) : a;
    if (n->op == GS_SELECT) return gsk_eval(g, a.value ? n->b : n->c, x, depth + 1);
    b = gsk_eval(g, n->b, x, depth + 1);
    if (!b.valid) return b;
    switch (n->op) {
    case GS_ADD: return gs_add(a.value, b.value);
    case GS_SUB: return gs_sub(a.value, b.value);
    case GS_MUL: return gs_mul(a.value, b.value);
    case GS_DIV: return gs_div(a.value, b.value);
    case GS_MOD:
        if (!b.value || (a.value == GS_LO && b.value == -1)) return gs_invalid();
        return gs_value(a.value % b.value);
    case GS_MIN: return a.value < b.value ? a : b;
    case GS_MAX: return a.value > b.value ? a : b;
    case GS_EQ: return gs_value(a.value == b.value);
    case GS_LT: return gs_value(a.value < b.value);
    }
    return gs_invalid();
}
static int gs_commutative(u32 op) { return op == GS_ADD || op == GS_MUL || op == GS_MIN || op == GS_MAX || op == GS_EQ; }
int gs_unary(u32 op) { return op == GS_NEG || op == GS_ABS; }
int gs_insert(GS_Kernel *g, u32 op, int a, int b, int c, i64 value) {
    u32 i, cost = 1, depth = 1; GS_Node *n;
    if (!g || op > GS_SELECT) return -1;
    if (gs_commutative(op) && a > b) { int t = a; a = b; b = t; }
    if (op == GS_CONST) { cost = gs_constant_cost(value); a = b = c = -1; }
    else if (op == GS_VAR) {
        if (value < 0 || (u64)value >= g->variables) return -1;
        a = b = c = -1;
    } else {
        if (a < 0 || (u32)a >= g->nodes) return -1;
        cost += g->node[a].cost; depth = g->node[a].depth + 1;
        if (!gs_unary(op)) {
            if (b < 0 || (u32)b >= g->nodes) return -1;
            cost += g->node[b].cost;
            if (depth <= g->node[b].depth) depth = g->node[b].depth + 1;
        } else b = -1;
        if (op == GS_SELECT) {
            if (c < 0 || (u32)c >= g->nodes) return -1;
            cost += g->node[c].cost;
            if (depth <= g->node[c].depth) depth = g->node[c].depth + 1;
        } else c = -1;
        value = 0;
    }
    if (depth > GS_MAX_DEPTH) return -1;
    for (i = 0; i < g->nodes; ++i) {
        n = &g->node[i];
        if (n->op == op && n->a == a && n->b == b && n->c == c && n->value == value) return (int)i;
    }
    if (g->nodes >= GS_MAX_NODES) { g->exhausted = 1; return -1; }
    i = g->nodes++; n = &g->node[i];
    n->op = op; n->a = a; n->b = b; n->c = c; n->value = value; n->cost = cost; n->depth = depth; n->error = ~(u64)0;
    return (int)i;
}
int gs_const(GS_Kernel *g, i64 v) {
    u32 i; int id = gs_insert(g, GS_CONST, -1, -1, -1, v);
    if (id < 0) return -1;
    for (i = 0; i < g->constant_count; ++i) if (g->constants[i] == (u32)id) return id;
    if (g->constant_count < GS_MAX_CONST) g->constants[g->constant_count++] = (u32)id;
    return id;
}
static u64 gs_score(GS_Kernel *g, int id, u32 holdout) {
    u32 i; u64 total = 0, d; GS_Value v;
    for (i = 0; i < g->observations; ++i) {
        if (g->obs[i].holdout != holdout) continue;
        if (g->evaluations >= g->evaluation_limit) { g->exhausted = 1; return ~(u64)0; }
        ++g->evaluations;
        v = gsk_eval(g, id, g->obs[i].x, 0);
        if (!v.valid) return ~(u64)0;
        d = gs_distance(v.value, g->obs[i].y);
        if (d > ~(u64)0 - total) return ~(u64)0;
        total += d;
    }
    return total;
}
static int gs_better(const GS_Kernel *g, u32 a, u32 b) {
    if (g->node[a].error != g->node[b].error) return g->node[a].error < g->node[b].error;
    return g->node[a].cost < g->node[b].cost;
}
static void gs_beam_insert(GS_Kernel *g, u32 id) {
    u32 i, j;
    for (i = 0; i < g->beam_count; ++i) if (g->beam[i] == id) return;
    i = 0;
    while (i < g->beam_count && !gs_better(g, id, g->beam[i])) ++i;
    if (i >= GS_MAX_BEAM) return;
    if (g->beam_count < GS_MAX_BEAM) ++g->beam_count;
    for (j = g->beam_count - 1; j > i; --j) g->beam[j] = g->beam[j - 1];
    g->beam[i] = id;
}
static void gs_rank(GS_Kernel *g, int id) {
    u64 e;
    if (id < 0 || g->exhausted) return;
    e = gs_score(g, id, 0);
    g->node[id].error = e;
    if (e == ~(u64)0) return;
    gs_beam_insert(g, (u32)id);
    if (e < g->best_error || (e == g->best_error && g->node[id].cost < g->best_cost)) {
        g->best = id; g->best_error = e; g->best_cost = g->node[id].cost;
    }
}
static int gs_compose(GS_Kernel *g, u32 op, int a, int b, int c) {
    int id = gs_insert(g, op, a, b, c, 0); gs_rank(g, id); return id;
}
int gs_initialize(GS_Kernel *g, u32 variables) {
    u32 i; i64 k;
    if (!g || !variables || variables > GS_MAX_VARS) return GS_INVALID;
    gv_zero(g, sizeof *g);
    g->variables = variables; g->evaluation_limit = 100000;
    g->best = -1; g->best_cost = ~0u; g->best_error = ~(u64)0;
    for (i = 0; i < variables; ++i) gs_insert(g, GS_VAR, -1, -1, -1, (i64)i);
    for (k = -4; k <= 4; ++k) gs_const(g, k);
    return GS_OK;
}
int gs_observe(GS_Kernel *g, const i64 *x, i64 y, u32 holdout) {
    u32 i, j;
    if (!g || !x) return GS_INVALID;
    holdout = holdout != 0;
    for (i = 0; i < g->observations; ++i) {
        for (j = 0; j < g->variables; ++j) if (g->obs[i].x[j] != x[j]) break;
        if (j == g->variables) return g->obs[i].y == y ? GS_OK : GS_CONFLICT;
    }
    if (g->observations >= GS_MAX_OBS) return GS_CAPACITY;
    i = g->observations++;
    for (j = 0; j < g->variables; ++j) g->obs[i].x[j] = x[j];
    g->obs[i].y = y; g->obs[i].holdout = holdout;
    g->best = -1; g->verified = 0; g->ambiguous = 0;
    return GS_OK;
}
static void gs_affine(GS_Kernel *g) {
    u32 i, j, v; GS_Value dx, dy, slope, p, offset; int a, b, c;
    for (v = 0; v < g->variables; ++v) {
        for (i = 0; i < g->observations; ++i) {
            if (g->obs[i].holdout) continue;
            for (j = i + 1; j < g->observations; ++j) {
                if (g->obs[j].holdout) continue;
                dx = gs_sub(g->obs[j].x[v], g->obs[i].x[v]);
                dy = gs_sub(g->obs[j].y, g->obs[i].y);
                if (!dx.valid || !dy.valid || !dx.value) continue;
                slope = gs_div(dy.value, dx.value);
                if (!slope.valid) continue;
                p = gs_mul(slope.value, dx.value);
                if (!p.valid || p.value != dy.value) continue;
                p = gs_mul(slope.value, g->obs[i].x[v]);
                if (!p.valid) continue;
                offset = gs_sub(g->obs[i].y, p.value);
                if (!offset.valid) continue;
                a = gs_const(g, slope.value); b = gs_const(g, offset.value);
                c = gs_compose(g, GS_MUL, (int)v, a, -1);
                gs_compose(g, GS_ADD, c, b, -1);
                if (g->exhausted) return;
            }
        }
    }
}
static void gs_basis(GS_Kernel *g) {
    u32 i, j, k; int p;
    for (i = 0; i < g->variables; ++i) {
        p = (int)i;
        for (k = 2; k <= 4; ++k) p = gs_compose(g, GS_MUL, p, (int)i, -1);
        gs_compose(g, GS_NEG, (int)i, -1, -1);
        gs_compose(g, GS_ABS, (int)i, -1, -1);
        for (j = i + 1; j < g->variables; ++j) {
            gs_compose(g, GS_ADD, (int)i, (int)j, -1);
            gs_compose(g, GS_SUB, (int)i, (int)j, -1);
            gs_compose(g, GS_MUL, (int)i, (int)j, -1);
            gs_compose(g, GS_DIV, (int)i, (int)j, -1);
            gs_compose(g, GS_MIN, (int)i, (int)j, -1);
            gs_compose(g, GS_MAX, (int)i, (int)j, -1);
        }
    }
}
int gs_discover(GS_Kernel *g, u32 rounds, u32 evaluation_limit) {
    static const u32 ops[] = { GS_ADD, GS_SUB, GS_MUL, GS_DIV, GS_MOD, GS_MIN, GS_MAX, GS_EQ, GS_LT };
    u32 snapshot[GS_MAX_BEAM];
    u32 i, j, k, r, n, training = 0, initial; int condition;
    if (!g || !evaluation_limit) return GS_INVALID;
    for (i = 0; i < g->observations; ++i) if (!g->obs[i].holdout) ++training;
    if (training < 2) return GS_UNKNOWN;
    g->evaluations = 0; g->evaluation_limit = evaluation_limit; g->exhausted = 0;
    g->beam_count = 0; g->best = -1; g->best_error = ~(u64)0; g->best_cost = ~0u; g->verified = 0;
    initial = g->nodes;
    for (i = 0; i < initial; ++i) gs_rank(g, (int)i);
    gs_basis(g); gs_affine(g);
    for (r = 0; r < rounds && !g->exhausted; ++r) {
        n = g->beam_count;
        for (i = 0; i < n; ++i) snapshot[i] = g->beam[i];
        for (i = 0; i < n && !g->exhausted; ++i) {
            for (j = 0; j < n && !g->exhausted; ++j)
                for (k = 0; k < sizeof ops / sizeof ops[0] && !g->exhausted; ++k)
                    gs_compose(g, ops[k], (int)snapshot[i], (int)snapshot[j], -1);
            for (j = 0; j < g->constant_count && !g->exhausted; ++j) {
                gs_compose(g, GS_ADD, (int)snapshot[i], (int)g->constants[j], -1);
                gs_compose(g, GS_MUL, (int)snapshot[i], (int)g->constants[j], -1);
            }
        }
        for (i = 0; i < g->variables && !g->exhausted; ++i) {
            for (j = 0; j < g->constant_count && !g->exhausted; ++j) {
                condition = gs_compose(g, GS_LT, (int)i, (int)g->constants[j], -1);
                for (k = 0; k < n && k < 8 && !g->exhausted; ++k)
                    gs_compose(g, GS_SELECT, condition, (int)snapshot[k], (int)snapshot[(k + 1) % n]);
            }
        }
    }
    if (g->best < 0 || g->best_error) return GS_UNKNOWN;
    return GS_OK;
}
int gs_verify_holdout(GS_Kernel *g) {
    u32 i, count = 0; GS_Value v;
    if (!g || g->best < 0 || g->best_error) return GS_UNKNOWN;
    g->verified = 0;
    for (i = 0; i < g->observations; ++i) {
        if (!g->obs[i].holdout) continue;
        ++count;
        v = gsk_eval(g, g->best, g->obs[i].x, 0);
        if (!v.valid || v.value != g->obs[i].y) return GS_CONFLICT;
    }
    if (!count) return GS_UNKNOWN;
    g->verified = count;
    return GS_OK;
}
int gs_predict(GS_Kernel *g, const i64 *x, i64 *result) {
    u32 i; GS_Value a, b;
    if (!g || !x || !result || g->best < 0 || g->best_error) return GS_UNKNOWN;
    g->ambiguous = 0;
    a = gsk_eval(g, g->best, x, 0);
    if (!a.valid) return GS_OVERFLOW;
    for (i = 0; i < g->nodes; ++i) {
        if (g->node[i].error != 0 || g->node[i].cost != g->best_cost) continue;
        b = gsk_eval(g, (int)i, x, 0);
        if (!b.valid || b.value != a.value) { g->ambiguous = 1; return GS_AMBIGUOUS; }
    }
    *result = a.value;
    return GS_OK;
}
int gs_sequence_next(const i64 *sequence, u32 n, i64 *next, u32 *degree) {
    i64 row[GS_MAX_OBS], tail[GS_MAX_ORDER + 1]; GS_Value v;
    u32 i, k, length; int constant;
    if (!sequence || !next || !degree || n < 3 || n > GS_MAX_OBS) return GS_INVALID;
    for (i = 0; i < n; ++i) row[i] = sequence[i];
    length = n;
    for (k = 0; k <= GS_MAX_ORDER; ++k) {
        tail[k] = row[length - 1];
        constant = length >= 2;
        for (i = 1; i < length; ++i) if (row[i] != row[0]) constant = 0;
        if (constant) {
            v = gs_value(tail[k]);
            while (k) {
                --k; v = gs_add(tail[k], v.value);
                if (!v.valid) return GS_OVERFLOW;
            }
            *next = v.value;
            length = n;
            for (i = 0; i < n; ++i) row[i] = sequence[i];
            *degree = 0;
            while (length >= 2) {
                constant = 1;
                for (i = 1; i < length; ++i) if (row[i] != row[0]) constant = 0;
                if (constant) break;
                for (i = 0; i + 1 < length; ++i) {
                    v = gs_sub(row[i + 1], row[i]);
                    if (!v.valid) return GS_OVERFLOW;
                    row[i] = v.value;
                }
                --length; ++*degree;
            }
            return GS_OK;
        }
        if (length <= 2) break;
        for (i = 0; i + 1 < length; ++i) {
            v = gs_sub(row[i + 1], row[i]);
            if (!v.valid) return GS_OVERFLOW;
            row[i] = v.value;
        }
        --length;
    }
    return GS_UNKNOWN;
}
int gs_recurrence_verify(const i64 *sequence, u32 n, GS_Recurrence *rule) {
    u32 i, j; GS_Value sum, term;
    if (!sequence || !rule || !rule->order || rule->order > GS_MAX_ORDER || n <= rule->order) return GS_INVALID;
    rule->verified = 0;
    for (i = rule->order; i < n; ++i) {
        sum = gs_value(0);
        for (j = 0; j < rule->order; ++j) {
            term = gs_mul(rule->coefficient[j], sequence[i - j - 1]);
            if (!term.valid) return GS_OVERFLOW;
            sum = gs_add(sum.value, term.value);
            if (!sum.valid) return GS_OVERFLOW;
        }
        if (sum.value != sequence[i]) return GS_CONFLICT;
        ++rule->verified;
    }
    return GS_OK;
}
int gs_recurrence_discover(const i64 *sequence, u32 n, GS_Recurrence *result, i64 *next) {
    GS_Recurrence candidate; GS_Value a, b, c; i64 p, q, prediction = 0;
    u32 found = 0, cost, best_cost = ~0u;
    if (!sequence || !result || !next || n < 5) return GS_INVALID;
    candidate.order = 2; candidate.verified = 0;
    candidate.coefficient[0] = candidate.coefficient[1] = 0;
    for (p = -8; p <= 8; ++p) {
        for (q = -8; q <= 8; ++q) {
            candidate.coefficient[0] = p; candidate.coefficient[1] = q;
            if (gs_recurrence_verify(sequence, n, &candidate) != GS_OK) continue;
            a = gs_mul(p, sequence[n - 1]); b = gs_mul(q, sequence[n - 2]);
            if (!a.valid || !b.valid) continue;
            c = gs_add(a.value, b.value);
            if (!c.valid) continue;
            cost = gs_constant_cost(p) + gs_constant_cost(q);
            if (!found || cost < best_cost) {
                *result = candidate; prediction = c.value; best_cost = cost; found = 1;
            } else if (cost == best_cost && prediction != c.value) found = 2;
        }
    }
    if (found == 2) return GS_AMBIGUOUS;
    if (!found) return GS_UNKNOWN;
    *next = prediction;
    return GS_OK;
}
int gs_interpolate(i64 a, i64 b, i64 numerator, i64 denominator, GS_Rational *result) {
    GS_Value d, p, q, r; u64 gcd;
    if (!result || denominator <= 0) return GS_INVALID;
    d = gs_sub(b, a); if (!d.valid) return GS_OVERFLOW;
    p = gs_mul(d.value, numerator); q = gs_mul(a, denominator);
    if (!p.valid || !q.valid) return GS_OVERFLOW;
    r = gs_add(p.value, q.value); if (!r.valid) return GS_OVERFLOW;
    gcd = gs_gcd(gs_magnitude(r.value), (u64)denominator);
    if (!gcd) gcd = 1;
    result->numerator = r.value / (i64)gcd;
    result->denominator = denominator / (i64)gcd;
    return GS_OK;
}
static int gs_transform_point(const GS_Transform *t, GS_Point p, GS_Point *out) {
    GS_Value a, b, c, d, x, y;
    a = gs_mul(t->a, p.x); b = gs_mul(t->b, p.y); c = gs_mul(t->c, p.x); d = gs_mul(t->d, p.y);
    if (!a.valid || !b.valid || !c.valid || !d.valid) return GS_OVERFLOW;
    x = gs_add(a.value, b.value); y = gs_add(c.value, d.value);
    if (!x.valid || !y.valid) return GS_OVERFLOW;
    x = gs_add(x.value, t->tx); y = gs_add(y.value, t->ty);
    if (!x.valid || !y.valid) return GS_OVERFLOW;
    out->x = x.value; out->y = y.value;
    return GS_OK;
}
int gs_geometry_discover(const GS_Point *source, const GS_Point *target, u32 n, GS_Transform *result) {
    static const i64 matrices[8][4] = {
        { 1, 0, 0, 1 }, { 0, -1, 1, 0 }, { -1, 0, 0, -1 }, { 0, 1, -1, 0 },
        { -1, 0, 0, 1 }, { 1, 0, 0, -1 }, { 0, 1, 1, 0 }, { 0, -1, -1, 0 }
    };
    GS_Transform t; GS_Point p; GS_Value x, y; u32 i, j, found = 0;
    if (!source || !target || !result || n < 3) return GS_INVALID;
    for (i = 0; i < 8; ++i) {
        t.a = matrices[i][0]; t.b = matrices[i][1]; t.c = matrices[i][2]; t.d = matrices[i][3];
        t.tx = 0; t.ty = 0; t.verified = 0;
        if (gs_transform_point(&t, source[0], &p) != GS_OK) continue;
        x = gs_sub(target[0].x, p.x); y = gs_sub(target[0].y, p.y);
        if (!x.valid || !y.valid) continue;
        t.tx = x.value; t.ty = y.value;
        for (j = 0; j < n; ++j) {
            if (gs_transform_point(&t, source[j], &p) != GS_OK) break;
            if (p.x != target[j].x || p.y != target[j].y) break;
            ++t.verified;
        }
        if (j == n) { *result = t; ++found; }
    }
    if (found > 1) return GS_AMBIGUOUS;
    return found ? GS_OK : GS_UNKNOWN;
}
int gs_geometry_predict(const GS_Transform *t, GS_Point input, GS_Point *output) {
    if (!t || !output || !t->verified) return GS_INVALID;
    return gs_transform_point(t, input, output);
}
int gs_structural_analogy(const i64 *a, const i64 *b, u32 n) {
    i64 da[GS_MAX_OBS], db[GS_MAX_OBS]; GS_Value x, y; u64 ga = 0, gb = 0; u32 i;
    if (!a || !b || n < 2 || n > GS_MAX_OBS) return GS_INVALID;
    for (i = 0; i < n; ++i) {
        x = gs_sub(a[i], a[0]); y = gs_sub(b[i], b[0]);
        if (!x.valid || !y.valid) return GS_OVERFLOW;
        da[i] = x.value; db[i] = y.value;
        ga = gs_gcd(ga, gs_magnitude(da[i])); gb = gs_gcd(gb, gs_magnitude(db[i]));
    }
    if (!ga || !gb) return ga == gb ? GS_OK : GS_UNKNOWN;
    for (i = 0; i < n; ++i) {
        if ((da[i] < 0) != (db[i] < 0)) return GS_UNKNOWN;
        if (gs_magnitude(da[i]) / ga != gs_magnitude(db[i]) / gb) return GS_UNKNOWN;
    }
    return GS_OK;
}
int gs_reconstruct(GS_Kernel *g, i64 first, i64 last, i64 *output, u32 capacity, u32 *written) {
    i64 x; GS_Value increment; u32 count = 0; int rc;
    if (!g || !output || !written || g->variables != 1 || first > last) return GS_INVALID;
    *written = 0; x = first;
    for (;;) {
        if (count >= capacity) return GS_CAPACITY;
        rc = gs_predict(g, &x, &output[count]);
        if (rc != GS_OK) return rc;
        ++count; *written = count;
        if (x == last) return GS_OK;
        increment = gs_add(x, 1);
        if (!increment.valid) return GS_OVERFLOW;
        x = increment.value;
    }
}
static u32 gs_reachable(const GS_Kernel *g, int id, u8 *seen) {
    const GS_Node *n; u32 total = 1;
    if (id < 0 || (u32)id >= g->nodes) return 0;
    if (seen[id]) return 0;
    seen[id] = 1; n = &g->node[id];
    if (n->op == GS_CONST || n->op == GS_VAR) return total;
    total += gs_reachable(g, n->a, seen);
    if (!gs_unary(n->op)) total += gs_reachable(g, n->b, seen);
    if (n->op == GS_SELECT) total += gs_reachable(g, n->c, seen);
    return total;
}
int gs_compression_measure(const GS_Kernel *g, u64 *observation_bytes, u64 *expression_bytes) {
    u8 seen[GS_MAX_NODES]; u32 i, count;
    if (!g || !observation_bytes || !expression_bytes || g->best < 0 || g->best_error) return GS_UNKNOWN;
    for (i = 0; i < GS_MAX_NODES; ++i) seen[i] = 0;
    count = gs_reachable(g, g->best, seen);
    *observation_bytes = (u64)g->observations * ((u64)g->variables + 1) * sizeof(i64);
    *expression_bytes = (u64)count * 15 + 8;
    return GS_OK;
}
u32 gs_kernel_bytes(void) { return (u32)sizeof(GS_Kernel); }
int genesis_structure_next(const i64 *seq, u32 n, i64 *next, u32 *degree) {
    return gs_sequence_next(seq, n, next, degree) == GS_OK;
}
int genesis_structure_recur(const i64 *seq, u32 n, i64 *next) {
    GS_Recurrence rule;
    return gs_recurrence_discover(seq, n, &rule, next) == GS_OK;
}
