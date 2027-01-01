/* Genesis / Anagenesis bounded formula discovery.
 * Discovers candidate arithmetic expressions from observations.
 * No explicitly supplied target formula required.
 * Integer domain, checked arithmetic, independent holdout validation.
 * No CRT calls. Workspace is caller-owned.
 */
#include "gv3_formula_induction.h"
#include "gv3_intel.h"
#include "gv3_acquire.h"

#define GX_I64_MAX ((GX_I64)0x7FFFFFFFFFFFFFFFui64)
#define GX_I64_MIN (-GX_I64_MAX - 1)
#define GX_BANK 8

static GX_Formula g_last;
static int g_have_last;
static int g_have_formula;
static char g_last_expr[160];
static GX_Formula g_bank[GX_BANK];
static char g_bank_expr[GX_BANK][160];
static char g_bank_name[GX_BANK][32];
static char g_bank_ex[GX_BANK][240];
static u32 g_bank_n;

static int gx_add(GX_I64 a, GX_I64 b, GX_I64 *r)
{
    if (b > 0 && a > GX_I64_MAX - b)
        return 0;
    if (b < 0 && a < GX_I64_MIN - b)
        return 0;
    *r = a + b;
    return 1;
}

static int gx_sub(GX_I64 a, GX_I64 b, GX_I64 *r)
{
    if (b > 0 && a < GX_I64_MIN + b)
        return 0;
    if (b < 0 && a > GX_I64_MAX + b)
        return 0;
    *r = a - b;
    return 1;
}

static GX_U64 gx_abs(GX_I64 a)
{
    if (a >= 0)
        return (GX_U64)a;
    return (GX_U64)(-(a + 1)) + 1;
}

static int gx_mul(GX_I64 a, GX_I64 b, GX_I64 *r)
{
    GX_U64 ua, ub, limit, product;
    int negative;

    if (!a || !b) {
        *r = 0;
        return 1;
    }

    negative = (a < 0) != (b < 0);
    ua = gx_abs(a);
    ub = gx_abs(b);
    limit = negative ? 0x8000000000000000ui64 : 0x7FFFFFFFFFFFFFFFui64;
    if (ua > limit / ub)
        return 0;
    product = ua * ub;
    if (negative) {
        if (product == 0x8000000000000000ui64)
            *r = GX_I64_MIN;
        else
            *r = -(GX_I64)product;
    } else {
        *r = (GX_I64)product;
    }
    return 1;
}

static int gx_apply(GX_U32 op, GX_I64 a, GX_I64 b, GX_I64 *r)
{
    switch (op) {
    case GX_ADD:
        return gx_add(a, b, r);
    case GX_SUB:
        return gx_sub(a, b, r);
    case GX_MUL:
        return gx_mul(a, b, r);
    case GX_DIV:
        if (!b || (a == GX_I64_MIN && b == -1))
            return 0;
        if (a % b)
            return 0;
        *r = a / b;
        return 1;
    case GX_MOD:
        if (!b || (a == GX_I64_MIN && b == -1))
            return 0;
        *r = a % b;
        return 1;
    }
    return 0;
}

int gxi_init(GX_Workspace *w, GX_U32 variables, GX_U64 search_budget)
{
    if (!w || !variables || variables > GX_MAX_VARS)
        return 0;
    gv_zero(w, sizeof *w);
    w->variables = variables;
    w->search_budget = search_budget;
    return 1;
}

int gxi_observe(GX_Workspace *w, const GX_I64 *x, GX_I64 y, GX_U32 holdout)
{
    GX_U32 i, j;
    int same;

    if (!w || !x || w->samples >= GX_MAX_SAMPLES)
        return 0;

    for (i = 0; i < w->samples; ++i) {
        same = 1;
        for (j = 0; j < w->variables; ++j) {
            if (w->sample[i].x[j] != x[j]) {
                same = 0;
                break;
            }
        }
        if (same)
            return 0;
    }

    i = w->samples++;
    for (j = 0; j < w->variables; ++j)
        w->sample[i].x[j] = x[j];
    w->sample[i].y = y;
    w->sample[i].holdout = holdout ? 1 : 0;
    if (holdout)
        ++w->holdout_count;
    else
        ++w->training_count;
    return 1;
}

static int gx_eval_node(const GX_Workspace *w, GX_U32 id, const GX_I64 *x, GX_I64 *result, GX_U32 depth)
{
    const GX_Node *n;
    GX_I64 a, b;

    if (id >= w->nodes || depth > GX_MAX_DEPTH)
        return 0;
    n = &w->node[id];
    if (n->op == GX_CONST) {
        *result = n->value;
        return 1;
    }
    if (n->op == GX_VAR) {
        if (n->value < 0 || (GX_U64)n->value >= w->variables)
            return 0;
        *result = x[(GX_U32)n->value];
        return 1;
    }
    if (n->left >= id || n->right >= id)
        return 0;
    if (!gx_eval_node(w, n->left, x, &a, depth + 1))
        return 0;
    if (!gx_eval_node(w, n->right, x, &b, depth + 1))
        return 0;
    return gx_apply(n->op, a, b, result);
}

static int gx_matches_training(const GX_Workspace *w, GX_U32 id)
{
    GX_U32 i;
    for (i = 0; i < w->samples; ++i) {
        if (w->sample[i].holdout)
            continue;
        if (w->signatures[id][i] != w->sample[i].y)
            return 0;
    }
    return 1;
}

static int gx_validate_holdout(const GX_Workspace *w, GX_U32 id)
{
    GX_U32 i;
    GX_I64 value;
    for (i = 0; i < w->samples; ++i) {
        if (!w->sample[i].holdout)
            continue;
        if (!gx_eval_node(w, id, w->sample[i].x, &value, 0))
            return 0;
        if (value != w->sample[i].y)
            return 0;
    }
    return 1;
}

static int gx_same_expression(const GX_Node *a, const GX_Node *b)
{
    return a->op == b->op && a->left == b->left && a->right == b->right && a->value == b->value;
}

static int gx_insert(GX_Workspace *w, const GX_Node *candidate)
{
    GX_U32 i, j, id;
    GX_I64 value;

    if (w->candidates_tested >= w->search_budget) {
        w->exhausted = 1;
        return 0;
    }
    ++w->candidates_tested;
    if (candidate->depth > GX_MAX_DEPTH || candidate->cost > GX_MAX_COST)
        return 0;
    for (i = 0; i < w->nodes; ++i) {
        if (gx_same_expression(&w->node[i], candidate))
            return 0;
    }
    if (w->nodes >= GX_MAX_NODES) {
        w->exhausted = 1;
        return 0;
    }
    id = w->nodes;
    for (j = 0; j < w->samples; ++j) {
        if (w->sample[j].holdout)
            continue;
        if (candidate->op == GX_CONST) {
            value = candidate->value;
        } else if (candidate->op == GX_VAR) {
            value = w->sample[j].x[(GX_U32)candidate->value];
        } else {
            if (!gx_apply(candidate->op, w->signatures[candidate->left][j], w->signatures[candidate->right][j], &value)) {
                ++w->candidates_rejected;
                return 0;
            }
        }
        w->signatures[id][j] = value;
    }
    w->node[id] = *candidate;
    ++w->nodes;
    return 1;
}

static void gx_seed(GX_Workspace *w, const GX_I64 *constants, GX_U32 count)
{
    GX_Node n;
    GX_U32 i;

    n.left = 0;
    n.right = 0;
    n.depth = 0;
    n.cost = 1;
    for (i = 0; i < w->variables; ++i) {
        n.op = GX_VAR;
        n.value = (GX_I64)i;
        gx_insert(w, &n);
        if (w->exhausted)
            return;
    }
    for (i = 0; i < count; ++i) {
        n.op = GX_CONST;
        n.value = constants[i];
        gx_insert(w, &n);
        if (w->exhausted)
            return;
    }
}

static int gx_redundant(const GX_Workspace *w, GX_U32 op, GX_U32 left, GX_U32 right)
{
    const GX_Node *a = &w->node[left];
    const GX_Node *b = &w->node[right];

    if ((op == GX_ADD || op == GX_MUL) && left > right)
        return 1;
    if (a->op == GX_CONST && b->op == GX_CONST)
        return 1;
    if (op == GX_ADD || op == GX_SUB) {
        if (b->op == GX_CONST && b->value == 0)
            return 1;
    }
    if (op == GX_ADD && a->op == GX_CONST && a->value == 0)
        return 1;
    if (op == GX_MUL) {
        if (a->op == GX_CONST && (a->value == 0 || a->value == 1))
            return 1;
        if (b->op == GX_CONST && (b->value == 0 || b->value == 1))
            return 1;
    }
    if (op == GX_DIV && b->op == GX_CONST && b->value == 1)
        return 1;
    return 0;
}

static void gx_expand_cost(GX_Workspace *w, GX_U32 cost)
{
    GX_U32 i, j, op, limit;
    GX_Node n;

    limit = w->nodes;
    for (i = 0; i < limit; ++i) {
        for (j = 0; j < limit; ++j) {
            if (w->node[i].cost + w->node[j].cost + 1 != cost)
                continue;
            for (op = GX_ADD; op <= GX_MOD; ++op) {
                if (gx_redundant(w, op, i, j))
                    continue;
                n.op = op;
                n.left = i;
                n.right = j;
                n.value = 0;
                n.cost = cost;
                n.depth = w->node[i].depth > w->node[j].depth ? w->node[i].depth + 1 : w->node[j].depth + 1;
                gx_insert(w, &n);
                if (w->exhausted)
                    return;
            }
        }
    }
}

static int gx_same_holdout_values(const GX_Workspace *w, GX_U32 a, GX_U32 b)
{
    GX_U32 i;
    GX_I64 va, vb;

    for (i = 0; i < w->samples; ++i) {
        if (!w->sample[i].holdout)
            continue;
        if (!gx_eval_node(w, a, w->sample[i].x, &va, 0))
            return 0;
        if (!gx_eval_node(w, b, w->sample[i].x, &vb, 0))
            return 0;
        if (va != vb)
            return 0;
    }
    return 1;
}

static int gx_select_cost(GX_Workspace *w, GX_U32 cost)
{
    GX_U32 i, trained = 0, passed = 0, first = 0;

    w->equivalent_candidates = 0;
    for (i = 0; i < w->nodes; ++i) {
        if (w->node[i].cost != cost)
            continue;
        if (!gx_matches_training(w, i))
            continue;
        ++trained;
        if (!gx_validate_holdout(w, i)) {
            ++w->candidates_rejected;
            continue;
        }
        if (!passed)
            first = i;
        else if (!gx_same_holdout_values(w, first, i)) {
            w->equivalent_candidates = trained;
            w->ambiguous = 1;
            return GX_AMBIGUOUS;
        }
        ++passed;
    }
    w->equivalent_candidates = trained;
    if (!passed)
        return GX_NOT_FOUND;
    w->selected = first;
    w->selected_cost = cost;
    return GX_DISCOVERED;
}

static int gx_has_constant(const GX_I64 *constants, GX_U32 count, GX_I64 value)
{
    GX_U32 i;
    for (i = 0; i < count; ++i) {
        if (constants[i] == value)
            return 1;
    }
    return 0;
}

static GX_U32 gx_merge_constants(const GX_I64 *constants, GX_U32 count, GX_I64 *merged)
{
    GX_U32 i, n = 0;

    for (i = 0; i < count && n < GX_MAX_CONSTANTS; ++i) {
        if (!gx_has_constant(merged, n, constants[i]))
            merged[n++] = constants[i];
    }
    return n;
}

static int gx_find_leaf(const GX_Workspace *w, GX_U32 op, GX_I64 value, GX_U32 *id)
{
    GX_U32 i;
    for (i = 0; i < w->nodes; ++i) {
        if (w->node[i].op == op && w->node[i].value == value) {
            *id = i;
            return 1;
        }
    }
    return 0;
}

static int gx_ensure_leaf(GX_Workspace *w, GX_U32 op, GX_I64 value, GX_U32 *id)
{
    GX_Node n;

    if (gx_find_leaf(w, op, value, id))
        return 1;
    n.op = op;
    n.left = 0;
    n.right = 0;
    n.depth = 0;
    n.cost = 1;
    n.value = value;
    if (!gx_insert(w, &n))
        return gx_find_leaf(w, op, value, id);
    *id = w->nodes - 1;
    return 1;
}

static int gx_ensure_op(GX_Workspace *w, GX_U32 op, GX_U32 left, GX_U32 right, GX_U32 *id)
{
    GX_Node n;
    GX_U32 i;

    n.op = op;
    n.left = left;
    n.right = right;
    n.value = 0;
    n.cost = w->node[left].cost + w->node[right].cost + 1;
    n.depth = w->node[left].depth > w->node[right].depth ? w->node[left].depth + 1 : w->node[right].depth + 1;
    for (i = 0; i < w->nodes; ++i) {
        if (gx_same_expression(&w->node[i], &n)) {
            *id = i;
            return 1;
        }
    }
    if (n.cost > GX_MAX_COST || n.depth > GX_MAX_DEPTH)
        return 0;
    if (!gx_insert(w, &n))
        return 0;
    *id = w->nodes - 1;
    return 1;
}

static int gx_training_nth(const GX_Workspace *w, GX_U32 nth, GX_U32 *index)
{
    GX_U32 i, seen = 0;
    for (i = 0; i < w->samples; ++i) {
        if (w->sample[i].holdout)
            continue;
        if (seen == nth) {
            *index = i;
            return 1;
        }
        ++seen;
    }
    return 0;
}

static int gx_hypothesize_unary_power(GX_Workspace *w, GX_U32 power)
{
    GX_U32 x, acc, i, sample;
    GX_I64 got;

    if (w->variables != 1 || power < 2)
        return 1;
    if (!gx_ensure_leaf(w, GX_VAR, 0, &x))
        return 0;
    acc = x;
    for (i = 1; i < power; ++i) {
        if (!gx_ensure_op(w, GX_MUL, acc, x, &acc))
            return 0;
    }
    for (sample = 0; sample < w->samples; ++sample) {
        if (w->sample[sample].holdout)
            continue;
        if (!gx_eval_node(w, acc, w->sample[sample].x, &got, 0) || got != w->sample[sample].y)
            return 1;
    }
    return 1;
}

static int gx_hypothesize_affine(GX_Workspace *w)
{
    GX_U32 i0, i1, j, k, x, ca, cb, mul, add;
    GX_I64 dx, dy, a, b, pred, ax;
    const GX_Sample *s0, *s1;

    if (w->variables != 1 || w->training_count < 2)
        return 1;
    if (!gx_training_nth(w, 0, &i0))
        return 1;
    for (j = 1; j < w->training_count; ++j) {
        if (!gx_training_nth(w, j, &i1))
            return 1;
        s0 = &w->sample[i0];
        s1 = &w->sample[i1];
        if (s0->x[0] == s1->x[0])
            continue;
        if (!gx_sub(s1->x[0], s0->x[0], &dx) || !gx_sub(s1->y, s0->y, &dy))
            return 1;
        if (!dx || dy % dx)
            continue;
        a = dy / dx;
        if (!gx_mul(a, s0->x[0], &ax) || !gx_sub(s0->y, ax, &b))
            continue;
        for (k = 0; k < w->samples; ++k) {
            if (w->sample[k].holdout)
                continue;
            if (!gx_mul(a, w->sample[k].x[0], &ax) || !gx_add(ax, b, &pred) || pred != w->sample[k].y)
                goto next_pair;
        }
        if (!gx_ensure_leaf(w, GX_VAR, 0, &x))
            return 0;
        if (!a && !b)
            return 1;
        if (a == 1) {
            mul = x;
        } else if (!a) {
            mul = 0;
        } else {
            if (!gx_ensure_leaf(w, GX_CONST, a, &ca))
                return 0;
            if (!gx_ensure_op(w, GX_MUL, ca, x, &mul))
                return 0;
        }
        if (!b)
            return 1;
        if (!a) {
            if (!gx_ensure_leaf(w, GX_CONST, b, &cb))
                return 0;
            return 1;
        }
        if (!gx_ensure_leaf(w, GX_CONST, b, &cb))
            return 0;
        if (!gx_ensure_op(w, GX_ADD, mul, cb, &add))
            return 0;
        return 1;
next_pair:
        continue;
    }
    return 1;
}

static int gx_det3(GX_I64 a11, GX_I64 a12, GX_I64 a13, GX_I64 a21, GX_I64 a22, GX_I64 a23,
                   GX_I64 a31, GX_I64 a32, GX_I64 a33, GX_I64 *out)
{
    GX_I64 p1, p2, p3, p4, p5, p6, t1, t2, t3;

    if (!gx_mul(a22, a33, &p1) || !gx_mul(a23, a32, &p2) || !gx_sub(p1, p2, &t1) || !gx_mul(a11, t1, &t1))
        return 0;
    if (!gx_mul(a21, a33, &p3) || !gx_mul(a23, a31, &p4) || !gx_sub(p3, p4, &t2) || !gx_mul(a12, t2, &t2))
        return 0;
    if (!gx_mul(a21, a32, &p5) || !gx_mul(a22, a31, &p6) || !gx_sub(p5, p6, &t3) || !gx_mul(a13, t3, &t3))
        return 0;
    if (!gx_sub(t1, t2, out) || !gx_add(*out, t3, out))
        return 0;
    return 1;
}

static int gx_hypothesize_quadratic(GX_Workspace *w)
{
    GX_U32 i0, i1, i2, j, x, xx, ca, cb, cc, ax2, bx, sum, add;
    GX_I64 x0, x1, x2, y0, y1, y2, d, da, db, dc, a, b, c, pred, t, xsq;
    GX_I64 m11, m21, m31;

    if (w->variables != 1 || w->training_count < 3)
        return 1;
    if (!gx_training_nth(w, 0, &i0) || !gx_training_nth(w, 1, &i1) || !gx_training_nth(w, 2, &i2))
        return 1;
    x0 = w->sample[i0].x[0];
    x1 = w->sample[i1].x[0];
    x2 = w->sample[i2].x[0];
    y0 = w->sample[i0].y;
    y1 = w->sample[i1].y;
    y2 = w->sample[i2].y;
    if (x0 == x1 || x0 == x2 || x1 == x2)
        return 1;
    if (!gx_mul(x0, x0, &m11) || !gx_mul(x1, x1, &m21) || !gx_mul(x2, x2, &m31))
        return 1;
    if (!gx_det3(m11, x0, 1, m21, x1, 1, m31, x2, 1, &d) || !d)
        return 1;
    if (!gx_det3(y0, x0, 1, y1, x1, 1, y2, x2, 1, &da) || da % d)
        return 1;
    if (!gx_det3(m11, y0, 1, m21, y1, 1, m31, y2, 1, &db) || db % d)
        return 1;
    if (!gx_det3(m11, x0, y0, m21, x1, y1, m31, x2, y2, &dc) || dc % d)
        return 1;
    a = da / d;
    b = db / d;
    c = dc / d;
    if (!a)
        return 1;
    for (j = 0; j < w->samples; ++j) {
        if (w->sample[j].holdout)
            continue;
        if (!gx_mul(w->sample[j].x[0], w->sample[j].x[0], &xsq) || !gx_mul(a, xsq, &t) ||
            !gx_mul(b, w->sample[j].x[0], &pred) || !gx_add(t, pred, &pred) || !gx_add(pred, c, &pred) ||
            pred != w->sample[j].y)
            return 1;
    }
    if (!gx_ensure_leaf(w, GX_VAR, 0, &x) || !gx_ensure_op(w, GX_MUL, x, x, &xx))
        return 0;
    if (a == 1)
        ax2 = xx;
    else if (!gx_ensure_leaf(w, GX_CONST, a, &ca) || !gx_ensure_op(w, GX_MUL, ca, xx, &ax2))
        return 0;
    if (!b)
        sum = ax2;
    else if (b == 1) {
        if (!gx_ensure_op(w, GX_ADD, ax2, x, &sum))
            return 0;
    } else if (!gx_ensure_leaf(w, GX_CONST, b, &cb) || !gx_ensure_op(w, GX_MUL, cb, x, &bx) ||
               !gx_ensure_op(w, GX_ADD, ax2, bx, &sum))
        return 0;
    if (!c)
        return 1;
    if (!gx_ensure_leaf(w, GX_CONST, c, &cc) || !gx_ensure_op(w, GX_ADD, sum, cc, &add))
        return 0;
    (void)add;
    return 1;
}

static int gx_hypothesize_binary(GX_Workspace *w)
{
    GX_U32 x0, x1, id, j, op;
    GX_I64 got;
    static const GX_U32 ops[] = { GX_ADD, GX_SUB, GX_MUL, GX_DIV };

    if (w->variables != 2)
        return 1;
    if (!gx_ensure_leaf(w, GX_VAR, 0, &x0) || !gx_ensure_leaf(w, GX_VAR, 1, &x1))
        return 0;
    for (op = 0; op < 4; ++op) {
        if (!gx_ensure_op(w, ops[op], x0, x1, &id))
            continue;
        for (j = 0; j < w->samples; ++j) {
            if (w->sample[j].holdout)
                continue;
            if (!gx_eval_node(w, id, w->sample[j].x, &got, 0) || got != w->sample[j].y)
                break;
        }
    }
    return 1;
}

static int gx_hypothesize(GX_Workspace *w)
{
    if (!gx_hypothesize_unary_power(w, 2) || !gx_hypothesize_unary_power(w, 3))
        return 0;
    if (!gx_hypothesize_affine(w) || !gx_hypothesize_quadratic(w) || !gx_hypothesize_binary(w))
        return 0;
    return !w->exhausted;
}

int gxi_discover(GX_Workspace *w, const GX_I64 *constants, GX_U32 constant_count)
{
    GX_U32 cost, merged_n;
    GX_I64 merged[GX_MAX_CONSTANTS];
    int result;

    if (!w || !constants || !constant_count || constant_count > GX_MAX_CONSTANTS ||
        w->training_count < 3 || w->holdout_count < 2)
        return GX_INVALID;

    w->nodes = 0;
    w->selected = 0;
    w->selected_cost = 0;
    w->equivalent_candidates = 0;
    w->candidates_tested = 0;
    w->candidates_rejected = 0;
    w->exhausted = 0;
    w->ambiguous = 0;
    merged_n = gx_merge_constants(constants, constant_count, merged);
    gx_seed(w, merged, merged_n);
    if (w->exhausted)
        return GX_EXHAUSTED;
    if (!gx_hypothesize(w))
        return w->exhausted ? GX_EXHAUSTED : GX_NOT_FOUND;

    for (cost = 1; cost <= GX_MAX_COST; cost += 2) {
        result = gx_select_cost(w, cost);
        if (result == GX_DISCOVERED || result == GX_AMBIGUOUS)
            return result;
    }

    for (cost = 3; cost <= GX_MAX_COST; cost += 2) {
        gx_expand_cost(w, cost);
        result = gx_select_cost(w, cost);
        if (result == GX_DISCOVERED || result == GX_AMBIGUOUS)
            return result;
        if (w->exhausted)
            return GX_EXHAUSTED;
    }
    return GX_NOT_FOUND;
}

int gxi_predict(const GX_Workspace *w, const GX_I64 *inputs, GX_I64 *result)
{
    if (!w || !inputs || !result || w->ambiguous || !w->selected_cost)
        return 0;
    if (!gx_validate_holdout(w, w->selected))
        return 0;
    return gx_eval_node(w, w->selected, inputs, result, 0);
}

static int gxi_export_node(const GX_Workspace *w, GX_U32 id, GX_Formula *f, GX_U32 *out)
{
    GX_Node n;
    GX_U32 left, right;

    if (id >= w->nodes)
        return 0;
    n = w->node[id];
    if (n.op >= GX_ADD) {
        if (!gxi_export_node(w, n.left, f, &left))
            return 0;
        if (!gxi_export_node(w, n.right, f, &right))
            return 0;
        n.left = left;
        n.right = right;
    }
    if (f->count >= GX_MAX_COST)
        return 0;
    *out = f->count;
    f->nodes[f->count++] = n;
    return 1;
}

int gxi_export(const GX_Workspace *w, GX_Formula *formula)
{
    if (!w || !formula || !w->selected_cost || w->ambiguous)
        return 0;
    if (!gx_validate_holdout(w, w->selected))
        return 0;
    formula->count = 0;
    formula->root = 0;
    formula->variables = w->variables;
    return gxi_export_node(w, w->selected, formula, &formula->root);
}

int gxi_reconstruct(const GX_Formula *formula, const GX_I64 *inputs, GX_I64 *result)
{
    GX_I64 values[GX_MAX_COST];
    const GX_Node *n;
    GX_U32 i;

    if (!formula || !inputs || !result || !formula->count || formula->count > GX_MAX_COST ||
        !formula->variables || formula->variables > GX_MAX_VARS || formula->root != formula->count - 1)
        return 0;

    for (i = 0; i < formula->count; ++i) {
        n = &formula->nodes[i];
        if (n->op == GX_CONST) {
            values[i] = n->value;
            continue;
        }
        if (n->op == GX_VAR) {
            if (n->value < 0 || (GX_U64)n->value >= formula->variables)
                return 0;
            values[i] = inputs[(GX_U32)n->value];
            continue;
        }
        if (n->op > GX_MOD || n->left >= i || n->right >= i)
            return 0;
        if (!gx_apply(n->op, values[n->left], values[n->right], &values[i]))
            return 0;
    }
    *result = values[formula->root];
    return 1;
}

static void put(char *out, u32 cap, u32 *n, const char *s)
{
    while (s && *s && *n + 1 < cap)
        out[(*n)++] = *s++;
    if (out && cap)
        out[*n] = 0;
}

static void puti(char *out, u32 cap, u32 *n, i64 v)
{
    char t[24];
    int i = 23;
    u64 x;
    t[23] = 0;
    if (v < 0) {
        put(out, cap, n, "-");
        x = (u64)(-(v + 1)) + 1;
    } else
        x = (u64)v;
    do {
        t[--i] = (char)('0' + x % 10);
        x /= 10;
    } while (x);
    put(out, cap, n, t + i);
}

static int emit_node(const GX_Formula *f, GX_U32 id, char *out, u32 cap, u32 *n)
{
    const GX_Node *nd;
    const char *op = 0;
    if (!f || id >= f->count)
        return 0;
    nd = &f->nodes[id];
    if (nd->op == GX_CONST) {
        puti(out, cap, n, nd->value);
        return 1;
    }
    if (nd->op == GX_VAR) {
        if (f->variables == 1)
            put(out, cap, n, "x");
        else {
            put(out, cap, n, "x");
            puti(out, cap, n, nd->value);
        }
        return 1;
    }
    if (nd->op == GX_ADD) op = "+";
    else if (nd->op == GX_SUB) op = "-";
    else if (nd->op == GX_MUL) op = "*";
    else if (nd->op == GX_DIV) op = "/";
    else if (nd->op == GX_MOD) op = "%";
    else return 0;
    put(out, cap, n, "(");
    if (!emit_node(f, nd->left, out, cap, n))
        return 0;
    put(out, cap, n, op);
    if (!emit_node(f, nd->right, out, cap, n))
        return 0;
    put(out, cap, n, ")");
    return 1;
}

int gxi_formula_emit(const GX_Formula *formula, char *out, u32 cap)
{
    u32 n = 0;
    if (!formula || !out || cap < 8)
        return 0;
    out[0] = 0;
    if (!emit_node(formula, formula->root, out, cap, &n))
        return 0;
    return n != 0;
}

static void putu32(char *out, u32 cap, u32 *n, GX_U32 v)
{
    puti(out, cap, n, (i64)v);
}

int gxi_formula_pack(const GX_Formula *formula, char *out, u32 cap)
{
    u32 n = 0, i;
    if (!formula || !out || cap < 16 || !formula->count || formula->count > GX_MAX_COST)
        return 0;
    out[0] = 0;
    put(out, cap, &n, "GXF1 ");
    putu32(out, cap, &n, formula->variables);
    put(out, cap, &n, " ");
    putu32(out, cap, &n, formula->count);
    put(out, cap, &n, " ");
    putu32(out, cap, &n, formula->root);
    for (i = 0; i < formula->count; ++i) {
        put(out, cap, &n, " ");
        putu32(out, cap, &n, formula->nodes[i].op);
        put(out, cap, &n, " ");
        putu32(out, cap, &n, formula->nodes[i].left);
        put(out, cap, &n, " ");
        putu32(out, cap, &n, formula->nodes[i].right);
        put(out, cap, &n, " ");
        putu32(out, cap, &n, formula->nodes[i].depth);
        put(out, cap, &n, " ");
        putu32(out, cap, &n, formula->nodes[i].cost);
        put(out, cap, &n, " ");
        puti(out, cap, &n, formula->nodes[i].value);
    }
    return n != 0 && n + 1 < cap;
}

static int parse_i64_tok(const char **p, i64 *out)
{
    const char *s;
    int neg = 0;
    u64 v = 0, lim, d;
    if (!p || !*p || !out)
        return 0;
    s = *p;
    while (*s == ' ')
        s++;
    if (*s == '-') {
        neg = 1;
        s++;
    }
    if (*s < '0' || *s > '9')
        return 0;
    lim = neg ? 0x8000000000000000ui64 : 0x7FFFFFFFFFFFFFFFui64;
    while (*s >= '0' && *s <= '9') {
        d = (u64)(*s - '0');
        if (d > lim || v > (lim - d) / 10ull)
            return 0;
        v = v * 10ull + d;
        s++;
    }
    if (neg)
        *out = (v == 0x8000000000000000ui64) ? (i64)0x8000000000000000ui64 : -(i64)v;
    else
        *out = (i64)v;
    *p = s;
    return 1;
}

static int parse_u32_tok(const char **p, GX_U32 *out)
{
    i64 v;
    if (!parse_i64_tok(p, &v) || v < 0 || v > 0xFFFFFFFFll)
        return 0;
    *out = (GX_U32)v;
    return 1;
}

int gxi_formula_unpack(const char *text, GX_Formula *formula)
{
    const char *p;
    GX_U32 i;
    if (!text || !formula)
        return 0;
    p = text;
    while (*p == ' ')
        p++;
    if (p[0] == 'f' && p[1] == 'o' && p[2] == 'r' && p[3] == 'm' && p[4] == 'u' && p[5] == 'l' && p[6] == 'a' && p[7] == ' ')
        p += 8;
    if (!(p[0] == 'G' && p[1] == 'X' && p[2] == 'F' && p[3] == '1' && p[4] == ' '))
        return 0;
    p += 5;
    gv_zero(formula, sizeof *formula);
    if (!parse_u32_tok(&p, &formula->variables) || !formula->variables || formula->variables > GX_MAX_VARS)
        return 0;
    if (!parse_u32_tok(&p, &formula->count) || !formula->count || formula->count > GX_MAX_COST)
        return 0;
    if (!parse_u32_tok(&p, &formula->root) || formula->root != formula->count - 1)
        return 0;
    for (i = 0; i < formula->count; ++i) {
        if (!parse_u32_tok(&p, &formula->nodes[i].op) || formula->nodes[i].op > GX_MOD)
            return 0;
        if (!parse_u32_tok(&p, &formula->nodes[i].left))
            return 0;
        if (!parse_u32_tok(&p, &formula->nodes[i].right))
            return 0;
        if (!parse_u32_tok(&p, &formula->nodes[i].depth))
            return 0;
        if (!parse_u32_tok(&p, &formula->nodes[i].cost))
            return 0;
        if (!parse_i64_tok(&p, &formula->nodes[i].value))
            return 0;
    }
    while (*p == ' ')
        p++;
    return *p == 0;
}

static void copy_why(char *why, u32 cap, const char *s)
{
    u32 i = 0;
    if (!why || !cap)
        return;
    while (s && s[i] && i + 1 < cap) {
        why[i] = s[i];
        i++;
    }
    why[i] = 0;
}

static void copy_text(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    while (s && s[i] && i + 1 < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int same_text(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return !*a && !*b;
}

static void bank_clear(void)
{
    g_bank_n = 0;
}

static int bank_store(const char *name, const GX_Formula *formula, const GX_Workspace *w)
{
    u32 i, n = 0, held = 0;
    if (!name || !formula || !w || g_bank_n >= GX_BANK)
        return 0;
    for (i = 0; i < g_bank_n; ++i) {
        if (same_text(g_bank_name[i], name))
            break;
    }
    if (i == g_bank_n)
        g_bank_n++;
    copy_text(g_bank_name[i], sizeof g_bank_name[i], name);
    g_bank[i] = *formula;
    g_bank_expr[i][0] = 0;
    if (!gxi_formula_emit(formula, g_bank_expr[i], sizeof g_bank_expr[i]))
        return 0;
    g_bank_ex[i][0] = 0;
    for (held = 0; held < w->samples; ++held) {
        if (!w->sample[held].holdout)
            continue;
        if (n)
            put(g_bank_ex[i], sizeof g_bank_ex[i], &n, " | ");
        if (w->variables == 1) {
            put(g_bank_ex[i], sizeof g_bank_ex[i], &n, "x=");
            puti(g_bank_ex[i], sizeof g_bank_ex[i], &n, w->sample[held].x[0]);
            put(g_bank_ex[i], sizeof g_bank_ex[i], &n, " y=");
            puti(g_bank_ex[i], sizeof g_bank_ex[i], &n, w->sample[held].y);
        } else {
            put(g_bank_ex[i], sizeof g_bank_ex[i], &n, "x0=");
            puti(g_bank_ex[i], sizeof g_bank_ex[i], &n, w->sample[held].x[0]);
            put(g_bank_ex[i], sizeof g_bank_ex[i], &n, " x1=");
            puti(g_bank_ex[i], sizeof g_bank_ex[i], &n, w->sample[held].x[1]);
            put(g_bank_ex[i], sizeof g_bank_ex[i], &n, " z=");
            puti(g_bank_ex[i], sizeof g_bank_ex[i], &n, w->sample[held].y);
        }
    }
    return g_bank_ex[i][0] != 0;
}

static int set_last_formula(const GX_Formula *formula)
{
    if (!formula)
        return 0;
    g_last = *formula;
    g_have_last = 1;
    g_have_formula = 1;
    g_last_expr[0] = 0;
    return gxi_formula_emit(formula, g_last_expr, sizeof g_last_expr);
}

static int discover_observations(GX_Workspace *w, GX_U32 variables, const GX_I64 *rows, GX_U32 count,
                                 const GX_I64 *constants, GX_U32 constant_count, GX_Formula *out)
{
    GX_U32 i, j;
    GX_I64 x[GX_MAX_VARS];
    if (!w || !rows || !constants || !out || count < 5 || !variables || variables > GX_MAX_VARS)
        return 0;
    if (!gxi_init(w, variables, 200000))
        return 0;
    for (i = 0; i < count; ++i) {
        for (j = 0; j < variables; ++j)
            x[j] = rows[i * (variables + 1) + j];
        if (!gxi_observe(w, x, rows[i * (variables + 1) + variables], i + 2 >= count))
            return 0;
    }
    if (gxi_discover(w, constants, constant_count) != GX_DISCOVERED)
        return 0;
    if (!gxi_export(w, out))
        return 0;
    for (i = 0; i < w->samples; ++i) {
        GX_I64 got;
        if (!w->sample[i].holdout)
            continue;
        if (!gxi_predict(w, w->sample[i].x, &got) || got != w->sample[i].y)
            return 0;
        if (!gxi_reconstruct(out, w->sample[i].x, &got) || got != w->sample[i].y)
            return 0;
    }
    return 1;
}

int gxi_induction_smoke(GX_Workspace *w)
{
    static const GX_I64 constants[] = { -1, 0, 1, 2, 3, 5, 10, 100 };
    static const GX_I64 observations[][2] = {
        { 2, 4 }, { 3, 9 }, { 5, 25 }, { 7, 49 }, { 9, 81 }
    };
    GX_Formula retained;
    GX_I64 input[1];
    GX_I64 output;
    GX_U32 i;

    if (!gxi_init(w, 1, 100000))
        return 0;
    for (i = 0; i < 5; ++i) {
        input[0] = observations[i][0];
        if (!gxi_observe(w, input, observations[i][1], i >= 3))
            return 0;
    }
    if (gxi_discover(w, constants, (GX_U32)(sizeof(constants) / sizeof(constants[0]))) != GX_DISCOVERED)
        return 0;
    if (!gxi_export(w, &retained))
        return 0;
    input[0] = 13;
    if (!gxi_reconstruct(&retained, input, &output))
        return 0;
    if (output != 169)
        return 0;
    if (!set_last_formula(&retained))
        return 0;
    if (!bank_store("induced", &retained, w))
        return 0;
    return 1;
}

static void kv(char *out, u32 cap, u32 *n, const char *k, const char *v)
{
    put(out, cap, n, k);
    put(out, cap, n, v);
    put(out, cap, n, "\n");
}
static void kn(char *out, u32 cap, u32 *n, const char *k, u64 v)
{
    put(out, cap, n, k);
    puti(out, cap, n, (i64)v);
    put(out, cap, n, "\n");
}

int gv3_formula_set_last_expr(const char *expr)
{
    u32 i = 0;
    if (!expr || !expr[0])
        return 0;
    while (expr[i] && i + 1 < sizeof g_last_expr) {
        g_last_expr[i] = expr[i];
        i++;
    }
    g_last_expr[i] = 0;
    if (!g_last_expr[0])
        return 0;
    g_have_last = 1;
    return 1;
}

static int starts_with(const char *s, const char *p)
{
    if (!s || !p)
        return 0;
    while (*p) {
        if (*s != *p)
            return 0;
        s++;
        p++;
    }
    return 1;
}

static int restore_from_intel(void)
{
    char *text, *line, *c;
    u32 n = 0;
    GX_Formula formula;
    char expr[160];
    int have = 0;

    text = gv3_intel_load(&n);
    if (!text)
        return 0;
    c = text;
    bank_clear();
    while ((line = gv_line(&c)) != 0) {
        if (starts_with(line, "REC ")) {
            have = 0;
            gv_zero(&formula, sizeof formula);
            expr[0] = 0;
        } else if (starts_with(line, "formula ")) {
            if (gxi_formula_unpack(line, &formula))
                have = 1;
        } else if (starts_with(line, "rule ")) {
            copy_text(expr, sizeof expr, line);
        } else if (starts_with(line, "ENDREC") && have) {
            if (g_bank_n < GX_BANK) {
                u32 idx = g_bank_n++;
                g_bank[idx] = formula;
                g_bank_expr[idx][0] = 0;
                gxi_formula_emit(&formula, g_bank_expr[idx], sizeof g_bank_expr[idx]);
                copy_text(g_bank_name[idx], sizeof g_bank_name[idx], "retained");
            }
            if (starts_with(expr, "rule induced("))
                set_last_formula(&formula);
        }
    }
    gv_free(text);
    return g_have_formula && g_last_expr[0];
}

int gv3_formula_restore_last(char *why, u32 cap)
{
    if (why && cap)
        why[0] = 0;
    if (g_have_formula && g_last_expr[0])
        return 1;
    if (!restore_from_intel()) {
        copy_why(why, cap, "no retained formula could be reconstructed");
        return 0;
    }
    return 1;
}

int gv3_formula_last_expr(char *out, u32 cap)
{
    u32 i = 0;
    if (!out || !cap)
        return 0;
    out[0] = 0;
    if ((!g_have_last || !g_last_expr[0]) && !restore_from_intel())
        return 0;
    if (!g_have_last || !g_last_expr[0])
        return 0;
    while (g_last_expr[i] && i + 1 < cap) {
        out[i] = g_last_expr[i];
        i++;
    }
    out[i] = 0;
    return 1;
}

static int eval_last_expr(i64 input, i64 *out)
{
    char bound[160];
    u32 bn = 0, i = 0;
    i64 got = 0;

    if (!g_last_expr[0] || !out)
        return 0;
    bound[0] = 0;
    while (g_last_expr[i]) {
        if (g_last_expr[i] == 'x' && (i == 0 || (g_last_expr[i - 1] < 'a' || g_last_expr[i - 1] > 'z')) &&
            (g_last_expr[i + 1] < 'a' || g_last_expr[i + 1] > 'z') &&
            (g_last_expr[i + 1] < '0' || g_last_expr[i + 1] > '9')) {
            puti(bound, sizeof bound, &bn, input);
        } else if (bn + 1 < sizeof bound) {
            bound[bn++] = g_last_expr[i];
            bound[bn] = 0;
        } else {
            return 0;
        }
        i++;
    }
    if (gv3_eval(bound, 0, &got) != EV_OK)
        return 0;
    *out = got;
    return 1;
}

int gv3_formula_last_query(i64 input, i64 *out)
{
    GX_I64 in[1];
    if (!out)
        return 0;
    if ((!g_have_last || !g_have_formula) && !restore_from_intel())
        return 0;
    if (!g_have_last)
        return 0;
    if (g_have_formula) {
        in[0] = input;
        if (gxi_reconstruct(&g_last, in, out))
            return 1;
    }
    return eval_last_expr(input, out);
}

u32 gv3_formula_retained_count(void)
{
    if (!g_bank_n)
        restore_from_intel();
    return g_bank_n;
}

int gv3_formula_retained_expr(u32 index, char *out, u32 cap)
{
    if (!out || !cap)
        return 0;
    out[0] = 0;
    if (!g_bank_n && !restore_from_intel())
        return 0;
    if (index >= g_bank_n)
        return 0;
    copy_text(out, cap, g_bank_expr[index]);
    return out[0] != 0;
}

int gv3_formula_retained_reconstruct(u32 index, const i64 *inputs, i64 *out)
{
    if (!inputs || !out)
        return 0;
    if (!g_bank_n && !restore_from_intel())
        return 0;
    if (index >= g_bank_n)
        return 0;
    return gxi_reconstruct(&g_bank[index], inputs, out);
}

static int retain_one(const char *rec, const char *rule_name, const GX_Formula *formula, const char *expr, char *why, u32 cap)
{
    char block[640];
    char packed[400];
    u32 n = 0;
    block[0] = 0;
    packed[0] = 0;
    if (!gxi_formula_pack(formula, packed, sizeof packed)) {
        copy_why(why, cap, "cannot pack the discovered formula");
        return 0;
    }
    put(block, sizeof block, &n, "REC ");
    put(block, sizeof block, &n, rec);
    put(block, sizeof block, &n, "\nformula ");
    put(block, sizeof block, &n, packed);
    put(block, sizeof block, &n, "\nrule ");
    put(block, sizeof block, &n, rule_name);
    put(block, sizeof block, &n, formula->variables == 1 ? "(x)=" : "(x0,x1)=");
    put(block, sizeof block, &n, expr);
    put(block, sizeof block, &n, "\nprocedure ");
    put(block, sizeof block, &n, rec);
    put(block, sizeof block, &n, "\nENDREC\n");
    if (!gv3_intel_append(block, n)) {
        copy_why(why, cap, "cannot retain the discovered formula");
        return 0;
    }
    return 1;
}

static int acquire_one(const char *name, const GX_Formula *formula, const char *expr, const char *examples, char *why, u32 cap)
{
    char spec[200];
    u32 n = 0;
    if (!gv3_acquire_bound())
        return 1;
    spec[0] = 0;
    put(spec, sizeof spec, &n, formula->variables == 1 ? "y=" : "z=");
    put(spec, sizeof spec, &n, expr);
    if (gv3_acquire_learn_integer(name, spec, why, cap) != ACQ_OK)
        return 0;
    if (examples && examples[0] && gv3_acquire_verify(name, examples, why, cap) != ACQ_OK)
        return 0;
    return 1;
}

int gv3_formula_retain_last(char *why, u32 cap)
{
    u32 i;
    if (why && cap)
        why[0] = 0;
    if (!g_have_last || !g_last_expr[0]) {
        copy_why(why, cap, "no discovered formula is available to retain");
        return 0;
    }
    if (!g_bank_n && g_have_formula) {
        copy_text(g_bank_name[0], sizeof g_bank_name[0], "induced");
        g_bank[0] = g_last;
        copy_text(g_bank_expr[0], sizeof g_bank_expr[0], g_last_expr);
        g_bank_n = 1;
    }
    for (i = 0; i < g_bank_n; ++i) {
        const char *rec = same_text(g_bank_name[i], "induced") ? "induced" : g_bank_name[i];
        const char *rule = same_text(g_bank_name[i], "induced") ? "induced" : g_bank_name[i];
        if (!retain_one(rec, rule, &g_bank[i], g_bank_expr[i], why, cap))
            return 0;
        if (!acquire_one(g_bank_name[i], &g_bank[i], g_bank_expr[i], g_bank_ex[i], why, cap))
            return 0;
    }
    if (!g_bank_n) {
        if (!retain_one("induced", "induced", &g_last, g_last_expr, why, cap))
            return 0;
    }
    return 1;
}

static int fail_closed_cases(GX_Workspace *w)
{
    static const GX_I64 constants[] = { -1, 0, 1, 2, 3, 5, 10, 100 };
    static const GX_I64 doubling[][2] = {
        { 1, 2 }, { 2, 4 }, { 3, 6 }, { 4, 8 }, { 5, 10 }
    };
    static const GX_I64 mismatch[][2] = {
        { 2, 4 }, { 3, 9 }, { 5, 25 }, { 7, 0 }, { 9, 0 }
    };
    GX_I64 input[1];
    GX_U32 i;
    int rc;

    if (!gxi_init(w, 1, 200000))
        return 0;
    for (i = 0; i < 5; ++i) {
        input[0] = doubling[i][0];
        if (!gxi_observe(w, input, doubling[i][1], i >= 3))
            return 0;
    }
    rc = gxi_discover(w, constants, (GX_U32)(sizeof(constants) / sizeof(constants[0])));
    if (rc == GX_DISCOVERED) {
        GX_Formula doubling_formula;
        GX_I64 in[1], got;
        if (!gxi_export(w, &doubling_formula))
            return 0;
        in[0] = 11;
        if (!gxi_reconstruct(&doubling_formula, in, &got) || got != 22)
            return 0;
    } else if (rc != GX_AMBIGUOUS) {
        return 0;
    }

    if (!gxi_init(w, 1, 200000))
        return 0;
    input[0] = 2;
    if (!gxi_observe(w, input, 4, 0))
        return 0;
    input[0] = 3;
    if (!gxi_observe(w, input, 9, 0))
        return 0;
    input[0] = 5;
    if (!gxi_observe(w, input, 25, 0))
        return 0;
    input[0] = 2;
    if (gxi_observe(w, input, 8, 0))
        return 0;

    if (!gxi_init(w, 1, 1))
        return 0;
    input[0] = 2;
    if (!gxi_observe(w, input, 4, 0))
        return 0;
    input[0] = 3;
    if (!gxi_observe(w, input, 9, 0))
        return 0;
    input[0] = 5;
    if (!gxi_observe(w, input, 25, 0))
        return 0;
    input[0] = 7;
    if (!gxi_observe(w, input, 49, 1))
        return 0;
    input[0] = 9;
    if (!gxi_observe(w, input, 81, 1))
        return 0;
    rc = gxi_discover(w, constants, (GX_U32)(sizeof(constants) / sizeof(constants[0])));
    if (rc != GX_EXHAUSTED)
        return 0;

    if (!gxi_init(w, 1, 200000))
        return 0;
    for (i = 0; i < 5; ++i) {
        input[0] = mismatch[i][0];
        if (!gxi_observe(w, input, mismatch[i][1], i >= 3))
            return 0;
    }
    rc = gxi_discover(w, constants, (GX_U32)(sizeof(constants) / sizeof(constants[0])));
    if (rc == GX_DISCOVERED)
        return 0;
    return 1;
}

int gv3_formula_bounded_smoke(char *out, u32 cap)
{
    static const GX_I64 constants[] = { -1, 0, 1, 2, 3, 5, 10, 100 };
    static const GX_I64 cube_obs[] = {
        2, 8, 3, 27, 4, 64, 5, 125, 6, 216
    };
    static const GX_I64 prod_obs[] = {
        2, 3, 6, 4, 5, 20, 3, 7, 21, 6, 2, 12, 9, 4, 36
    };
    static const GX_I64 affine_obs[] = {
        1, 11, 2, 15, 3, 19, 5, 27, 8, 39
    };
    static const GX_I64 quad_obs[] = {
        1, 12, 2, 19, 4, 39, 5, 52, 6, 67
    };
    GX_Workspace *w;
    GX_Formula cube, prod, affine, quad;
    i64 got = 0, again = 0, cube_q = 0, prod_q = 0, affine_q = 0, quad_q = 0;
    i64 cube_in[1], prod_in[2], affine_in[1], quad_in[1];
    u32 n = 0;
    char expr[160], cube_expr[160], prod_expr[160], affine_expr[160], quad_expr[160];

    if (out && cap)
        out[0] = 0;
    w = (GX_Workspace *)gv_alloc(sizeof(GX_Workspace));
    if (!w)
        return 0;
    bank_clear();
    if (!fail_closed_cases(w)) {
        gv_free(w);
        return 0;
    }
    if (!discover_observations(w, 1, cube_obs, 5, constants, 8, &cube) ||
        !bank_store("rela", &cube, w)) {
        gv_free(w);
        return 0;
    }
    cube_in[0] = 7;
    if (!gxi_reconstruct(&cube, cube_in, &cube_q) || cube_q != 343) {
        gv_free(w);
        return 0;
    }
    cube_expr[0] = 0;
    gxi_formula_emit(&cube, cube_expr, sizeof cube_expr);
    if (!discover_observations(w, 2, prod_obs, 5, constants, 8, &prod) ||
        !bank_store("relb", &prod, w)) {
        gv_free(w);
        return 0;
    }
    prod_in[0] = 8;
    prod_in[1] = 5;
    if (!gxi_reconstruct(&prod, prod_in, &prod_q) || prod_q != 40) {
        gv_free(w);
        return 0;
    }
    prod_expr[0] = 0;
    gxi_formula_emit(&prod, prod_expr, sizeof prod_expr);
    if (!discover_observations(w, 1, affine_obs, 5, constants, 8, &affine) ||
        !bank_store("relc", &affine, w)) {
        gv_free(w);
        return 0;
    }
    affine_in[0] = 10;
    if (!gxi_reconstruct(&affine, affine_in, &affine_q) || affine_q != 47) {
        gv_free(w);
        return 0;
    }
    affine_expr[0] = 0;
    gxi_formula_emit(&affine, affine_expr, sizeof affine_expr);
    if (!discover_observations(w, 1, quad_obs, 5, constants, 8, &quad) ||
        !bank_store("reld", &quad, w)) {
        gv_free(w);
        return 0;
    }
    quad_in[0] = 8;
    if (!gxi_reconstruct(&quad, quad_in, &quad_q) || quad_q != 103) {
        gv_free(w);
        return 0;
    }
    quad_expr[0] = 0;
    gxi_formula_emit(&quad, quad_expr, sizeof quad_expr);
    if (!gxi_induction_smoke(w)) {
        gv_free(w);
        return 0;
    }
    gv_free(w);
    if (!gv3_formula_last_query(13, &got) || got != 169)
        return 0;
    if (!gv3_formula_last_expr(expr, sizeof expr))
        return 0;
    {
        GX_I64 in[1];
        in[0] = 13;
        if (!gxi_reconstruct(&g_last, in, &again) || again != got)
            return 0;
    }
    if (out && cap) {
        kv(out, cap, &n, "FORMULA_INDUCTION=", "BOUNDED");
        kv(out, cap, &n, "TARGET_FORMULA_SUPPLIED=", "0");
        kv(out, cap, &n, "DISCOVERED_EXPR=", expr);
        kv(out, cap, &n, "DISCOVERED_RELA=", cube_expr);
        kv(out, cap, &n, "DISCOVERED_RELB=", prod_expr);
        kv(out, cap, &n, "DISCOVERED_RELC=", affine_expr);
        kv(out, cap, &n, "DISCOVERED_RELD=", quad_expr);
        kn(out, cap, &n, "QUERY_INPUT=", 13);
        kn(out, cap, &n, "RECONSTRUCTED=", (u64)got);
        kn(out, cap, &n, "INDEPENDENT_EVAL=", (u64)again);
        kn(out, cap, &n, "RELA_INDEPENDENT_QUERY=", (u64)cube_q);
        kn(out, cap, &n, "RELB_INDEPENDENT_QUERY=", (u64)prod_q);
        kn(out, cap, &n, "RELC_INDEPENDENT_QUERY=", (u64)affine_q);
        kn(out, cap, &n, "RELD_INDEPENDENT_QUERY=", (u64)quad_q);
        kv(out, cap, &n, "CONTRADICTION_FAIL_CLOSED=", "1");
        kv(out, cap, &n, "EXHAUSTED_FAIL_CLOSED=", "1");
        kv(out, cap, &n, "HOLDOUT_MISMATCH_FAIL_CLOSED=", "1");
        kv(out, cap, &n, "HOLDOUT_VALIDATED=", "1");
        kv(out, cap, &n, "UNIVERSAL_FORMULA_DISCOVERY=", "UNPROVEN");
    }
    return 1;
}
