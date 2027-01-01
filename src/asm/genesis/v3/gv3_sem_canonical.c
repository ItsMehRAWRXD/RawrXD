/* Canonicalize equivalent programming rules. */
#include "gv3_gsr_priv.h"

static void put(char *d, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) d[(*n)++] = *s++;
    if (d && cap) d[*n < cap ? *n : cap - 1] = 0;
}
static void put_u(char *d, u32 cap, u32 *n, u32 v) {
    char t[12];
    u32 i = 12;
    if (!v) { put(d, cap, n, "0"); return; }
    while (v) { t[--i] = (char)('0' + (v % 10)); v /= 10; }
    t[11] = 0;
    put(d, cap, n, t + i);
}

static int comm_op(u32 id) {
    return id == GSR_P_ADD || id == GSR_P_MUL || id == GSR_P_AND ||
           id == GSR_P_OR || id == GSR_P_EQ || id == GSR_P_NE;
}
static int comm_cx(u32 cx, u32 left) {
    const GsrRule *a = 0;
    if (cx != GSR_CX_APPLY && cx != GSR_CX_FOLD) return 0;
    if (gsr_find(left, &a) != GSR_OK || !a) return 0;
    if (cx == GSR_CX_FOLD) return 1;
    return comm_op(a->id) || a->dim[GSR_D_COMM];
}

static int name_alias(const char *name, const char **canon) {
    if (!name || !canon) return 0;
    if (gsr_ieq(name, "plus") || gsr_ieq(name, "+")) { *canon = "add"; return 1; }
    if (gsr_ieq(name, "minus") || gsr_ieq(name, "-")) { *canon = "sub"; return 1; }
    if (gsr_ieq(name, "times") || gsr_ieq(name, "*")) { *canon = "mul"; return 1; }
    if (gsr_ieq(name, "sum") || gsr_ieq(name, "accumulate_sum") || gsr_ieq(name, "sum_values")) {
        *canon = "sum_collection"; return 1;
    }
    if (gsr_ieq(name, "prod") || gsr_ieq(name, "product")) { *canon = "product_collection"; return 1; }
    if (gsr_ieq(name, "i64") || gsr_ieq(name, "integer")) { *canon = "const_i64"; return 1; }
    *canon = name;
    return 1;
}

int gv3_gsr_canonical(const GsrRule *r, char *out, u32 cap) {
    const GsrRule *L = 0, *R = 0;
    const char *nm;
    u32 n = 0, left, right;
    if (!r || !out || cap < 8) return GSR_INVALID;
    out[0] = 0;
    if (r->kind == GSR_K_PRIM || r->kind == GSR_K_PRINCIPLE) {
        name_alias(r->name, &nm);
        put(out, cap, &n, nm);
        return GSR_OK;
    }
    if (r->kind != GSR_K_COMPOSE) return GSR_INVALID;
    left = r->left;
    right = r->right;
    if (gsr_find(left, &L) != GSR_OK) L = 0;
    if (gsr_find(right, &R) != GSR_OK) R = 0;
    if (r->cx == GSR_CX_APPLY && L && L->kind == GSR_K_COMPOSE && L->cx == GSR_CX_APPLY && R) {
        const GsrRule *op = 0, *a1 = 0;
        u32 id1 = L->right, id2 = right;
        if (gsr_find(L->left, &op) == GSR_OK && op && (comm_op(op->id) || op->dim[GSR_D_COMM]) && id1 > id2) {
            u32 tmp = id1; id1 = id2; id2 = tmp;
        }
        put(out, cap, &n, op && op->canon[0] ? op->canon : "apply");
        put(out, cap, &n, "(");
        if (gsr_find(id1, &a1) == GSR_OK && a1 && a1->canon[0]) put(out, cap, &n, a1->canon);
        else { put(out, cap, &n, "id"); put_u(out, cap, &n, id1); }
        put(out, cap, &n, ",");
        if (gsr_find(id2, &R) == GSR_OK && R && R->canon[0]) put(out, cap, &n, R->canon);
        else { put(out, cap, &n, "id"); put_u(out, cap, &n, id2); }
        put(out, cap, &n, ")");
        return n + 1 < cap ? GSR_OK : GSR_CAPACITY;
    }
    if (comm_cx(r->cx, r->left) && L && R && gsr_len(L->canon) && gsr_len(R->canon)) {
        const char *x = L->canon, *y = R->canon;
        u32 k = 0;
        while (x[k] && y[k] && x[k] == y[k]) k++;
        if ((u8)x[k] > (u8)y[k]) {
            u32 tmp = left; left = right; right = tmp;
            L = 0; R = 0;
            gsr_find(left, &L); gsr_find(right, &R);
        }
    } else if (comm_cx(r->cx, r->left) && left > right) {
        u32 tmp = left; left = right; right = tmp;
        L = 0; R = 0;
        gsr_find(left, &L); gsr_find(right, &R);
    }
    put(out, cap, &n, "cx");
    put_u(out, cap, &n, r->cx);
    put(out, cap, &n, "(");
    if (L && L->canon[0]) put(out, cap, &n, L->canon);
    else { put(out, cap, &n, "id"); put_u(out, cap, &n, left); }
    put(out, cap, &n, ",");
    if (R && R->canon[0]) put(out, cap, &n, R->canon);
    else { put(out, cap, &n, "id"); put_u(out, cap, &n, right); }
    put(out, cap, &n, ")");
    return n + 1 < cap ? GSR_OK : GSR_CAPACITY;
}

int gv3_gsr_canon_eq(const GsrRule *a, const GsrRule *b) {
    char ca[GSR_CANON], cb[GSR_CANON];
    if (!a || !b) return GSR_INVALID;
    if (gv3_gsr_canonical(a, ca, GSR_CANON) != GSR_OK) return GSR_INVALID;
    if (gv3_gsr_canonical(b, cb, GSR_CANON) != GSR_OK) return GSR_INVALID;
    return gsr_eq(ca, cb) ? GSR_OK : GSR_ABSTAIN;
}

int gv3_gsr_canon_eq_name(const char *a, const char *b) {
    const char *ca = 0, *cb = 0;
    GsrRule ra, rb;
    if (!a || !b) return GSR_INVALID;
    if (gsr_need() != GSR_OK) return GSR_INVALID;
    name_alias(a, &ca);
    name_alias(b, &cb);
    if (gsr_ieq(ca, cb)) return GSR_OK;
    if (gv3_gsr_lookup_name(a, &ra) == GSR_OK && gv3_gsr_lookup_name(b, &rb) == GSR_OK)
        return gv3_gsr_canon_eq(&ra, &rb);
    return GSR_ABSTAIN;
}

int gsr_fill_canon(GsrRule *r) {
    if (!r) return GSR_INVALID;
    return gv3_gsr_canonical(r, r->canon, GSR_CANON);
}
