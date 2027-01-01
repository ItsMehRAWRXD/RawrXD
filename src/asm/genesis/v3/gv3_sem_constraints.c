/* Fail-closed composition constraints. Incompatible rules abstain; contradictions conflict. */
#include "gv3_gsr_priv.h"

int gv3_gsr_constraint_check(const GsrRule *r) {
    const GsrRule *live = 0;
    int rc;
    if (!r) return GSR_INVALID;
    rc = gsr_find(r->id, &live);
    if (rc != GSR_OK || !live) return rc;
    if (!live->support) return GSR_ABSTAIN;
    if (live->depth > GSR_COMPOSE_DEPTH) return GSR_CAPACITY;
    if (live->dim[GSR_D_TYPE] == GSR_TY_F64) return GSR_ABSTAIN;
    if (live->kind == GSR_K_COMPOSE) {
        rc = gv3_gsr_constraint_compose(live->left, live->right, live->cx);
        if (rc != GSR_OK) return rc;
    }
    if (!live->name[0] && live->kind != GSR_K_COMPOSE) return GSR_INVALID;
    return GSR_OK;
}

int gv3_gsr_constraint_compose(u32 left, u32 right, u32 cx) {
    const GsrRule *a = 0, *b = 0;
    int rc;
    u32 ida = 0, idb = 0;
    if (!cx) return GSR_INVALID;
    rc = gsr_find(left, &a);
    if (rc != GSR_OK) return rc;
    rc = gsr_find(right, &b);
    if (rc != GSR_OK) return rc;
    if (!a || !b) return GSR_ABSTAIN;
    if (a->depth >= GSR_COMPOSE_DEPTH || b->depth >= GSR_COMPOSE_DEPTH) return GSR_CAPACITY;
    if (!a->support || !b->support) return GSR_ABSTAIN;
    if ((a->id == GSR_P_DIV || a->id == GSR_P_MOD) && b->id == GSR_P_IDENT_ADD)
        return GSR_CONFLICT;
    if (cx == GSR_CX_FOLD || cx == GSR_CX_GUARD) {
        if (gsr_fold_family(a, &ida) && (b->id == GSR_P_IDENT_ADD || b->id == GSR_P_IDENT_MUL)) {
            idb = (b->id == GSR_P_IDENT_ADD) ? GSR_IDN_ADD0 : GSR_IDN_MUL1;
            if (ida && idb != ida) return GSR_CONFLICT;
        }
        if (gsr_fold_family(b, &idb) && (a->id == GSR_P_IDENT_ADD || a->id == GSR_P_IDENT_MUL)) {
            ida = (a->id == GSR_P_IDENT_ADD) ? GSR_IDN_ADD0 : GSR_IDN_MUL1;
            if (idb && ida != idb) return GSR_CONFLICT;
        }
        if (gsr_fold_family(a, &ida) && gsr_fold_family(b, &idb) && ida && idb && ida != idb)
            return GSR_CONFLICT;
    }
    rc = gv3_gsr_compat(left, right, cx);
    if (rc == GSR_CONFLICT) return GSR_CONFLICT;
    if (rc != GSR_OK) return GSR_ABSTAIN;
    if (cx == GSR_CX_FOLD && b->dim[GSR_D_TYPE] == GSR_TY_BOOL) return GSR_ABSTAIN;
    if (cx == GSR_CX_APPLY && a->id == GSR_P_ADD && b->dim[GSR_D_DOMAIN] == GSR_DOM_COLL)
        return GSR_ABSTAIN;
    if (cx == GSR_CX_APPLY && (a->id == GSR_P_ADD || a->id == GSR_P_SUB || a->id == GSR_P_MUL ||
                               a->id == GSR_P_DIV || a->id == GSR_P_MOD) &&
        b->dim[GSR_D_TYPE] == GSR_TY_BOOL)
        return GSR_ABSTAIN;
    return GSR_OK;
}
