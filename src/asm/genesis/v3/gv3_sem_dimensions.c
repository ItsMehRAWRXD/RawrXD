/* Programming-rule dimensions and compatibility predicates. */
#include "gv3_gsr_priv.h"

static int scalar_num(u32 ty) {
    return ty == GSR_TY_I64 || ty == GSR_TY_U32;
}
static int exprish(const GsrRule *r) {
    return r && (r->dim[GSR_D_KIND] == GSR_KIND_EXPR || r->dim[GSR_D_KIND] == GSR_KIND_IDENT);
}
static int stmtish(const GsrRule *r) {
    return r && (r->dim[GSR_D_KIND] == GSR_KIND_STMT || r->dim[GSR_D_KIND] == GSR_KIND_FN);
}
static int collish(const GsrRule *r) {
    return r && (r->dim[GSR_D_KIND] == GSR_KIND_COLL || r->dim[GSR_D_KIND] == GSR_KIND_TRAV ||
                 r->dim[GSR_D_DOMAIN] == GSR_DOM_COLL);
}
static int opish(const GsrRule *r) {
    return r && r->dim[GSR_D_KIND] == GSR_KIND_OP;
}
static int boolish(const GsrRule *r) {
    return r && r->dim[GSR_D_TYPE] == GSR_TY_BOOL;
}
static int numeric_val(const GsrRule *r) {
    return r && gsr_rule_complete(r) && exprish(r) && scalar_num(r->dim[GSR_D_TYPE]);
}
static int bool_val(const GsrRule *r) {
    return r && gsr_rule_complete(r) && boolish(r);
}
static int coll_val(const GsrRule *r) {
    return r && (r->id == GSR_P_ARRAY || r->id == GSR_P_TRAVERSE ||
                 (gsr_rule_complete(r) && collish(r) && r->dim[GSR_D_TYPE] == GSR_TY_ARRAY) ||
                 (r->kind != GSR_K_COMPOSE && collish(r)));
}
static int lval(const GsrRule *r) {
    return r && (r->id == GSR_P_VAR || r->dim[GSR_D_KIND] == GSR_KIND_IDENT);
}
static int apply_op(const GsrRule *r) {
    if (!r) return 0;
    if (opish(r) || r->dim[GSR_D_KIND] == GSR_KIND_TRAV) return 1;
    return r->id == GSR_P_ASSIGN || r->id == GSR_P_RETURN || r->id == GSR_P_DECL ||
           r->id == GSR_P_FN || r->id == GSR_P_WHILE || r->id == GSR_P_IF || r->id == GSR_P_SEQ;
}

int gsr_apply_state(u32 id, const GsrRule **op, u32 *filled, u32 *arity) {
    const GsrRule *r = 0;
    u32 n = 0;
    if (!op || !filled || !arity) return GSR_INVALID;
    *op = 0;
    *filled = 0;
    *arity = 0;
    if (gsr_find(id, &r) != GSR_OK || !r) return GSR_ABSTAIN;
    while (r->kind == GSR_K_COMPOSE && r->cx == GSR_CX_APPLY) {
        n++;
        if (n > GSR_COMPOSE_DEPTH) return GSR_CAPACITY;
        if (gsr_find(r->left, &r) != GSR_OK || !r) return GSR_ABSTAIN;
    }
    if (!apply_op(r) && r->kind != GSR_K_COMPOSE) return GSR_ABSTAIN;
    *op = r;
    *filled = n;
    *arity = r->dim[GSR_D_ARITY];
    if (!*arity && opish(r)) *arity = 1;
    return GSR_OK;
}

int gsr_rule_complete(const GsrRule *r) {
    const GsrRule *op = 0;
    u32 filled = 0, arity = 0;
    if (!r) return 0;
    if (r->kind != GSR_K_COMPOSE) {
        if (opish(r) || r->id == GSR_P_ASSIGN || r->id == GSR_P_RETURN || r->id == GSR_P_DECL ||
            r->id == GSR_P_FN || r->id == GSR_P_SEQ)
            return 0;
        return 1;
    }
    if (r->cx == GSR_CX_APPLY) {
        if (gsr_apply_state(r->id, &op, &filled, &arity) != GSR_OK) return 0;
        return arity && filled >= arity;
    }
    return 1;
}

int gsr_fold_family(const GsrRule *r, u32 *ident) {
    u32 idn = 0;
    const GsrRule *L = 0, *R = 0;
    if (!r) return 0;
    if (r->id == GSR_P_FOLD_ADD || r->id == GSR_P_SUM_COLL || r->id == GSR_P_IDENT_ADD) {
        if (ident) *ident = GSR_IDN_ADD0;
        return 1;
    }
    if (r->id == GSR_P_FOLD_MUL || r->id == GSR_P_PROD_COLL || r->id == GSR_P_IDENT_MUL) {
        if (ident) *ident = GSR_IDN_MUL1;
        return 1;
    }
    if (r->kind == GSR_K_COMPOSE && r->cx == GSR_CX_FOLD) {
        if (gsr_find(r->left, &L) == GSR_OK && gsr_fold_family(L, &idn)) {
            if (ident) *ident = idn;
            return 1;
        }
        if (gsr_find(r->right, &R) == GSR_OK && gsr_fold_family(R, &idn)) {
            if (ident) *ident = idn;
            return 1;
        }
        if (r->dim[GSR_D_IDENT]) {
            if (ident) *ident = r->dim[GSR_D_IDENT];
            return 1;
        }
    }
    if (r->dim[GSR_D_KIND] == GSR_KIND_PRINCIPLE && r->dim[GSR_D_IDENT]) {
        if (ident) *ident = r->dim[GSR_D_IDENT];
        return 1;
    }
    return 0;
}

static int ident_kind(const GsrRule *r) {
    if (!r) return 0;
    if (r->id == GSR_P_IDENT_ADD) return GSR_IDN_ADD0;
    if (r->id == GSR_P_IDENT_MUL) return GSR_IDN_MUL1;
    return 0;
}

static int operand_ok(const GsrRule *op, u32 filled, const GsrRule *b) {
    u32 arity;
    if (!op || !b || !b->support) return GSR_ABSTAIN;
    if (b->dim[GSR_D_TYPE] == GSR_TY_F64) return GSR_ABSTAIN;
    arity = op->dim[GSR_D_ARITY];
    if (op->id == GSR_P_NOT) return bool_val(b) ? GSR_OK : GSR_ABSTAIN;
    if (op->id == GSR_P_LEN) return coll_val(b) ? GSR_OK : GSR_ABSTAIN;
    if (op->id == GSR_P_AND || op->id == GSR_P_OR) return bool_val(b) ? GSR_OK : GSR_ABSTAIN;
    if (op->id == GSR_P_ADD || op->id == GSR_P_SUB || op->id == GSR_P_MUL ||
        op->id == GSR_P_DIV || op->id == GSR_P_MOD || op->id == GSR_P_EQ ||
        op->id == GSR_P_NE || op->id == GSR_P_LT || op->id == GSR_P_GT ||
        op->id == GSR_P_LE || op->id == GSR_P_GE)
        return numeric_val(b) ? GSR_OK : GSR_ABSTAIN;
    if (op->id == GSR_P_INDEX) {
        if (filled == 0) return coll_val(b) ? GSR_OK : GSR_ABSTAIN;
        return numeric_val(b) ? GSR_OK : GSR_ABSTAIN;
    }
    if (op->id == GSR_P_TRAVERSE) return coll_val(b) ? GSR_OK : GSR_ABSTAIN;
    if (op->id == GSR_P_ASSIGN) {
        if (filled == 0) return lval(b) ? GSR_OK : GSR_ABSTAIN;
        return (numeric_val(b) || bool_val(b) || (gsr_rule_complete(b) && exprish(b))) ? GSR_OK : GSR_ABSTAIN;
    }
    if (op->id == GSR_P_RETURN) return (numeric_val(b) || bool_val(b)) ? GSR_OK : GSR_ABSTAIN;
    if (op->id == GSR_P_DECL) {
        if (filled == 0) return lval(b) ? GSR_OK : GSR_ABSTAIN;
        return (numeric_val(b) || bool_val(b)) ? GSR_OK : GSR_ABSTAIN;
    }
    if (op->id == GSR_P_FN) return stmtish(b) ? GSR_OK : GSR_ABSTAIN;
    if (op->id == GSR_P_WHILE || op->id == GSR_P_IF) {
        if (filled == 0) return bool_val(b) ? GSR_OK : GSR_ABSTAIN;
        return stmtish(b) ? GSR_OK : GSR_ABSTAIN;
    }
    if (op->id == GSR_P_SEQ) return stmtish(b) ? GSR_OK : GSR_ABSTAIN;
    if (arity == 1) return (numeric_val(b) || bool_val(b) || coll_val(b)) ? GSR_OK : GSR_ABSTAIN;
    return GSR_ABSTAIN;
}

int gv3_gsr_dim(u32 rule_id, u32 *dim, u32 cap) {
    const GsrRule *r = 0;
    u32 i;
    int rc;
    if (!dim || cap < GSR_DIM_N) return GSR_INVALID;
    rc = gsr_find(rule_id, &r);
    if (rc != GSR_OK || !r) return rc;
    for (i = 0; i < GSR_DIM_N; i++) dim[i] = r->dim[i];
    return GSR_OK;
}

int gv3_gsr_compat(u32 left, u32 right, u32 cx) {
    const GsrRule *a = 0, *b = 0, *op = 0;
    u32 filled = 0, arity = 0, ida = 0, idb = 0;
    int rc, fa, fb;
    rc = gsr_find(left, &a);
    if (rc != GSR_OK || !a) return GSR_ABSTAIN;
    rc = gsr_find(right, &b);
    if (rc != GSR_OK || !b) return GSR_ABSTAIN;
    if (!a->support || !b->support) return GSR_ABSTAIN;
    if (a->dim[GSR_D_TYPE] == GSR_TY_F64 || b->dim[GSR_D_TYPE] == GSR_TY_F64) return GSR_ABSTAIN;

    if (cx == GSR_CX_SEQ) {
        if (stmtish(a) && stmtish(b)) return GSR_OK;
        return GSR_ABSTAIN;
    }
    if (cx == GSR_CX_APPLY) {
        rc = gsr_apply_state(left, &op, &filled, &arity);
        if (rc != GSR_OK || !op) return GSR_ABSTAIN;
        if (!arity) arity = op->dim[GSR_D_ARITY];
        if (!arity || filled >= arity) return GSR_ABSTAIN;
        return operand_ok(op, filled, b);
    }
    if (cx == GSR_CX_FOLD) {
        fa = gsr_fold_family(a, &ida);
        fb = gsr_fold_family(b, &idb);
        if (ident_kind(a) && ident_kind(b) && ident_kind(a) != ident_kind(b)) return GSR_CONFLICT;
        if (fa && ident_kind(b)) {
            if (ida && ident_kind(b) != ida) return GSR_CONFLICT;
            return GSR_OK;
        }
        if (fb && ident_kind(a)) {
            if (idb && ident_kind(a) != idb) return GSR_CONFLICT;
            return GSR_OK;
        }
        if (fa && fb && ida && idb && ida != idb) return GSR_CONFLICT;
        if (fa && !ident_kind(a) && (coll_val(b) || b->id == GSR_P_TRAVERSE)) return GSR_OK;
        if (fb && !ident_kind(b) && (coll_val(a) || a->id == GSR_P_TRAVERSE)) return GSR_OK;
        if (fa && fb) return GSR_OK;
        return GSR_ABSTAIN;
    }
    if (cx == GSR_CX_WHILE) {
        if (bool_val(a) && stmtish(b)) return GSR_OK;
        if (a->id == GSR_P_WHILE && stmtish(b)) return GSR_OK;
        if (a->kind == GSR_K_COMPOSE && a->left == GSR_P_WHILE && stmtish(b) &&
            a->dim[GSR_D_ARITY] > 0)
            return GSR_OK;
        return GSR_ABSTAIN;
    }
    if (cx == GSR_CX_IF) {
        if (bool_val(a) && stmtish(b)) return GSR_OK;
        if (a->id == GSR_P_IF && stmtish(b)) return GSR_OK;
        if (a->kind == GSR_K_COMPOSE && a->left == GSR_P_IF && stmtish(b) &&
            a->dim[GSR_D_ARITY] > 0)
            return GSR_OK;
        return GSR_ABSTAIN;
    }
    if (cx == GSR_CX_INDEX) {
        if (coll_val(a) && numeric_val(b)) return GSR_OK;
        return GSR_ABSTAIN;
    }
    if (cx == GSR_CX_GUARD) {
        if (gv3_gsr_compat(left, right, GSR_CX_APPLY) == GSR_OK) return GSR_OK;
        if (gv3_gsr_compat(left, right, GSR_CX_FOLD) == GSR_OK) return GSR_OK;
        if (gv3_gsr_compat(left, right, GSR_CX_SEQ) == GSR_OK) return GSR_OK;
        if (gv3_gsr_compat(left, right, GSR_CX_WHILE) == GSR_OK) return GSR_OK;
        if (gv3_gsr_compat(left, right, GSR_CX_IF) == GSR_OK) return GSR_OK;
        if (gv3_gsr_compat(left, right, GSR_CX_INDEX) == GSR_OK) return GSR_OK;
        rc = gv3_gsr_compat(left, right, GSR_CX_FOLD);
        if (rc == GSR_CONFLICT) return GSR_CONFLICT;
        return GSR_ABSTAIN;
    }
    return GSR_ABSTAIN;
}
