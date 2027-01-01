/* Resource-bounded compatible composition. Fail closed otherwise. */
#include "gv3_gsr_priv.h"

static void name_comp(GsrRule *r) {
    u32 n = 0;
    r->name[0] = 'c'; r->name[1] = 'x'; n = 2;
    if (n + 1 < GSR_NAME) r->name[n++] = (char)('0' + (r->cx % 10));
    r->name[n] = 0;
}

static void fill_apply_dims(GsrRule *slot, const GsrRule *a, const GsrRule *b) {
    const GsrRule *op = 0;
    u32 filled = 0, arity = 0, remain;
    if (gsr_apply_state(a->id, &op, &filled, &arity) != GSR_OK || !op) {
        slot->dim[GSR_D_KIND] = GSR_KIND_EXPR;
        slot->dim[GSR_D_TYPE] = a->dim[GSR_D_TYPE];
        slot->dim[GSR_D_DOMAIN] = GSR_DOM_SCALAR;
        slot->dim[GSR_D_ARITY] = 0;
        return;
    }
    filled += 1;
    remain = (arity > filled) ? (arity - filled) : 0;
    slot->dim[GSR_D_ARITY] = remain;
    slot->dim[GSR_D_EFFECT] = op->dim[GSR_D_EFFECT] | b->dim[GSR_D_EFFECT];
    slot->dim[GSR_D_CTRL] = op->dim[GSR_D_CTRL];
    slot->dim[GSR_D_IDENT] = op->dim[GSR_D_IDENT];
    slot->dim[GSR_D_COMM] = 0;
    slot->dim[GSR_D_TYPE] = op->dim[GSR_D_TYPE];
    slot->dim[GSR_D_KIND] = GSR_KIND_EXPR;
    slot->dim[GSR_D_DOMAIN] = GSR_DOM_SCALAR;
    if (op->id == GSR_P_EQ || op->id == GSR_P_NE || op->id == GSR_P_LT || op->id == GSR_P_GT ||
        op->id == GSR_P_LE || op->id == GSR_P_GE || op->id == GSR_P_AND || op->id == GSR_P_OR ||
        op->id == GSR_P_NOT) {
        slot->dim[GSR_D_TYPE] = GSR_TY_BOOL;
    }
    if (op->id == GSR_P_LEN || op->id == GSR_P_INDEX) {
        slot->dim[GSR_D_TYPE] = GSR_TY_I64;
        slot->dim[GSR_D_DOMAIN] = remain ? GSR_DOM_COLL : GSR_DOM_SCALAR;
        slot->dim[GSR_D_KIND] = GSR_KIND_EXPR;
    }
    if (op->id == GSR_P_TRAVERSE) {
        slot->dim[GSR_D_KIND] = GSR_KIND_TRAV;
        slot->dim[GSR_D_TYPE] = GSR_TY_ARRAY;
        slot->dim[GSR_D_DOMAIN] = GSR_DOM_COLL;
        slot->dim[GSR_D_CTRL] = GSR_CTRL_LOOP;
    }
    if (op->id == GSR_P_ASSIGN || op->id == GSR_P_RETURN || op->id == GSR_P_DECL ||
        op->id == GSR_P_FN || op->id == GSR_P_WHILE || op->id == GSR_P_IF || op->id == GSR_P_SEQ) {
        slot->dim[GSR_D_KIND] = (op->id == GSR_P_FN) ? GSR_KIND_FN : GSR_KIND_STMT;
        slot->dim[GSR_D_TYPE] = (op->id == GSR_P_RETURN || op->id == GSR_P_FN) ? GSR_TY_I64 : GSR_TY_VOID;
        slot->dim[GSR_D_DOMAIN] = GSR_DOM_CTRL;
        slot->dim[GSR_D_EFFECT] = 1;
    }
    if (!remain && (op->id == GSR_P_ADD || op->id == GSR_P_MUL || op->id == GSR_P_AND ||
                    op->id == GSR_P_OR || op->id == GSR_P_EQ || op->id == GSR_P_NE))
        slot->dim[GSR_D_COMM] = 1;
}

int gv3_gsr_compose(u32 left, u32 right, u32 cx, GsrRule *out) {
    const GsrRule *a = 0, *b = 0;
    GsrRule *slot;
    int rc;
    u32 i, idn = 0;
    if (!out) return GSR_INVALID;
    rc = gsr_need();
    if (rc != GSR_OK) return rc;
    rc = gv3_gsr_constraint_compose(left, right, cx);
    if (rc != GSR_OK) return rc;
    rc = gsr_find(left, &a);
    if (rc != GSR_OK || !a) return GSR_ABSTAIN;
    rc = gsr_find(right, &b);
    if (rc != GSR_OK || !b) return GSR_ABSTAIN;
    for (i = 0; i < gsr.ncomp; i++) {
        if (gsr.comp[i].left == left && gsr.comp[i].right == right && gsr.comp[i].cx == cx) {
            *out = gsr.comp[i];
            return GSR_OK;
        }
        if (cx == GSR_CX_APPLY && a->kind == GSR_K_COMPOSE) {
            const GsrRule *op = 0;
            u32 filled = 0, arity = 0;
            if (gsr_apply_state(left, &op, &filled, &arity) == GSR_OK && op && op->dim[GSR_D_COMM] &&
                filled == 1 && arity == 2) {
                const GsrRule *prev = 0;
                if (gsr_find(gsr.comp[i].left, &prev) == GSR_OK && prev &&
                    prev->kind == GSR_K_COMPOSE && prev->left == a->left &&
                    prev->right == right && gsr.comp[i].right == a->right &&
                    gsr.comp[i].cx == cx) {
                    *out = gsr.comp[i];
                    return GSR_OK;
                }
            }
        }
    }
    if (gsr.ncomp >= GSR_COMP_MAX) return GSR_CAPACITY;
    slot = &gsr.comp[gsr.ncomp];
    gsr_zero(slot, (u32)sizeof *slot);
    slot->id = gsr.next_comp++;
    slot->kind = GSR_K_COMPOSE;
    slot->cx = cx;
    slot->support = 1;
    slot->left = left;
    slot->right = right;
    slot->depth = 1 + (a->depth > b->depth ? a->depth : b->depth);
    if (slot->depth > GSR_COMPOSE_DEPTH) return GSR_CAPACITY;
    slot->sem_mask = a->sem_mask | b->sem_mask | (1u << 22);
    slot->dim[GSR_D_KIND] = (cx == GSR_CX_SEQ || cx == GSR_CX_WHILE || cx == GSR_CX_IF)
                            ? GSR_KIND_STMT : GSR_KIND_EXPR;
    slot->dim[GSR_D_TYPE] = a->dim[GSR_D_TYPE];
    slot->dim[GSR_D_ARITY] = 2;
    slot->dim[GSR_D_EFFECT] = a->dim[GSR_D_EFFECT] | b->dim[GSR_D_EFFECT];
    slot->dim[GSR_D_DOMAIN] = a->dim[GSR_D_DOMAIN];
    slot->dim[GSR_D_CTRL] = a->dim[GSR_D_CTRL];
    slot->dim[GSR_D_IDENT] = a->dim[GSR_D_IDENT];
    slot->dim[GSR_D_COMM] = (cx == GSR_CX_APPLY && a->dim[GSR_D_COMM]) ? 1 : 0;
    if (cx == GSR_CX_APPLY) fill_apply_dims(slot, a, b);
    if (cx == GSR_CX_SEQ || cx == GSR_CX_WHILE || cx == GSR_CX_IF) {
        slot->dim[GSR_D_KIND] = GSR_KIND_STMT;
        slot->dim[GSR_D_TYPE] = GSR_TY_VOID;
        slot->dim[GSR_D_DOMAIN] = GSR_DOM_CTRL;
        slot->dim[GSR_D_ARITY] = 0;
        slot->dim[GSR_D_EFFECT] = 1;
        slot->dim[GSR_D_CTRL] = (cx == GSR_CX_WHILE) ? GSR_CTRL_LOOP :
                                (cx == GSR_CX_IF) ? GSR_CTRL_BRANCH : GSR_CTRL_SEQ;
    }
    if (cx == GSR_CX_FOLD) {
        slot->kind = GSR_K_COMPOSE;
        slot->dim[GSR_D_KIND] = GSR_KIND_PRINCIPLE;
        slot->dim[GSR_D_TYPE] = GSR_TY_I64;
        slot->dim[GSR_D_DOMAIN] = GSR_DOM_COLL;
        slot->dim[GSR_D_CTRL] = GSR_CTRL_LOOP;
        slot->dim[GSR_D_ARITY] = 0;
        if (gsr_fold_family(a, &idn) || gsr_fold_family(b, &idn))
            slot->dim[GSR_D_IDENT] = idn;
        slot->dim[GSR_D_COMM] = 1;
    }
    if (cx == GSR_CX_INDEX) {
        slot->dim[GSR_D_KIND] = GSR_KIND_EXPR;
        slot->dim[GSR_D_TYPE] = GSR_TY_I64;
        slot->dim[GSR_D_DOMAIN] = GSR_DOM_SCALAR;
        slot->dim[GSR_D_ARITY] = 0;
    }
    if (cx == GSR_CX_GUARD) {
        slot->dim[GSR_D_KIND] = a->dim[GSR_D_KIND];
        slot->dim[GSR_D_TYPE] = a->dim[GSR_D_TYPE];
        slot->dim[GSR_D_DOMAIN] = a->dim[GSR_D_DOMAIN];
        slot->dim[GSR_D_ARITY] = 0;
    }
    name_comp(slot);
    if (gsr_fill_canon(slot) != GSR_OK) return GSR_CAPACITY;
    gsr.ncomp++;
    *out = *slot;
    return GSR_OK;
}

int gv3_gsr_compose_path(const u32 *ids, u32 n, u32 cx, GsrRule *out) {
    GsrRule acc, next;
    u32 i;
    int rc;
    if (!ids || !out || n < 2) return GSR_INVALID;
    if (n > GSR_COMPOSE_DEPTH + 1) return GSR_CAPACITY;
    rc = gv3_gsr_compose(ids[0], ids[1], cx, &acc);
    if (rc != GSR_OK) return rc;
    for (i = 2; i < n; i++) {
        rc = gv3_gsr_compose(acc.id, ids[i], cx, &next);
        if (rc != GSR_OK) return rc;
        acc = next;
    }
    *out = acc;
    return GSR_OK;
}
