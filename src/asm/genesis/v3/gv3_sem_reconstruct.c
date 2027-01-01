/* Deterministic reconstruction of AixdIr from rule paths, not source templates. */
#include "gv3_gsr_priv.h"

typedef struct {
    int xs, s0, i0, c_lt, idx, acc, asg_s, one, add_i, asg_i, loop, ret, decl_i, decl_s, fn;
    u32 fold_mul;
    u32 bound, accd, idxd, looped, folded, incd, retd;
} Rec;

static int rec_bind(AixdIr *ir, Rec *r) {
    if (r->bound) return GSR_ABSTAIN;
    r->xs = gv3_aixd_param(ir, "xs", AIXD_TY_ARRAY, -1);
    if (r->xs < 0) return GSR_CAPACITY;
    if (gv3_aixd_set_ety(ir, r->xs, AIXD_TY_I64) != SEM_OK) return GSR_INVALID;
    r->bound = 1;
    return GSR_OK;
}
static int rec_acc(AixdIr *ir, Rec *r) {
    if (!r->bound || r->accd) return GSR_ABSTAIN;
    r->s0 = gv3_aixd_const_i64(ir, r->fold_mul ? 1 : 0, AIXD_TY_I64);
    if (r->s0 < 0) return GSR_CAPACITY;
    r->accd = 1;
    return GSR_OK;
}
static int rec_idxdecl(AixdIr *ir, Rec *r) {
    if (!r->bound || r->idxd) return GSR_ABSTAIN;
    r->i0 = gv3_aixd_const_i64(ir, 0, AIXD_TY_I64);
    if (r->i0 < 0) return GSR_CAPACITY;
    r->idxd = 1;
    return GSR_OK;
}
static int rec_loop(AixdIr *ir, Rec *r) {
    if (!r->idxd || r->looped) return GSR_ABSTAIN;
    r->c_lt = gv3_aixd_binary(ir, AIXD_OP_LT,
                              gv3_aixd_var(ir, "i", AIXD_TY_I64),
                              gv3_aixd_len(ir, gv3_aixd_var(ir, "xs", AIXD_TY_ARRAY)),
                              AIXD_TY_BOOL);
    if (r->c_lt < 0) return GSR_CAPACITY;
    r->looped = 1;
    return GSR_OK;
}
static int rec_fold(AixdIr *ir, Rec *r, u32 mul) {
    if (!r->looped || r->folded) return GSR_ABSTAIN;
    r->fold_mul = mul;
    if (r->accd) {
        /* identity already emitted; mul identity is 1, add identity is 0 */
        if (mul && ir->node[r->s0].num != 1) ir->node[r->s0].num = 1;
        if (!mul && ir->node[r->s0].num != 0) ir->node[r->s0].num = 0;
    }
    r->idx = gv3_aixd_index(ir, gv3_aixd_var(ir, "xs", AIXD_TY_ARRAY),
                            gv3_aixd_var(ir, "i", AIXD_TY_I64), AIXD_TY_I64);
    r->acc = gv3_aixd_binary(ir, mul ? AIXD_OP_MUL : AIXD_OP_ADD,
                             gv3_aixd_var(ir, "s", AIXD_TY_I64), r->idx, AIXD_TY_I64);
    r->asg_s = gv3_aixd_assign(ir, "s", r->acc, -1);
    if (r->idx < 0 || r->acc < 0 || r->asg_s < 0) return GSR_CAPACITY;
    r->folded = 1;
    return GSR_OK;
}
static int rec_inc(AixdIr *ir, Rec *r) {
    if (!r->folded || r->incd) return GSR_ABSTAIN;
    r->one = gv3_aixd_const_i64(ir, 1, AIXD_TY_I64);
    r->add_i = gv3_aixd_binary(ir, AIXD_OP_ADD, gv3_aixd_var(ir, "i", AIXD_TY_I64), r->one, AIXD_TY_I64);
    r->asg_i = gv3_aixd_assign(ir, "i", r->add_i, -1);
    if (r->one < 0 || r->add_i < 0 || r->asg_i < 0) return GSR_CAPACITY;
    if (gv3_aixd_set_c(ir, r->asg_s, r->asg_i) != SEM_OK) return GSR_INVALID;
    r->loop = gv3_aixd_while(ir, r->c_lt, r->asg_s, -1);
    if (r->loop < 0) return GSR_CAPACITY;
    r->incd = 1;
    return GSR_OK;
}
static int rec_ret(AixdIr *ir, Rec *r) {
    if (!r->incd || !r->accd || r->retd) return GSR_ABSTAIN;
    r->ret = gv3_aixd_return(ir, gv3_aixd_var(ir, "s", AIXD_TY_I64), -1);
    if (r->ret < 0) return GSR_CAPACITY;
    if (gv3_aixd_set_c(ir, r->loop, r->ret) != SEM_OK) return GSR_INVALID;
    r->decl_i = gv3_aixd_decl(ir, "i", AIXD_TY_I64, r->i0, r->loop);
    r->decl_s = gv3_aixd_decl(ir, "s", AIXD_TY_I64, r->s0, r->decl_i);
    if (r->decl_i < 0 || r->decl_s < 0) return GSR_CAPACITY;
    r->fn = gv3_aixd_fn(ir, r->fold_mul ? "product" : "sum", AIXD_TY_I64, r->xs, r->decl_s);
    if (r->fn < 0) return GSR_CAPACITY;
    ir->root = r->fn;
    r->retd = 1;
    return GSR_OK;
}

int gv3_gsr_reconstruct(u32 principle_id, AixdIr *ir) {
    GsrPath path;
    Rec rec;
    u32 i;
    int rc;
    if (!ir) return GSR_INVALID;
    rc = gv3_gsr_expand(principle_id, &path);
    if (rc != GSR_OK) return rc;
    if (!path.n || path.n > GSR_STEP_MAX) return GSR_ABSTAIN;
    if (gv3_aixd_init(ir) != SEM_OK) return GSR_INVALID;
    gsr_zero(&rec, (u32)sizeof rec);
    rec.xs = rec.s0 = rec.i0 = rec.c_lt = rec.idx = rec.acc = -1;
    rec.asg_s = rec.one = rec.add_i = rec.asg_i = rec.loop = rec.ret = -1;
    rec.decl_i = rec.decl_s = rec.fn = -1;
    for (i = 0; i < path.n; i++) {
        if (path.step[i] == GSR_ST_BIND_COLL) rc = rec_bind(ir, &rec);
        else if (path.step[i] == GSR_ST_DECL_ACC) rc = rec_acc(ir, &rec);
        else if (path.step[i] == GSR_ST_DECL_IDX) rc = rec_idxdecl(ir, &rec);
        else if (path.step[i] == GSR_ST_LOOP_LT_LEN) rc = rec_loop(ir, &rec);
        else if (path.step[i] == GSR_ST_ACC_ADD_IDX) rc = rec_fold(ir, &rec, 0);
        else if (path.step[i] == GSR_ST_ACC_MUL_IDX) rc = rec_fold(ir, &rec, 1);
        else if (path.step[i] == GSR_ST_INC_IDX) rc = rec_inc(ir, &rec);
        else if (path.step[i] == GSR_ST_RETURN_ACC) rc = rec_ret(ir, &rec);
        else return GSR_ABSTAIN;
        if (rc != GSR_OK) return rc;
    }
    if (!rec.bound || !rec.accd || !rec.idxd || !rec.looped || !rec.folded || !rec.incd || !rec.retd)
        return GSR_ABSTAIN;
    if (gv3_aixd_typecheck(ir) != SEM_OK) return GSR_ABSTAIN;
    return GSR_OK;
}

int gv3_gsr_reconstruct_sum(AixdIr *ir) {
    return gv3_gsr_reconstruct(GSR_P_SUM_COLL, ir);
}
