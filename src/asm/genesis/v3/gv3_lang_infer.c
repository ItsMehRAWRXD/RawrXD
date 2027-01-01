/* Type inference and ambiguity checks. Kernel32 only. */
#include "gv3_lang_infer.h"
#include "gv3_lang_types.h"

static int ul_intish(u32 ty) {
    return ty == AIXD_TY_NONE || ty == AIXD_TY_I64 || ty == AIXD_TY_U32 || ty == AIXD_TY_BOOL;
}

int gv3_lang_infer_ambiguous(const UlLangDef *d, const AixdIr *ir) {
    u32 i;
    const AixdNode *n;
    if (!d || !ir) return SEM_INVALID;
    for (i = 0; i < ir->count; i++) {
        n = &ir->node[i];
        if (n->kind == AIXD_BINARY && n->op == AIXD_OP_DIV) {
            u32 ta = (n->a >= 0 && (u32)n->a < ir->count) ? ir->node[n->a].ty : 0;
            u32 tb = (n->b >= 0 && (u32)n->b < ir->count) ? ir->node[n->b].ty : 0;
            int fa = ta == AIXD_TY_F64;
            int fb = tb == AIXD_TY_F64;
            int ia = ul_intish(ta);
            int ib = ul_intish(tb);
            if ((fa && ib && tb == AIXD_TY_NONE) || (fb && ia && ta == AIXD_TY_NONE))
                return SEM_UNKNOWN;
            if (ta == AIXD_TY_NONE && tb == AIXD_TY_NONE && n->ty == AIXD_TY_NONE &&
                d->op[AIXD_OP_DIV][0] && d->op_div_f64[0] &&
                !gv3_ul_eq(d->op[AIXD_OP_DIV], d->op_div_f64))
                return SEM_UNKNOWN;
        }
        if (n->kind == AIXD_CONST && n->ty == AIXD_TY_NONE) return SEM_UNKNOWN;
    }
    return SEM_OK;
}

int gv3_lang_infer_ir(const UlLangDef *d, AixdIr *ir) {
    u32 i;
    int rc;
    AixdNode *n;
    if (!d || !ir) return SEM_INVALID;
    rc = gv3_aixd_validate(ir);
    if (rc != SEM_OK) return rc;
    rc = gv3_aixd_typecheck(ir);
    if (rc != SEM_OK) return rc;
    for (i = 0; i < ir->count; i++) {
        n = &ir->node[i];
        if (n->kind == AIXD_CONST && n->ty == AIXD_TY_NONE) n->ty = AIXD_TY_I64;
        if (n->kind == AIXD_VAR && n->ty == AIXD_TY_NONE) n->ty = AIXD_TY_I64;
        if (n->kind == AIXD_LEN && n->ty == AIXD_TY_NONE) n->ty = AIXD_TY_I64;
        if (n->kind == AIXD_BINARY) {
            if (n->op >= AIXD_OP_EQ && n->op <= AIXD_OP_OR) n->ty = AIXD_TY_BOOL;
            else if (n->ty == AIXD_TY_NONE) {
                u32 ta = n->a >= 0 ? ir->node[n->a].ty : AIXD_TY_I64;
                u32 tb = n->b >= 0 ? ir->node[n->b].ty : AIXD_TY_I64;
                if (ta == AIXD_TY_F64 || tb == AIXD_TY_F64) n->ty = AIXD_TY_F64;
                else n->ty = AIXD_TY_I64;
            }
        }
        if (n->kind == AIXD_UNARY && n->ty == AIXD_TY_NONE) {
            if (n->op == AIXD_OP_NOT) n->ty = AIXD_TY_BOOL;
            else n->ty = n->a >= 0 ? ir->node[n->a].ty : AIXD_TY_I64;
        }
        if (n->ty && !gv3_lang_types_ok(d, n->ty) && n->ty != AIXD_TY_VOID &&
            n->kind != AIXD_FN && n->kind != AIXD_PARAM)
            return SEM_UNKNOWN;
    }
    rc = gv3_lang_infer_ambiguous(d, ir);
    if (rc != SEM_OK) return rc;
    return gv3_lang_types_check_ir(d, ir);
}
