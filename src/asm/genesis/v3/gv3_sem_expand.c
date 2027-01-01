/* Bounded expansion of stored reconstruction paths. Not program enumeration. */
#include "gv3_gsr_priv.h"

int gv3_gsr_expand(u32 principle_id, GsrPath *out) {
    u32 i, p;
    const GsrRule *r = 0;
    int rc;
    if (!out) return GSR_INVALID;
    rc = gsr_find(principle_id, &r);
    if (rc != GSR_OK || !r) return rc;
    if (!r->support) return GSR_ABSTAIN;
    gsr_zero(out, (u32)sizeof *out);
    for (p = 0; p < gsr.npath; p++) {
        if (gsr.path[p].used && gsr.path[p].id == principle_id) {
            if (gsr.path[p].n > GSR_EXPAND_MAX || gsr.path[p].n > GSR_STEP_MAX)
                return GSR_CAPACITY;
            out->n = gsr.path[p].n;
            for (i = 0; i < out->n; i++) out->step[i] = gsr.path[p].step[i];
            return GSR_OK;
        }
    }
    if (r->kind == GSR_K_COMPOSE) {
        u32 idn = 0;
        if (gsr_fold_family(r, &idn)) {
            if (idn == GSR_IDN_MUL1) return gv3_gsr_expand(GSR_P_PROD_COLL, out);
            if (idn == GSR_IDN_ADD0) return gv3_gsr_expand(GSR_P_SUM_COLL, out);
        }
        if (r->cx == GSR_CX_FOLD) {
            if (r->left == GSR_P_FOLD_ADD || r->right == GSR_P_FOLD_ADD)
                return gv3_gsr_expand(GSR_P_SUM_COLL, out);
            if (r->left == GSR_P_FOLD_MUL || r->right == GSR_P_FOLD_MUL)
                return gv3_gsr_expand(GSR_P_PROD_COLL, out);
        }
    }
    return GSR_ABSTAIN;
}
