/* Queryable index over foundational rules, SEM flags and BV contracts. */
#include "gv3_gsr_priv.h"

static int alias_id(const char *name, u32 *id) {
    if (!name || !id) return 0;
    if (gsr_ieq(name, "plus") || gsr_ieq(name, "+")) { *id = GSR_P_ADD; return 1; }
    if (gsr_ieq(name, "minus") || gsr_ieq(name, "-")) { *id = GSR_P_SUB; return 1; }
    if (gsr_ieq(name, "times") || gsr_ieq(name, "*")) { *id = GSR_P_MUL; return 1; }
    if (gsr_ieq(name, "sum") || gsr_ieq(name, "accumulate_sum") || gsr_ieq(name, "sum_values")) {
        *id = GSR_P_SUM_COLL; return 1;
    }
    if (gsr_ieq(name, "prod") || gsr_ieq(name, "product")) { *id = GSR_P_PROD_COLL; return 1; }
    if (gsr_ieq(name, "i64") || gsr_ieq(name, "integer")) { *id = GSR_P_CONST; return 1; }
    return 0;
}

int gv3_gsr_index_name(const char *name, u32 *id) {
    u32 i, aid = 0;
    if (!name || !id) return GSR_INVALID;
    if (gsr_need() != GSR_OK) return GSR_INVALID;
    if (alias_id(name, &aid)) { *id = aid; return GSR_OK; }
    for (i = 0; i < gsr.nprim; i++) if (gsr_ieq(gsr.prim[i].name, name)) { *id = gsr.prim[i].id; return GSR_OK; }
    for (i = 0; i < gsr.ncomp; i++) if (gsr_ieq(gsr.comp[i].name, name) || gsr_eq(gsr.comp[i].canon, name)) {
        *id = gsr.comp[i].id; return GSR_OK;
    }
    return GSR_ABSTAIN;
}

int gv3_gsr_lookup_name(const char *name, GsrRule *out) {
    u32 id = 0;
    int rc;
    if (!out) return GSR_INVALID;
    rc = gv3_gsr_index_name(name, &id);
    if (rc != GSR_OK) return rc;
    return gv3_gsr_lookup_id(id, out);
}

int gv3_gsr_index_sem(u32 sem_id, u32 *ids, u32 cap, u32 *n) {
    u32 i, k = 0, bit;
    if (!ids || !n || !cap || sem_id < 1 || sem_id > GSR_SEM_N) return GSR_INVALID;
    if (gsr_need() != GSR_OK) return GSR_INVALID;
    bit = 1u << (sem_id - 1);
    *n = 0;
    for (i = 0; i < gsr.nprim; i++) {
        if (gsr.prim[i].sem_mask & bit) {
            if (k >= cap) return GSR_CAPACITY;
            ids[k++] = gsr.prim[i].id;
        }
    }
    *n = k;
    return k ? GSR_OK : GSR_ABSTAIN;
}

int gv3_gsr_index_bv(u32 bv_id, u32 *ids, u32 cap, u32 *n) {
    u32 k = 0;
    if (!ids || !n || !cap || bv_id < 1 || bv_id > GSR_BV_N) return GSR_INVALID;
    if (gsr_need() != GSR_OK) return GSR_INVALID;
    if (bv_id == GSR_BV11 || bv_id == GSR_BV14 || bv_id == GSR_BV15 || bv_id == GSR_BV16) {
        if (cap < 1) return GSR_CAPACITY;
        ids[k++] = GSR_P_SUM_COLL;
    } else if (bv_id == GSR_BV22) {
        for (; k < gsr.nprim && k < cap; k++) ids[k] = gsr.prim[k].id;
    } else {
        if (cap < 2) return GSR_CAPACITY;
        ids[k++] = GSR_P_ADD;
        ids[k++] = GSR_P_SUM_COLL;
    }
    *n = k;
    return GSR_OK;
}
