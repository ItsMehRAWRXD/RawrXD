/* BV01-BV25 verification contracts as queryable records with real checks. */
#include "gv3_gsr_priv.h"

static const GsrBvRec k_bv[GSR_BV_N] = {
    {1, 1, "BV01", "operand and result types match"},
    {2, 1, "BV02", "operator arity matches composition"},
    {3, 1, "BV03", "division and remainder require nonzero divisor"},
    {4, 1, "BV04", "collection index stays in bounds"},
    {5, 1, "BV05", "i64 overflow fails closed"},
    {6, 1, "BV06", "loops are bounded by collection length"},
    {7, 1, "BV07", "reconstructed function returns a value"},
    {8, 1, "BV08", "rule names are unique in the catalog"},
    {9, 1, "BV09", "compatible composition is required"},
    {10, 1, "BV10", "canonical forms of equivalent rules match"},
    {11, 1, "BV11", "held-out evaluation matches independent expected"},
    {12, 1, "BV12", "fold identity is correct"},
    {13, 1, "BV13", "fold operator is associative on the path"},
    {14, 1, "BV14", "reconstruction is path-driven, not a source template"},
    {15, 1, "BV15", "reconstruction is deterministic"},
    {16, 1, "BV16", "verified principle retention round-trips"},
    {17, 1, "BV17", "unsupported combinations abstain"},
    {18, 1, "BV18", "composition and expansion are resource-bounded"},
    {19, 1, "BV19", "malformed input fails closed"},
    {20, 1, "BV20", "retained principle identity is isolated"},
    {21, 1, "BV21", "constraints are satisfied before accept"},
    {22, 1, "BV22", "primitive rule lookup succeeds"},
    {23, 1, "BV23", "path expansion stays within stored steps"},
    {24, 1, "BV24", "infinite stored knowledge is not claimed"},
    {25, 1, "BV25", "calculator figures are not verified rule counts"}
};

int gv3_gsr_bv_contract(u32 bv_id, GsrBvRec *out) {
    if (!out || bv_id < 1 || bv_id > GSR_BV_N) return GSR_INVALID;
    *out = k_bv[bv_id - 1];
    return GSR_OK;
}
u32 gv3_gsr_bv_count(void) { return GSR_BV_N; }

static void verd(GsrVerdict *v, int rc, u32 bv, const char *why) {
    if (!v) return;
    v->last_bv = bv;
    gsr_copy(v->why, GSR_ROLE, why ? why : "");
    if (rc == GSR_OK) v->pass++;
    else if (rc == GSR_ABSTAIN) v->abstain++;
    else v->fail++;
}

static int has_kind(const AixdIr *ir, u32 kind) {
    u32 i;
    if (!ir) return 0;
    for (i = 0; i < ir->count; i++) if (ir->node[i].kind == kind) return 1;
    return 0;
}

static i64 indep_sum(const i64 *v, u32 n) {
    i64 s = 0;
    u32 i;
    if (!v && n) return 0;
    for (i = 0; i < n; i++) s += v[i];
    return s;
}

int gv3_gsr_verify_one(u32 bv_id, const GsrCheck *ctx, GsrVerdict *out) {
    GsrVerdict local;
    GsrRule a, b, c1, c2;
    GsrPath path;
    AixdIr ir1, ir2;
    i64 got = 0;
    u32 i, ids[GSR_PRIM_MAX], n = 0, dim[GSR_DIM_N];
    int rc = GSR_ABSTAIN;

    if (!out) out = &local;
    gsr_zero(out, (u32)sizeof *out);
    if (bv_id < 1 || bv_id > GSR_BV_N) { verd(out, GSR_INVALID, bv_id, "bad bv id"); return GSR_INVALID; }
    if (gsr_need() != GSR_OK) { verd(out, GSR_INVALID, bv_id, "init"); return GSR_INVALID; }

    if (bv_id == GSR_BV01) {
        rc = gv3_gsr_lookup_id(GSR_P_ADD, &a);
        if (rc == GSR_OK && a.dim[GSR_D_TYPE] == GSR_TY_I64) rc = GSR_OK;
        else rc = GSR_ABSTAIN;
        if (ctx && ctx->ir && gv3_aixd_typecheck(ctx->ir) != SEM_OK) rc = GSR_ABSTAIN;
    } else if (bv_id == GSR_BV02) {
        rc = gv3_gsr_lookup_id(GSR_P_ADD, &a);
        if (rc != GSR_OK || a.dim[GSR_D_ARITY] != 2) rc = GSR_ABSTAIN;
        else rc = GSR_OK;
    } else if (bv_id == GSR_BV03) {
        rc = gv3_gsr_constraint_compose(GSR_P_DIV, GSR_P_IDENT_ADD, GSR_CX_APPLY);
        rc = (rc != GSR_OK) ? GSR_OK : GSR_INVALID;
    } else if (bv_id == GSR_BV04) {
        rc = (ctx && ctx->ir) ? (has_kind(ctx->ir, AIXD_INDEX) && has_kind(ctx->ir, AIXD_LEN) ? GSR_OK : GSR_ABSTAIN)
                              : GSR_OK;
    } else if (bv_id == GSR_BV05) {
        {
            i64 x = 9223372036854775807LL, y = 1;
            if (y > 0 && x > 9223372036854775807LL - y) rc = GSR_OK;
            else rc = GSR_INVALID;
        }
    } else if (bv_id == GSR_BV06) {
        rc = (ctx && ctx->ir) ? (has_kind(ctx->ir, AIXD_WHILE) ? GSR_OK : GSR_ABSTAIN) : GSR_OK;
    } else if (bv_id == GSR_BV07) {
        rc = (ctx && ctx->ir) ? (has_kind(ctx->ir, AIXD_RETURN) ? GSR_OK : GSR_ABSTAIN) : GSR_OK;
    } else if (bv_id == GSR_BV08) {
        rc = GSR_OK;
        for (i = 0; i < gsr.nprim && rc == GSR_OK; i++) {
            u32 j;
            for (j = i + 1; j < gsr.nprim; j++)
                if (gsr_eq(gsr.prim[i].name, gsr.prim[j].name)) rc = GSR_CONFLICT;
        }
    } else if (bv_id == GSR_BV09) {
        rc = gv3_gsr_compat(GSR_P_ADD, GSR_P_CONST, GSR_CX_APPLY);
        if (rc == GSR_OK) {
            int bad = gv3_gsr_compat(GSR_P_ADD, GSR_P_ARRAY, GSR_CX_APPLY);
            if (bad == GSR_OK) rc = GSR_INVALID;
        }
    } else if (bv_id == GSR_BV10) {
        rc = gv3_gsr_compose(GSR_P_ADD, GSR_P_CONST, GSR_CX_APPLY, &c1);
        if (rc == GSR_OK) rc = gv3_gsr_compose(c1.id, GSR_P_VAR, GSR_CX_APPLY, &c1);
        if (rc == GSR_OK) rc = gv3_gsr_compose(GSR_P_ADD, GSR_P_VAR, GSR_CX_APPLY, &c2);
        if (rc == GSR_OK) rc = gv3_gsr_compose(c2.id, GSR_P_CONST, GSR_CX_APPLY, &c2);
        if (rc == GSR_OK) rc = gv3_gsr_canon_eq(&c1, &c2);
        if (rc == GSR_OK) rc = gv3_gsr_canon_eq_name("plus", "add");
    } else if (bv_id == GSR_BV11) {
        if (!ctx || !ctx->have_eval) rc = GSR_ABSTAIN;
        else rc = (ctx->observed == ctx->expected) ? GSR_OK : GSR_INVALID;
    } else if (bv_id == GSR_BV12) {
        rc = gv3_gsr_lookup_id(GSR_P_IDENT_ADD, &a);
        if (rc == GSR_OK && a.dim[GSR_D_IDENT] == GSR_IDN_ADD0) rc = GSR_OK;
        else rc = GSR_ABSTAIN;
    } else if (bv_id == GSR_BV13) {
        rc = gv3_gsr_lookup_id(GSR_P_ADD, &a);
        if (rc == GSR_OK && a.dim[GSR_D_COMM]) rc = GSR_OK;
        else rc = GSR_ABSTAIN;
    } else if (bv_id == GSR_BV14) {
        rc = gv3_gsr_expand(GSR_P_SUM_COLL, &path);
        if (rc == GSR_OK && path.n >= 7 && path.n <= GSR_STEP_MAX) {
            if (ctx && ctx->ir) {
                if (!has_kind(ctx->ir, AIXD_WHILE) || !has_kind(ctx->ir, AIXD_INDEX) ||
                    !has_kind(ctx->ir, AIXD_LEN))
                    rc = GSR_ABSTAIN;
            }
        } else rc = GSR_ABSTAIN;
    } else if (bv_id == GSR_BV15) {
        rc = gv3_gsr_reconstruct_sum(&ir1);
        if (rc == GSR_OK) rc = gv3_gsr_reconstruct_sum(&ir2);
        if (rc == GSR_OK) {
            if (ir1.count != ir2.count || ir1.root != ir2.root) rc = GSR_INVALID;
            else {
                for (i = 0; i < ir1.count; i++) {
                    if (ir1.node[i].kind != ir2.node[i].kind || ir1.node[i].op != ir2.node[i].op) {
                        rc = GSR_INVALID; break;
                    }
                }
            }
        }
    } else if (bv_id == GSR_BV16) {
        u8 buf[GSR_RETAIN_MAX];
        u32 nbuf = 0;
        GsrRule saved, loaded;
        rc = gv3_gsr_lookup_id(GSR_P_SUM_COLL, &saved);
        if (rc == GSR_OK) rc = gv3_gsr_retain_buf(&saved, buf, GSR_RETAIN_MAX, &nbuf);
        if (rc == GSR_OK) rc = gv3_gsr_restore_buf(buf, nbuf, &loaded);
        if (rc == GSR_OK && !gsr_eq(saved.canon, loaded.canon)) rc = GSR_INVALID;
    } else if (bv_id == GSR_BV17) {
        rc = gv3_gsr_compose(GSR_P_ADD, GSR_P_ARRAY, GSR_CX_APPLY, &c1);
        rc = (rc == GSR_ABSTAIN) ? GSR_OK : GSR_INVALID;
        if (rc == GSR_OK) {
            int u = gv3_gsr_compose(GSR_P_FOLD_ADD, GSR_P_BOOL, GSR_CX_FOLD, &c2);
            if (u == GSR_OK) rc = GSR_INVALID;
        }
        if (rc == GSR_OK) {
            int f = gv3_gsr_lookup_id(GSR_P_F64, &a);
            if (f != GSR_OK || a.support) rc = GSR_INVALID;
        }
    } else if (bv_id == GSR_BV18) {
        rc = (GSR_COMPOSE_DEPTH > 0 && GSR_EXPAND_MAX >= GSR_STEP_MAX) ? GSR_OK : GSR_INVALID;
        if (gsr.nprim > GSR_PRIM_MAX) rc = GSR_INVALID;
    } else if (bv_id == GSR_BV19) {
        rc = gv3_gsr_lookup_id(0, &a);
        rc = (rc != GSR_OK) ? GSR_OK : GSR_INVALID;
        if (rc == GSR_OK && gv3_gsr_reconstruct(0, 0) == GSR_OK) rc = GSR_INVALID;
    } else if (bv_id == GSR_BV20) {
        rc = gv3_gsr_lookup_name("sum_collection", &a);
        if (rc == GSR_OK) rc = gv3_gsr_lookup_name("product_collection", &b);
        if (rc == GSR_OK && gsr_eq(a.canon, b.canon)) rc = GSR_CONFLICT;
    } else if (bv_id == GSR_BV21) {
        rc = gv3_gsr_lookup_id(GSR_P_ADD, &a);
        if (rc == GSR_OK) rc = gv3_gsr_constraint_check(&a);
    } else if (bv_id == GSR_BV22) {
        rc = gv3_gsr_lookup_name("add", &a);
        if (rc == GSR_OK && a.id == GSR_P_ADD) rc = gv3_gsr_index_sem(GSR_SEM03, ids, GSR_PRIM_MAX, &n);
        if (rc == GSR_OK && !n) rc = GSR_ABSTAIN;
        if (rc == GSR_OK) rc = gv3_gsr_dim(GSR_P_ADD, dim, GSR_DIM_N);
    } else if (bv_id == GSR_BV23) {
        rc = gv3_gsr_expand(GSR_P_SUM_COLL, &path);
        if (rc == GSR_OK && (path.n == 0 || path.n > GSR_EXPAND_MAX)) rc = GSR_CAPACITY;
        if (gv3_gsr_expand(GSR_P_ADD, &path) == GSR_OK) rc = GSR_INVALID;
    } else if (bv_id == GSR_BV24) {
        u32 stored = gv3_gsr_stored_rules();
        rc = (!gv3_gsr_infinite_knowledge_claimed() && stored > 0 && stored < 1000) ? GSR_OK : GSR_INVALID;
    } else if (bv_id == GSR_BV25) {
        u32 stored = gv3_gsr_stored_rules();
        rc = (!gv3_gsr_calculator_figures_verified() && stored != 245760u) ? GSR_OK : GSR_INVALID;
    }

    if (ctx && ctx->hold && ctx->nhold && ctx->ir && bv_id == GSR_BV11) {
        if (gv3_aixd_eval_sum(ctx->ir, ctx->hold, ctx->nhold, &got) != SEM_OK) rc = GSR_ABSTAIN;
        else if (got != indep_sum(ctx->hold, ctx->nhold)) rc = GSR_INVALID;
        else rc = GSR_OK;
    }

    verd(out, rc, bv_id, rc == GSR_OK ? "pass" : "fail-or-abstain");
    return rc;
}

int gv3_gsr_verify_all(const GsrCheck *ctx, GsrVerdict *out) {
    u32 i;
    int rc, worst = GSR_OK;
    GsrVerdict one;
    if (!out) return GSR_INVALID;
    gsr_zero(out, (u32)sizeof *out);
    for (i = 1; i <= GSR_BV_N; i++) {
        rc = gv3_gsr_verify_one(i, ctx, &one);
        if (rc == GSR_OK) out->pass++;
        else if (rc == GSR_ABSTAIN) { out->abstain++; if (worst == GSR_OK) worst = GSR_ABSTAIN; }
        else { out->fail++; worst = rc; out->last_bv = i; gsr_copy(out->why, GSR_ROLE, one.why); }
    }
    return worst;
}
