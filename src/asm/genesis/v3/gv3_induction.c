/* Abstract sequence and grid pattern induction. Unique agreeing predictions
   succeed; disagreeing or unsupported cases abstain. Kernel32 only. */
#include "gv3_induction.h"
#include "gv3_sem.h"
#include "gv3_structure_ext.h"
#include "gv3_mind_priv.h"

#define IND_MAX 16
#define GI_LO GS_LO
#define GI_HI GS_HI

static void hyp_clear(GI_Hyp *h) {
    if (!h) return;
    gv_zero(h, sizeof *h);
}

static void hyp_name(GI_Hyp *h, const char *s) {
    u32 i;
    if (!h) return;
    for (i = 0; i + 1 < GI_HYP_NAME && s[i]; i++) h->name[i] = s[i];
    h->name[i] = 0;
}

static int add_i64(i64 a, i64 b, i64 *o) {
    if (b > 0 && a > GI_HI - b) return 0;
    if (b < 0 && a < GI_LO - b) return 0;
    *o = a + b;
    return 1;
}
static int sub_i64(i64 a, i64 b, i64 *o) {
    if (b > 0 && a < GI_LO + b) return 0;
    if (b < 0 && a > GI_HI + b) return 0;
    *o = a - b;
    return 1;
}
static int mul_i64(i64 a, i64 b, i64 *o) {
    if (!a || !b) { *o = 0; return 1; }
    if (a > 0) {
        if (b > 0 && a > GI_HI / b) return 0;
        if (b < 0 && b < GI_LO / a) return 0;
    } else {
        if (b > 0 && a < GI_LO / b) return 0;
        if (b < 0 && a < GI_HI / b) return 0;
    }
    *o = a * b;
    return 1;
}

static int add_pred(i64 *pred, u32 *kind, i64 *pp, u32 *n, i64 v, u32 k, i64 a, i64 b, i64 c, i64 d) {
    u32 i;
    for (i = 0; i < *n; i++) if (pred[i] == v) return 1;
    if (*n >= IND_MAX) return 0;
    pred[*n] = v;
    kind[*n] = k;
    pp[(*n) * 4 + 0] = a;
    pp[(*n) * 4 + 1] = b;
    pp[(*n) * 4 + 2] = c;
    pp[(*n) * 4 + 3] = d;
    (*n)++;
    return 1;
}

static const char *kind_name(u32 k) {
    if (k == GI_K_CONST) return "const";
    if (k == GI_K_ARITH) return "arith";
    if (k == GI_K_GEOM) return "geom";
    if (k == GI_K_QUAD) return "quad";
    if (k == GI_K_CUBIC) return "cubic";
    if (k == GI_K_FIB) return "fib";
    if (k == GI_K_RECUR) return "recur";
    if (k == GI_K_POLY) return "poly";
    if (k == GI_K_PERIOD) return "period";
    if (k == GI_K_INTERLEAVE) return "interleave";
    if (k == GI_K_ALTSTEP) return "altstep";
    if (k == GI_K_MULA) return "mula";
    if (k == GI_K_LAG) return "lag";
    if (k == GI_K_GRID_ID) return "grid_id";
    if (k == GI_K_GRID_REFLH) return "grid_reflh";
    if (k == GI_K_GRID_REFLV) return "grid_reflv";
    if (k == GI_K_GRID_ROT90) return "grid_rot90";
    if (k == GI_K_GRID_ROT180) return "grid_rot180";
    if (k == GI_K_GRID_ROT270) return "grid_rot270";
    if (k == GI_K_GRID_TRANS) return "grid_trans";
    if (k == GI_K_GRID_RECOLOR) return "grid_recolor";
    if (k == GI_K_GRID_CROP) return "grid_crop";
    if (k == GI_K_GRID_SCALE) return "grid_scale";
    if (k == GI_K_GRID_GRAVD) return "grid_gravd";
    if (k == GI_K_GRID_GRAVL) return "grid_gravl";
    if (k == GI_K_GRID_TRANSPOSE) return "grid_transpose";
    return "none";
}

static int const_next(const i64 *seq, u32 n, i64 *next) {
    u32 i;
    if (n < 2) return 0;
    for (i = 1; i < n; i++) if (seq[i] != seq[0]) return 0;
    *next = seq[0];
    return 1;
}
static int arith_next(const i64 *seq, u32 n, i64 *next, i64 *d) {
    u32 i; i64 step, v;
    if (n < 2) return 0;
    if (!sub_i64(seq[1], seq[0], &step)) return 0;
    for (i = 2; i < n; i++) {
        if (!sub_i64(seq[i], seq[i - 1], &v) || v != step) return 0;
    }
    if (!add_i64(seq[n - 1], step, next)) return 0;
    *d = step;
    return 1;
}
static int geom_next(const i64 *seq, u32 n, i64 *next, i64 *ratio) {
    u32 i; i64 r, p;
    if (n < 2 || !seq[0]) return 0;
    if (seq[1] % seq[0]) return 0;
    r = seq[1] / seq[0];
    for (i = 1; i < n; i++) {
        if (!seq[i - 1] || seq[i] % seq[i - 1]) return 0;
        if (seq[i] / seq[i - 1] != r) return 0;
    }
    if (!mul_i64(seq[n - 1], r, &p)) return 0;
    *next = p;
    *ratio = r;
    return 1;
}
static int fib_next(const i64 *seq, u32 n, i64 *next) {
    u32 i; i64 v;
    if (n < 3) return 0;
    for (i = 2; i < n; i++) {
        if (!add_i64(seq[i - 1], seq[i - 2], &v) || v != seq[i]) return 0;
    }
    return add_i64(seq[n - 1], seq[n - 2], next);
}
static int quad_next(const i64 *seq, u32 n, i64 *next, i64 *d2o) {
    u32 i; i64 d1, d2, a, b;
    if (n < 3) return 0;
    if (!sub_i64(seq[1], seq[0], &d1) || !sub_i64(seq[2], seq[1], &a) || !sub_i64(a, d1, &d2)) return 0;
    for (i = 3; i < n; i++) {
        if (!sub_i64(seq[i - 1], seq[i - 2], &a) || !sub_i64(seq[i], seq[i - 1], &b) || !sub_i64(b, a, &d1) || d1 != d2) return 0;
    }
    if (!sub_i64(seq[n - 1], seq[n - 2], &a)) return 0;
    if (!add_i64(a, d2, &b) || !add_i64(seq[n - 1], b, next)) return 0;
    *d2o = d2;
    return 1;
}
static int cubic_next(const i64 *seq, u32 n, i64 *next, i64 *d3o) {
    u32 i; i64 d1, d2, d3, a, b, c, e;
    if (n < 4) return 0;
    if (!sub_i64(seq[1], seq[0], &d1)) return 0;
    if (!sub_i64(seq[2], seq[1], &a) || !sub_i64(a, d1, &d2)) return 0;
    if (!sub_i64(seq[3], seq[2], &b) || !sub_i64(b, a, &c) || !sub_i64(c, d2, &d3)) return 0;
    for (i = 4; i < n; i++) {
        if (!sub_i64(seq[i - 2], seq[i - 3], &a)) return 0;
        if (!sub_i64(seq[i - 1], seq[i - 2], &b) || !sub_i64(b, a, &c)) return 0;
        if (!sub_i64(seq[i], seq[i - 1], &e) || !sub_i64(e, b, &d1) || !sub_i64(d1, c, &a) || a != d3) return 0;
    }
    if (!sub_i64(seq[n - 1], seq[n - 2], &a)) return 0;
    if (!sub_i64(seq[n - 2], seq[n - 3], &b) || !sub_i64(a, b, &c)) return 0;
    if (!add_i64(c, d3, &d2) || !add_i64(a, d2, &d1) || !add_i64(seq[n - 1], d1, next)) return 0;
    *d3o = d3;
    return 1;
}
static int period_next(const i64 *seq, u32 n, i64 *next, i64 *per) {
    u32 k, i, ok;
    if (n < 4) return 0;
    for (k = 1; k * 2 <= n; k++) {
        ok = 1;
        for (i = k; i < n; i++) if (seq[i] != seq[i - k]) { ok = 0; break; }
        if (ok) {
            *next = seq[n % k];
            *per = (i64)k;
            return 1;
        }
    }
    return 0;
}
static int lag_next(const i64 *seq, u32 n, i64 *next, i64 *lag) {
    u32 k, i, ok;
    if (n < 4) return 0;
    for (k = 1; k < n; k++) {
        ok = 1;
        for (i = k; i < n; i++) if (seq[i] != seq[i - k]) { ok = 0; break; }
        if (ok) {
            *next = seq[n - k];
            *lag = (i64)k;
            return 1;
        }
    }
    return 0;
}
static int interleave_next(const i64 *seq, u32 n, i64 *next, i64 *de, i64 *doo) {
    u32 i; i64 e, o, v;
    if (n < 6) return 0;
    if (!sub_i64(seq[2], seq[0], &e) || !sub_i64(seq[3], seq[1], &o)) return 0;
    for (i = 4; i < n; i++) {
        if (!sub_i64(seq[i], seq[i - 2], &v)) return 0;
        if ((i & 1u) == 0) { if (v != e) return 0; }
        else { if (v != o) return 0; }
    }
    *de = e; *doo = o;
    if ((n & 1u) == 0) return add_i64(seq[n - 2], e, next);
    return add_i64(seq[n - 2], o, next);
}
static int altstep_next(const i64 *seq, u32 n, i64 *next, i64 *a, i64 *b) {
    u32 i; i64 d0, d1, v;
    if (n < 4) return 0;
    if (!sub_i64(seq[1], seq[0], &d0) || !sub_i64(seq[2], seq[1], &d1)) return 0;
    for (i = 3; i < n; i++) {
        if (!sub_i64(seq[i], seq[i - 1], &v)) return 0;
        if ((i & 1u) == 1) { if (v != d0) return 0; }
        else { if (v != d1) return 0; }
    }
    if ((n & 1u) == 1) { *a = d0; *b = d1; return add_i64(seq[n - 1], d0, next); }
    *a = d0; *b = d1;
    return add_i64(seq[n - 1], d1, next);
}
static int mula_next(const i64 *seq, u32 n, i64 *next, i64 *mo, i64 *bo) {
    i64 m, b, v, p; u32 i, found = 0;
    if (n < 3) return 0;
    for (m = -6; m <= 6; m++) {
        if (!mul_i64(m, seq[0], &p) || !sub_i64(seq[1], p, &b)) continue;
        for (i = 1; i < n; i++) {
            if (!mul_i64(m, seq[i - 1], &p) || !add_i64(p, b, &v) || v != seq[i]) break;
        }
        if (i != n) continue;
        if (!mul_i64(m, seq[n - 1], &p) || !add_i64(p, b, &v)) continue;
        if (!found) { *next = v; *mo = m; *bo = b; found = 1; }
        else if (*next != v) return 0;
    }
    return found;
}

static int collect_seq(const i64 *seq, u32 n, i64 *pred, u32 *kind, i64 *pp, u32 *np) {
    i64 v = 0, a = 0, b = 0; u32 degree = 0;
    GS_Recurrence rule;
    *np = 0;
    if (const_next(seq, n, &v)) add_pred(pred, kind, pp, np, v, GI_K_CONST, seq[0], 0, 0, 0);
    if (arith_next(seq, n, &v, &a)) add_pred(pred, kind, pp, np, v, GI_K_ARITH, a, 0, 0, 0);
    if (geom_next(seq, n, &v, &a)) add_pred(pred, kind, pp, np, v, GI_K_GEOM, a, 0, 0, 0);
    if (fib_next(seq, n, &v)) add_pred(pred, kind, pp, np, v, GI_K_FIB, 0, 0, 0, 0);
    if (quad_next(seq, n, &v, &a)) add_pred(pred, kind, pp, np, v, GI_K_QUAD, a, 0, 0, 0);
    if (cubic_next(seq, n, &v, &a)) add_pred(pred, kind, pp, np, v, GI_K_CUBIC, a, 0, 0, 0);
    if (period_next(seq, n, &v, &a)) add_pred(pred, kind, pp, np, v, GI_K_PERIOD, a, 0, 0, 0);
    if (lag_next(seq, n, &v, &a)) add_pred(pred, kind, pp, np, v, GI_K_LAG, a, 0, 0, 0);
    if (interleave_next(seq, n, &v, &a, &b)) add_pred(pred, kind, pp, np, v, GI_K_INTERLEAVE, a, b, 0, 0);
    if (altstep_next(seq, n, &v, &a, &b)) add_pred(pred, kind, pp, np, v, GI_K_ALTSTEP, a, b, 0, 0);
    if (mula_next(seq, n, &v, &a, &b)) add_pred(pred, kind, pp, np, v, GI_K_MULA, a, b, 0, 0);
    if (n >= 3 && n <= GS_MAX_OBS && gs_sequence_next(seq, n, &v, &degree) == GS_OK)
        add_pred(pred, kind, pp, np, v, GI_K_POLY, (i64)degree, 0, 0, 0);
    gv_zero(&rule, sizeof rule);
    if (n >= 5 && gs_recurrence_discover(seq, n, &rule, &v) == GS_OK)
        add_pred(pred, kind, pp, np, v, GI_K_RECUR, rule.coefficient[0], rule.coefficient[1], (i64)rule.order, 0);
    if (genesis_structure_next(seq, n, &v, &degree))
        add_pred(pred, kind, pp, np, v, GI_K_POLY, (i64)degree, 0, 0, 0);
    if (genesis_structure_recur(seq, n, &v))
        add_pred(pred, kind, pp, np, v, GI_K_RECUR, 0, 0, 0, 0);
    return *np != 0;
}

int gv3_induce_seq(const i64 *seq, u32 n, i64 *next, GI_Hyp *hyp) {
    i64 pred[IND_MAX], pp[IND_MAX * 4];
    u32 kind[IND_MAX], np = 0;
    hyp_clear(hyp);
    if (!seq || !next || n < 3 || n > GI_SEQ_MAX) return GI_INVALID;
    if (!collect_seq(seq, n, pred, kind, pp, &np)) return GI_UNKNOWN;
    if (hyp) {
        hyp->pred_count = np;
        hyp->kind = kind[0];
        hyp->p[0] = pp[0]; hyp->p[1] = pp[1]; hyp->p[2] = pp[2]; hyp->p[3] = pp[3];
        hyp_name(hyp, kind_name(kind[0]));
        hyp->train_fit = n;
    }
    if (np > 1) {
        if (hyp) { hyp->kind = GI_K_NONE; hyp_name(hyp, "abstain"); }
        return GI_ABSTAIN;
    }
    *next = pred[0];
    return GI_OK;
}

int gv3_induce_next(const i64 *seq, u32 n, i64 *next) {
    int rc = gv3_induce_seq(seq, n, next, 0);
    if (rc == GI_OK) return SEM_OK;
    if (rc == GI_INVALID) return SEM_INVALID;
    return SEM_UNKNOWN;
}

static int grid_ok(const GI_Grid *g) {
    return g && g->h && g->w && g->h <= GI_GRID_MAX && g->w <= GI_GRID_MAX;
}
static int grid_eq(const GI_Grid *a, const GI_Grid *b) {
    u32 r, c;
    if (!grid_ok(a) || !grid_ok(b) || a->h != b->h || a->w != b->w) return 0;
    for (r = 0; r < a->h; r++) for (c = 0; c < a->w; c++) if (a->cell[r][c] != b->cell[r][c]) return 0;
    return 1;
}
static void grid_copy(GI_Grid *d, const GI_Grid *s) {
    u32 r, c;
    d->h = s->h; d->w = s->w;
    for (r = 0; r < GI_GRID_MAX; r++) for (c = 0; c < GI_GRID_MAX; c++)
        d->cell[r][c] = (r < s->h && c < s->w) ? s->cell[r][c] : 0;
}
static int apply_id(const GI_Grid *in, GI_Grid *out) { grid_copy(out, in); return 1; }
static int apply_reflh(const GI_Grid *in, GI_Grid *out) {
    u32 r, c;
    out->h = in->h; out->w = in->w;
    for (r = 0; r < in->h; r++) for (c = 0; c < in->w; c++) out->cell[r][c] = in->cell[r][in->w - 1 - c];
    return 1;
}
static int apply_reflv(const GI_Grid *in, GI_Grid *out) {
    u32 r, c;
    out->h = in->h; out->w = in->w;
    for (r = 0; r < in->h; r++) for (c = 0; c < in->w; c++) out->cell[r][c] = in->cell[in->h - 1 - r][c];
    return 1;
}
static int apply_rot180(const GI_Grid *in, GI_Grid *out) {
    u32 r, c;
    out->h = in->h; out->w = in->w;
    for (r = 0; r < in->h; r++) for (c = 0; c < in->w; c++)
        out->cell[r][c] = in->cell[in->h - 1 - r][in->w - 1 - c];
    return 1;
}
static int apply_rot90(const GI_Grid *in, GI_Grid *out) {
    u32 r, c;
    out->h = in->w; out->w = in->h;
    for (r = 0; r < out->h; r++) for (c = 0; c < out->w; c++)
        out->cell[r][c] = in->cell[in->h - 1 - c][r];
    return 1;
}
static int apply_rot270(const GI_Grid *in, GI_Grid *out) {
    u32 r, c;
    out->h = in->w; out->w = in->h;
    for (r = 0; r < out->h; r++) for (c = 0; c < out->w; c++)
        out->cell[r][c] = in->cell[c][in->w - 1 - r];
    return 1;
}
static int apply_transpose(const GI_Grid *in, GI_Grid *out) {
    u32 r, c;
    out->h = in->w; out->w = in->h;
    for (r = 0; r < out->h; r++) for (c = 0; c < out->w; c++) out->cell[r][c] = in->cell[c][r];
    return 1;
}
static int apply_trans(const GI_Grid *in, GI_Grid *out, i64 dr, i64 dc, i64 bg) {
    i64 rr, cc; u32 r, c;
    out->h = in->h; out->w = in->w;
    for (r = 0; r < in->h; r++) for (c = 0; c < in->w; c++) out->cell[r][c] = bg;
    for (r = 0; r < in->h; r++) for (c = 0; c < in->w; c++) {
        rr = (i64)r + dr; cc = (i64)c + dc;
        if (rr < 0 || cc < 0 || rr >= (i64)in->h || cc >= (i64)in->w) continue;
        out->cell[rr][cc] = in->cell[r][c];
    }
    return 1;
}
static int apply_recolor(const GI_Hyp *hyp, const GI_Grid *in, GI_Grid *out) {
    u32 r, c, i; int hit;
    out->h = in->h; out->w = in->w;
    for (r = 0; r < in->h; r++) for (c = 0; c < in->w; c++) {
        hit = 0;
        for (i = 0; i < hyp->map_n; i++) if (hyp->map_from[i] == in->cell[r][c]) {
            out->cell[r][c] = hyp->map_to[i]; hit = 1; break;
        }
        if (!hit) return 0;
    }
    return 1;
}
static int bbox(const GI_Grid *in, i64 bg, u32 *r0, u32 *c0, u32 *r1, u32 *c1) {
    u32 r, c, hit = 0;
    *r0 = in->h; *c0 = in->w; *r1 = 0; *c1 = 0;
    for (r = 0; r < in->h; r++) for (c = 0; c < in->w; c++) if (in->cell[r][c] != bg) {
        if (r < *r0) *r0 = r;
        if (c < *c0) *c0 = c;
        if (r > *r1) *r1 = r;
        if (c > *c1) *c1 = c;
        hit = 1;
    }
    return hit;
}
static int apply_crop(const GI_Grid *in, GI_Grid *out, i64 bg) {
    u32 r0, c0, r1, c1, r, c;
    if (!bbox(in, bg, &r0, &c0, &r1, &c1)) return 0;
    out->h = r1 - r0 + 1; out->w = c1 - c0 + 1;
    for (r = 0; r < out->h; r++) for (c = 0; c < out->w; c++) out->cell[r][c] = in->cell[r0 + r][c0 + c];
    return 1;
}
static int apply_scale(const GI_Grid *in, GI_Grid *out, u32 k) {
    u32 r, c;
    if (!k || in->h * k > GI_GRID_MAX || in->w * k > GI_GRID_MAX) return 0;
    out->h = in->h * k; out->w = in->w * k;
    for (r = 0; r < out->h; r++) for (c = 0; c < out->w; c++) out->cell[r][c] = in->cell[r / k][c / k];
    return 1;
}
static int apply_gravd(const GI_Grid *in, GI_Grid *out, i64 bg) {
    u32 r, c, wri; i64 hold[GI_GRID_MAX]; u32 n;
    out->h = in->h; out->w = in->w;
    for (c = 0; c < in->w; c++) {
        n = 0;
        for (r = 0; r < in->h; r++) if (in->cell[r][c] != bg) hold[n++] = in->cell[r][c];
        for (r = 0; r < in->h; r++) out->cell[r][c] = bg;
        wri = in->h;
        while (n) { --wri; out->cell[wri][c] = hold[--n]; }
    }
    return 1;
}
static int apply_gravl(const GI_Grid *in, GI_Grid *out, i64 bg) {
    u32 r, c, n; i64 hold[GI_GRID_MAX];
    out->h = in->h; out->w = in->w;
    for (r = 0; r < in->h; r++) {
        n = 0;
        for (c = 0; c < in->w; c++) if (in->cell[r][c] != bg) hold[n++] = in->cell[r][c];
        for (c = 0; c < in->w; c++) out->cell[r][c] = bg;
        for (c = 0; c < n; c++) out->cell[r][c] = hold[c];
    }
    return 1;
}

static int fit_same(const GI_Pair *tr, u32 n, int (*fn)(const GI_Grid *, GI_Grid *)) {
    u32 i; GI_Grid tmp;
    for (i = 0; i < n; i++) {
        if (!fn(&tr[i].in, &tmp) || !grid_eq(&tmp, &tr[i].out)) return 0;
    }
    return 1;
}
static int fit_trans(const GI_Pair *tr, u32 n, i64 *dr, i64 *dc, i64 *bg) {
    i64 r, c, b; u32 i, t; GI_Grid tmp;
    static const i64 bgs[3] = { 0, 1, 2 };
    for (t = 0; t < 3; t++) {
        b = bgs[t];
        for (r = -(i64)GI_GRID_MAX + 1; r < (i64)GI_GRID_MAX; r++) {
            for (c = -(i64)GI_GRID_MAX + 1; c < (i64)GI_GRID_MAX; c++) {
                if (!r && !c) continue;
                for (i = 0; i < n; i++) {
                    if (tr[i].in.h != tr[i].out.h || tr[i].in.w != tr[i].out.w) break;
                    if (!apply_trans(&tr[i].in, &tmp, r, c, b) || !grid_eq(&tmp, &tr[i].out)) break;
                }
                if (i == n) { *dr = r; *dc = c; *bg = b; return 1; }
            }
        }
    }
    return 0;
}
static int fit_recolor(const GI_Pair *tr, u32 n, GI_Hyp *hyp) {
    u32 i, r, c, k, hit;
    hyp->map_n = 0;
    for (i = 0; i < n; i++) {
        if (tr[i].in.h != tr[i].out.h || tr[i].in.w != tr[i].out.w) return 0;
        for (r = 0; r < tr[i].in.h; r++) for (c = 0; c < tr[i].in.w; c++) {
            hit = 0;
            for (k = 0; k < hyp->map_n; k++) if (hyp->map_from[k] == tr[i].in.cell[r][c]) {
                if (hyp->map_to[k] != tr[i].out.cell[r][c]) return 0;
                hit = 1; break;
            }
            if (!hit) {
                if (hyp->map_n >= GI_MAP) return 0;
                hyp->map_from[hyp->map_n] = tr[i].in.cell[r][c];
                hyp->map_to[hyp->map_n] = tr[i].out.cell[r][c];
                hyp->map_n++;
            }
        }
    }
    return hyp->map_n != 0;
}
static int fit_crop(const GI_Pair *tr, u32 n, i64 *bg) {
    i64 b; u32 t, i; GI_Grid tmp;
    static const i64 bgs[3] = { 0, 1, 2 };
    for (t = 0; t < 3; t++) {
        b = bgs[t];
        for (i = 0; i < n; i++) if (!apply_crop(&tr[i].in, &tmp, b) || !grid_eq(&tmp, &tr[i].out)) break;
        if (i == n) { *bg = b; return 1; }
    }
    return 0;
}
static int fit_scale(const GI_Pair *tr, u32 n, u32 *kout) {
    u32 k, i;
    for (k = 2; k <= 4; k++) {
        for (i = 0; i < n; i++) {
            GI_Grid tmp;
            if (tr[i].out.h != tr[i].in.h * k || tr[i].out.w != tr[i].in.w * k) break;
            if (!apply_scale(&tr[i].in, &tmp, k) || !grid_eq(&tmp, &tr[i].out)) break;
        }
        if (i == n) { *kout = k; return 1; }
    }
    return 0;
}
static int fit_grav(const GI_Pair *tr, u32 n, int left, i64 *bg) {
    i64 b; u32 t, i; GI_Grid tmp;
    static const i64 bgs[3] = { 0, 1, 2 };
    for (t = 0; t < 3; t++) {
        b = bgs[t];
        for (i = 0; i < n; i++) {
            if (left) { if (!apply_gravl(&tr[i].in, &tmp, b) || !grid_eq(&tmp, &tr[i].out)) break; }
            else { if (!apply_gravd(&tr[i].in, &tmp, b) || !grid_eq(&tmp, &tr[i].out)) break; }
        }
        if (i == n) { *bg = b; return 1; }
    }
    return 0;
}

static int add_grid_pred(GI_Grid *pred, u32 *kind, i64 *pp, u32 *n, const GI_Grid *g, u32 k, i64 a, i64 b, i64 c, i64 d) {
    u32 i;
    for (i = 0; i < *n; i++) if (grid_eq(&pred[i], g)) return 1;
    if (*n >= IND_MAX) return 0;
    grid_copy(&pred[*n], g);
    kind[*n] = k;
    pp[(*n) * 4 + 0] = a;
    pp[(*n) * 4 + 1] = b;
    pp[(*n) * 4 + 2] = c;
    pp[(*n) * 4 + 3] = d;
    (*n)++;
    return 1;
}

int gv3_induce_grid(const GI_Pair *train, u32 ntrain, const GI_Grid *test, GI_Grid *pred, GI_Hyp *hyp) {
    GI_Grid cand[IND_MAX], tmp;
    u32 kind[IND_MAX], np = 0, i, k;
    i64 pp[IND_MAX * 4], dr, dc, bg;
    GI_Hyp local, mapsave;
    u32 have_map = 0;
    hyp_clear(hyp);
    hyp_clear(&local);
    hyp_clear(&mapsave);
    if (!train || !test || !pred || !ntrain || ntrain > GI_TRAIN_MAX || !grid_ok(test)) return GI_INVALID;
    for (i = 0; i < ntrain; i++) if (!grid_ok(&train[i].in) || !grid_ok(&train[i].out)) return GI_INVALID;

    if (fit_same(train, ntrain, apply_id) && apply_id(test, &tmp))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_ID, 0, 0, 0, 0);
    if (fit_same(train, ntrain, apply_reflh) && apply_reflh(test, &tmp))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_REFLH, 0, 0, 0, 0);
    if (fit_same(train, ntrain, apply_reflv) && apply_reflv(test, &tmp))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_REFLV, 0, 0, 0, 0);
    if (fit_same(train, ntrain, apply_rot180) && apply_rot180(test, &tmp))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_ROT180, 0, 0, 0, 0);
    if (fit_same(train, ntrain, apply_rot90) && apply_rot90(test, &tmp))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_ROT90, 0, 0, 0, 0);
    if (fit_same(train, ntrain, apply_rot270) && apply_rot270(test, &tmp))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_ROT270, 0, 0, 0, 0);
    if (fit_same(train, ntrain, apply_transpose) && apply_transpose(test, &tmp))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_TRANSPOSE, 0, 0, 0, 0);
    if (fit_trans(train, ntrain, &dr, &dc, &bg) && apply_trans(test, &tmp, dr, dc, bg))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_TRANS, dr, dc, bg, 0);
    if (fit_recolor(train, ntrain, &local) && apply_recolor(&local, test, &tmp)) {
        mapsave = local;
        have_map = 1;
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_RECOLOR, (i64)local.map_n, 0, 0, 0);
    }
    if (fit_crop(train, ntrain, &bg) && apply_crop(test, &tmp, bg))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_CROP, bg, 0, 0, 0);
    if (fit_scale(train, ntrain, &k) && apply_scale(test, &tmp, k))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_SCALE, (i64)k, 0, 0, 0);
    if (fit_grav(train, ntrain, 0, &bg) && apply_gravd(test, &tmp, bg))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_GRAVD, bg, 0, 0, 0);
    if (fit_grav(train, ntrain, 1, &bg) && apply_gravl(test, &tmp, bg))
        add_grid_pred(cand, kind, pp, &np, &tmp, GI_K_GRID_GRAVL, bg, 0, 0, 0);

    if (hyp) {
        hyp->pred_count = np;
        hyp->train_fit = ntrain;
        if (np) {
            hyp->kind = kind[0];
            hyp->p[0] = pp[0]; hyp->p[1] = pp[1]; hyp->p[2] = pp[2]; hyp->p[3] = pp[3];
            hyp_name(hyp, kind_name(kind[0]));
            if (kind[0] == GI_K_GRID_RECOLOR && have_map) {
                hyp->map_n = mapsave.map_n;
                for (i = 0; i < mapsave.map_n; i++) {
                    hyp->map_from[i] = mapsave.map_from[i];
                    hyp->map_to[i] = mapsave.map_to[i];
                }
            }
        }
    }
    if (!np) return GI_UNKNOWN;
    if (np > 1) {
        if (hyp) { hyp->kind = GI_K_NONE; hyp_name(hyp, "abstain"); }
        return GI_ABSTAIN;
    }
    grid_copy(pred, &cand[0]);
    return GI_OK;
}

int gv3_induce_hyp_apply_seq(const GI_Hyp *hyp, const i64 *seq, u32 n, i64 *next) {
    i64 v, a, b;
    if (!hyp || !seq || !next || n < 1) return GI_INVALID;
    if (hyp->kind == GI_K_CONST) { *next = seq[n - 1]; return GI_OK; }
    if (hyp->kind == GI_K_ARITH) return add_i64(seq[n - 1], hyp->p[0], next) ? GI_OK : GI_INVALID;
    if (hyp->kind == GI_K_GEOM) return mul_i64(seq[n - 1], hyp->p[0], next) ? GI_OK : GI_INVALID;
    if (hyp->kind == GI_K_FIB) {
        if (n < 2) return GI_INVALID;
        return add_i64(seq[n - 1], seq[n - 2], next) ? GI_OK : GI_INVALID;
    }
    if (hyp->kind == GI_K_QUAD) {
        if (n < 2 || !sub_i64(seq[n - 1], seq[n - 2], &a) || !add_i64(a, hyp->p[0], &b)) return GI_INVALID;
        return add_i64(seq[n - 1], b, next) ? GI_OK : GI_INVALID;
    }
    if (hyp->kind == GI_K_PERIOD || hyp->kind == GI_K_LAG) {
        u32 k = (u32)hyp->p[0];
        if (!k || k > n) return GI_INVALID;
        *next = seq[n - k];
        return GI_OK;
    }
    if (hyp->kind == GI_K_INTERLEAVE) {
        if (n < 2) return GI_INVALID;
        if ((n & 1u) == 0) return add_i64(seq[n - 2], hyp->p[0], next) ? GI_OK : GI_INVALID;
        return add_i64(seq[n - 2], hyp->p[1], next) ? GI_OK : GI_INVALID;
    }
    if (hyp->kind == GI_K_ALTSTEP) {
        if ((n & 1u) == 1) return add_i64(seq[n - 1], hyp->p[0], next) ? GI_OK : GI_INVALID;
        return add_i64(seq[n - 1], hyp->p[1], next) ? GI_OK : GI_INVALID;
    }
    if (hyp->kind == GI_K_MULA) {
        if (!mul_i64(hyp->p[0], seq[n - 1], &v) || !add_i64(v, hyp->p[1], next)) return GI_INVALID;
        return GI_OK;
    }
    if (hyp->kind == GI_K_RECUR) {
        if (n < 2) return GI_INVALID;
        if (!mul_i64(hyp->p[0], seq[n - 1], &a) || !mul_i64(hyp->p[1], seq[n - 2], &b) || !add_i64(a, b, next)) return GI_INVALID;
        return GI_OK;
    }
    if (hyp->kind == GI_K_CUBIC || hyp->kind == GI_K_POLY) {
        GI_Hyp tmp;
        return gv3_induce_seq(seq, n, next, &tmp);
    }
    return GI_UNKNOWN;
}

int gv3_induce_hyp_apply_grid(const GI_Hyp *hyp, const GI_Grid *in, GI_Grid *out) {
    u32 k;
    if (!hyp || !grid_ok(in) || !out) return GI_INVALID;
    if (hyp->kind == GI_K_GRID_ID) return apply_id(in, out) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_REFLH) return apply_reflh(in, out) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_REFLV) return apply_reflv(in, out) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_ROT180) return apply_rot180(in, out) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_ROT90) return apply_rot90(in, out) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_ROT270) return apply_rot270(in, out) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_TRANSPOSE) return apply_transpose(in, out) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_TRANS) return apply_trans(in, out, hyp->p[0], hyp->p[1], hyp->p[2]) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_RECOLOR) return apply_recolor(hyp, in, out) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_CROP) return apply_crop(in, out, hyp->p[0]) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_SCALE) { k = (u32)hyp->p[0]; return apply_scale(in, out, k) ? GI_OK : GI_UNKNOWN; }
    if (hyp->kind == GI_K_GRID_GRAVD) return apply_gravd(in, out, hyp->p[0]) ? GI_OK : GI_UNKNOWN;
    if (hyp->kind == GI_K_GRID_GRAVL) return apply_gravl(in, out, hyp->p[0]) ? GI_OK : GI_UNKNOWN;
    return GI_UNKNOWN;
}
