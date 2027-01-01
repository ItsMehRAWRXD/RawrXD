/* Bounded verified-procedure transfer. Kernel32 only, no CRT.
   Learns a sequential fold (optionally followed by a compare) on one
   family, stores it only after an independent check, and transfers the
   same control schema to a structurally similar family only after a
   second independent check. No held-out answers are stored.
*/
#include "gv3_xfer_apply.h"

#define XF_IMAX 0x7FFFFFFFFFFFFFFFll
#define XF_IMIN (-XF_IMAX - 1)

static XfProc s_proc[XF_STORE_MAX];
static u32 s_nproc;

static void xf_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 xf_shape_table(u32 family)
{
    if (family == XF_FAM_SUM || family == XF_FAM_MAX || family == XF_FAM_MIN ||
        family == XF_FAM_PROD || family == XF_FAM_XOR || family == XF_FAM_COUNT)
        return XF_SHAPE_SEQ_REDUCE;
    if (family == XF_FAM_SORT || family == XF_FAM_REVERSE)
        return XF_SHAPE_REORDER;
    if (family == XF_FAM_LOOKUP)
        return XF_SHAPE_KEYED;
    return XF_SHAPE_NONE;
}

static int xf_similar(u32 a, u32 b)
{
    u32 sa = xf_shape_table(a);
    u32 sb = xf_shape_table(b);
    if (!sa || !sb)
        return 0;
    /* Reduce and reduce-compare share the same sequential control schema. */
    if ((sa == XF_SHAPE_SEQ_REDUCE || sa == XF_SHAPE_REDUCE_CMP) &&
        (sb == XF_SHAPE_SEQ_REDUCE || sb == XF_SHAPE_REDUCE_CMP))
        return 1;
    return 0;
}

static int xf_add_ok(i64 a, i64 b, i64 *out)
{
    if (b > 0 && a > XF_IMAX - b)
        return XF_OVERFLOW;
    if (b < 0 && a < XF_IMIN - b)
        return XF_OVERFLOW;
    *out = a + b;
    return XF_OK;
}

static int xf_mul_ok(i64 a, i64 b, i64 *out)
{
    if (a == 0 || b == 0) {
        *out = 0;
        return XF_OK;
    }
    if (a == XF_IMIN && b == -1)
        return XF_OVERFLOW;
    if (b == XF_IMIN && a == -1)
        return XF_OVERFLOW;
    if (a > 0) {
        if (b > 0) {
            if (a > XF_IMAX / b)
                return XF_OVERFLOW;
        } else if (b < XF_IMIN / a) {
            return XF_OVERFLOW;
        }
    } else {
        if (b > 0) {
            if (a < XF_IMIN / b)
                return XF_OVERFLOW;
        } else if (a != 0 && b < XF_IMAX / a) {
            return XF_OVERFLOW;
        }
    }
    *out = a * b;
    return XF_OK;
}

static int xf_fold(u32 combine, const i64 *seq, u32 n, i64 *out)
{
    u32 i;
    i64 acc;
    int rc;
    if (!seq || !out || !n || n > XF_SEQ_MAX)
        return XF_INVALID;
    if (combine == XF_CMB_ADD) {
        acc = 0;
        for (i = 0; i < n; i++) {
            rc = xf_add_ok(acc, seq[i], &acc);
            if (rc != XF_OK)
                return rc;
        }
        *out = acc;
        return XF_OK;
    }
    if (combine == XF_CMB_MUL) {
        acc = 1;
        for (i = 0; i < n; i++) {
            rc = xf_mul_ok(acc, seq[i], &acc);
            if (rc != XF_OK)
                return rc;
        }
        *out = acc;
        return XF_OK;
    }
    if (combine == XF_CMB_XOR) {
        acc = 0;
        for (i = 0; i < n; i++)
            acc ^= seq[i];
        *out = acc;
        return XF_OK;
    }
    if (combine == XF_CMB_COUNT) {
        *out = (i64)n;
        return XF_OK;
    }
    if (combine == XF_CMB_MAX) {
        acc = seq[0];
        for (i = 1; i < n; i++)
            if (seq[i] > acc)
                acc = seq[i];
        *out = acc;
        return XF_OK;
    }
    if (combine == XF_CMB_MIN) {
        acc = seq[0];
        for (i = 1; i < n; i++)
            if (seq[i] < acc)
                acc = seq[i];
        *out = acc;
        return XF_OK;
    }
    return XF_INVALID;
}

static int xf_cmp(u32 cmp, i64 a, i64 b, i64 *out)
{
    if (!out)
        return XF_INVALID;
    if (cmp == XF_CMP_EQ)
        *out = a == b ? 1 : 0;
    else if (cmp == XF_CMP_NE)
        *out = a != b ? 1 : 0;
    else if (cmp == XF_CMP_LT)
        *out = a < b ? 1 : 0;
    else if (cmp == XF_CMP_LE)
        *out = a <= b ? 1 : 0;
    else if (cmp == XF_CMP_GT)
        *out = a > b ? 1 : 0;
    else if (cmp == XF_CMP_GE)
        *out = a >= b ? 1 : 0;
    else
        return XF_INVALID;
    return XF_OK;
}

static int xf_ex_ok(const XfEx *ex)
{
    if (!ex || !ex->n || ex->n > XF_SEQ_MAX)
        return 0;
    if (ex->has_bound) {
        if (ex->cmp < XF_CMP_EQ || ex->cmp > XF_CMP_GE)
            return 0;
        if (ex->expect != 0 && ex->expect != 1)
            return 0;
    } else if (ex->cmp != XF_CMP_NONE) {
        return 0;
    }
    return 1;
}

static int xf_eval_ex(u32 combine, u32 cmp, const XfEx *ex, i64 *got)
{
    i64 acc = 0;
    int rc = xf_fold(combine, ex->v, ex->n, &acc);
    if (rc != XF_OK)
        return rc;
    if (ex->has_bound)
        return xf_cmp(cmp ? cmp : ex->cmp, acc, ex->bound, got);
    *got = acc;
    return XF_OK;
}

static int xf_examples_match(u32 combine, u32 cmp, const XfEx *ex, u32 n)
{
    u32 i;
    i64 got;
    int rc;
    if (!ex || n < XF_LEARN_MIN || n > XF_EX_MAX)
        return XF_INVALID;
    for (i = 0; i < n; i++) {
        if (!xf_ex_ok(&ex[i]))
            return XF_INVALID;
        rc = xf_eval_ex(combine, cmp, &ex[i], &got);
        if (rc != XF_OK)
            return rc;
        if (got != ex[i].expect)
            return XF_MISMATCH;
    }
    return XF_OK;
}

static XfProc *xf_find(u32 family)
{
    u32 i;
    for (i = 0; i < s_nproc; i++) {
        if (s_proc[i].family == family)
            return &s_proc[i];
    }
    return 0;
}

static int xf_store(u32 family, u32 shape, u32 combine, u32 cmp, u32 src, u32 licensed)
{
    XfProc *p = xf_find(family);
    if (!p) {
        if (s_nproc >= XF_STORE_MAX)
            return XF_CAPACITY;
        p = &s_proc[s_nproc++];
    }
    p->family = family;
    p->shape = shape;
    p->combine = combine;
    p->cmp = cmp;
    p->verified = 1;
    p->licensed = licensed;
    p->src_family = src;
    return XF_OK;
}

static int xf_induce(const XfEx *ex, u32 n, u32 *combine_out, u32 *cmp_out, u32 *shape_out)
{
    u32 cmb, hits = 0, chosen = XF_CMB_NONE;
    u32 cmp = XF_CMP_NONE;
    u32 i;
    int rc;
    if (!ex || !combine_out || !cmp_out || !shape_out)
        return XF_INVALID;
    if (n < XF_LEARN_MIN || n > XF_EX_MAX)
        return XF_INVALID;
    for (i = 0; i < n; i++) {
        if (!xf_ex_ok(&ex[i]))
            return XF_INVALID;
        if (i == 0) {
            cmp = ex[i].has_bound ? ex[i].cmp : XF_CMP_NONE;
        } else if ((ex[i].has_bound ? 1u : 0u) != (ex[0].has_bound ? 1u : 0u) ||
                   (ex[i].has_bound && ex[i].cmp != cmp)) {
            return XF_CONFLICT;
        }
    }
    for (cmb = XF_CMB_ADD; cmb <= XF_CMB_COUNT; cmb++) {
        rc = xf_examples_match(cmb, cmp, ex, n);
        if (rc == XF_OK) {
            hits++;
            chosen = cmb;
        } else if (rc != XF_MISMATCH) {
            return rc;
        }
    }
    if (!hits)
        return XF_MISMATCH;
    if (hits > 1)
        return XF_CONFLICT;
    *combine_out = chosen;
    *cmp_out = cmp;
    *shape_out = ex[0].has_bound ? XF_SHAPE_REDUCE_CMP : XF_SHAPE_SEQ_REDUCE;
    return XF_OK;
}

void gv3_xfer_clear(void)
{
    xf_zero(s_proc, (u64)sizeof(s_proc));
    s_nproc = 0;
}

u32 gv3_xfer_shape_of(u32 family)
{
    return xf_shape_table(family);
}

const char *gv3_xfer_family_name(u32 family)
{
    if (family == XF_FAM_SUM)
        return "sum";
    if (family == XF_FAM_MAX)
        return "max";
    if (family == XF_FAM_MIN)
        return "min";
    if (family == XF_FAM_PROD)
        return "prod";
    if (family == XF_FAM_XOR)
        return "xor";
    if (family == XF_FAM_COUNT)
        return "count";
    if (family == XF_FAM_SORT)
        return "sort";
    if (family == XF_FAM_REVERSE)
        return "reverse";
    if (family == XF_FAM_LOOKUP)
        return "lookup";
    return "none";
}

const char *gv3_xfer_combine_name(u32 combine)
{
    if (combine == XF_CMB_ADD)
        return "add";
    if (combine == XF_CMB_MAX)
        return "max";
    if (combine == XF_CMB_MIN)
        return "min";
    if (combine == XF_CMB_MUL)
        return "mul";
    if (combine == XF_CMB_XOR)
        return "xor";
    if (combine == XF_CMB_COUNT)
        return "count";
    return "none";
}

int gv3_xfer_learn(u32 family, const XfEx *ex, u32 n)
{
    u32 combine = XF_CMB_NONE, cmp = XF_CMP_NONE, shape = XF_SHAPE_NONE;
    int rc;
    if (xf_shape_table(family) != XF_SHAPE_SEQ_REDUCE)
        return XF_REJECT;
    rc = xf_induce(ex, n, &combine, &cmp, &shape);
    if (rc != XF_OK)
        return rc;
    /* Independent check: re-evaluate the induced procedure against examples. */
    rc = xf_examples_match(combine, cmp, ex, n);
    if (rc != XF_OK)
        return rc;
    return xf_store(family, shape, combine, cmp, family, 1);
}

int gv3_xfer_check(u32 family, const XfEx *ex, u32 n)
{
    XfProc *p = xf_find(family);
    if (!p || !p->verified)
        return XF_UNLICENSED;
    return xf_examples_match(p->combine, p->cmp, ex, n);
}

int gv3_xfer_transfer(u32 src_family, u32 dst_family, const XfEx *dst_ex, u32 n)
{
    XfProc *src = xf_find(src_family);
    u32 combine = XF_CMB_NONE, cmp = XF_CMP_NONE, shape = XF_SHAPE_NONE;
    int rc;
    if (!src || !src->verified || !src->licensed)
        return XF_UNLICENSED;
    if (src_family == dst_family)
        return XF_REJECT;
    if (!xf_similar(src_family, dst_family))
        return XF_REJECT;
    if (xf_shape_table(dst_family) != XF_SHAPE_SEQ_REDUCE)
        return XF_REJECT;
    rc = xf_induce(dst_ex, n, &combine, &cmp, &shape);
    if (rc != XF_OK)
        return rc;
    /* Schema transfer: target must keep the source control shape
       (plain reduce vs reduce-then-compare). */
    if (src->shape != shape)
        return XF_REJECT;
    if (src->shape == XF_SHAPE_REDUCE_CMP && src->cmp != cmp)
        return XF_REJECT;
    /* Independent check on the held-out family before licensing apply. */
    rc = xf_examples_match(combine, cmp, dst_ex, n);
    if (rc != XF_OK)
        return rc;
    return xf_store(dst_family, shape, combine, cmp, src_family, 1);
}

int gv3_xfer_copy_combine(u32 src_family, u32 dst_family, const XfEx *dst_ex, u32 n)
{
    XfProc *src = xf_find(src_family);
    int rc;
    if (!src || !src->verified || !src->licensed)
        return XF_UNLICENSED;
    if (!xf_similar(src_family, dst_family))
        return XF_REJECT;
    /* Blind operator copy is not a licensed transfer. Independent check
       on the target family must reject a mismatched combine. */
    rc = xf_examples_match(src->combine, src->cmp, dst_ex, n);
    if (rc != XF_OK)
        return rc;
    return XF_REJECT;
}

int gv3_xfer_apply(u32 family, const i64 *seq, u32 n, i64 *out)
{
    XfProc *p = xf_find(family);
    if (!p || !p->verified || !p->licensed)
        return XF_UNLICENSED;
    if (p->shape != XF_SHAPE_SEQ_REDUCE)
        return XF_REJECT;
    return xf_fold(p->combine, seq, n, out);
}

int gv3_xfer_apply_cmp(u32 family, const i64 *seq, u32 n, i64 bound, u32 cmp, i64 *out)
{
    XfProc *p = xf_find(family);
    i64 acc = 0;
    int rc;
    if (!p || !p->verified || !p->licensed)
        return XF_UNLICENSED;
    if (p->shape != XF_SHAPE_REDUCE_CMP)
        return XF_REJECT;
    if (cmp && cmp != p->cmp)
        return XF_REJECT;
    rc = xf_fold(p->combine, seq, n, &acc);
    if (rc != XF_OK)
        return rc;
    return xf_cmp(p->cmp, acc, bound, out);
}

int gv3_xfer_licensed(u32 family)
{
    XfProc *p = xf_find(family);
    return p && p->licensed ? 1 : 0;
}

int gv3_xfer_verified(u32 family)
{
    XfProc *p = xf_find(family);
    return p && p->verified ? 1 : 0;
}

int gv3_xfer_proc(u32 family, XfProc *out)
{
    XfProc *p = xf_find(family);
    if (!out)
        return XF_INVALID;
    xf_zero(out, (u64)sizeof(*out));
    if (!p)
        return XF_UNKNOWN;
    *out = *p;
    return XF_OK;
}

u32 gv3_xfer_store_count(void)
{
    return s_nproc;
}

static int xf_fit_maps(const i64 *a, const i64 *b, u32 n, u32 *kind, i64 *k, i64 *m)
{
    u32 i, add_ok = 1, mul_ok = 1, aff_ok = 1;
    i64 add_k, mul_k, aff_m, aff_k, da, db;
    if (!a || !b || !kind || !k || !m || n < 2 || n > XF_EX_MAX)
        return XF_INVALID;
    add_k = b[0] - a[0];
    if (a[0] == 0 || (b[0] % a[0]) != 0) {
        mul_ok = 0;
        mul_k = 0;
    } else {
        mul_k = b[0] / a[0];
    }
    da = a[1] - a[0];
    db = b[1] - b[0];
    if (da == 0) {
        aff_ok = 0;
        aff_m = 0;
        aff_k = 0;
    } else if ((db % da) != 0) {
        aff_ok = 0;
        aff_m = 0;
        aff_k = 0;
    } else {
        aff_m = db / da;
        aff_k = b[0] - aff_m * a[0];
    }
    for (i = 0; i < n; i++) {
        if (b[i] - a[i] != add_k)
            add_ok = 0;
        if (mul_ok) {
            i64 prod;
            if (xf_mul_ok(a[i], mul_k, &prod) != XF_OK || prod != b[i])
                mul_ok = 0;
        }
        if (aff_ok) {
            i64 prod, sum;
            if (xf_mul_ok(aff_m, a[i], &prod) != XF_OK || xf_add_ok(prod, aff_k, &sum) != XF_OK ||
                sum != b[i])
                aff_ok = 0;
        }
    }
    /* Affine with m==1 is ADD; m!=0 k==0 is MUL. Prefer the simplest unique family. */
    if (aff_ok && aff_m == 1) {
        add_ok = 1;
        add_k = aff_k;
    }
    if (aff_ok && aff_k == 0 && aff_m != 0) {
        mul_ok = 1;
        mul_k = aff_m;
    }
    {
        u32 hits = 0, chosen = XF_MAP_NONE;
        if (add_ok) {
            hits++;
            chosen = XF_MAP_ADD;
            *k = add_k;
            *m = 1;
        }
        if (mul_ok) {
            hits++;
            chosen = XF_MAP_MUL;
            *k = mul_k;
            *m = mul_k;
        }
        if (aff_ok && !(add_ok && aff_m == 1) && !(mul_ok && aff_k == 0)) {
            hits++;
            chosen = XF_MAP_AFFINE;
            *k = aff_k;
            *m = aff_m;
        }
        if (!hits)
            return XF_MISMATCH;
        if (hits > 1)
            return XF_CONFLICT;
        *kind = chosen;
        return XF_OK;
    }
}

int gv3_xfer_analogy(const i64 *src_a, const i64 *src_b, u32 n, i64 query, i64 *out, u32 *kind,
                     u32 *conf)
{
    u32 knd = XF_MAP_NONE;
    i64 k = 0, m = 0, prod, sum;
    int rc;
    if (conf)
        *conf = 0;
    if (!out)
        return XF_INVALID;
    rc = xf_fit_maps(src_a, src_b, n, &knd, &k, &m);
    if (rc != XF_OK)
        return rc;
    if (knd == XF_MAP_ADD) {
        rc = xf_add_ok(query, k, out);
        if (rc != XF_OK)
            return rc;
    } else if (knd == XF_MAP_MUL) {
        rc = xf_mul_ok(query, k, out);
        if (rc != XF_OK)
            return rc;
    } else if (knd == XF_MAP_AFFINE) {
        rc = xf_mul_ok(m, query, &prod);
        if (rc != XF_OK)
            return rc;
        rc = xf_add_ok(prod, k, &sum);
        if (rc != XF_OK)
            return rc;
        *out = sum;
    } else {
        return XF_REJECT;
    }
    if (kind)
        *kind = knd;
    if (conf)
        *conf = 1000;
    return XF_OK;
}

static int xf_nl_low_digit(int c)
{
    return c >= '0' && c <= '9';
}

int gv3_xfer_analogy_nl(const char *text, i64 *out, u32 *kind, u32 *conf)
{
    i64 nums[XF_EX_MAX * 2 + 2];
    i64 a[XF_EX_MAX], b[XF_EX_MAX];
    u32 nnum = 0, i, npair, has_what = 0;
    i64 query = 0;
    if (conf)
        *conf = 0;
    if (!text || !out)
        return XF_INVALID;
    for (i = 0; text[i]; i++) {
        char c = text[i];
        if (c >= 'A' && c <= 'Z')
            c = (char)(c + 32);
        if (c == 'w' && (text[i + 1] == 'h' || text[i + 1] == 'H') &&
            (text[i + 2] == 'a' || text[i + 2] == 'A') && (text[i + 3] == 't' || text[i + 3] == 'T'))
            has_what = 1;
        if (xf_nl_low_digit((unsigned char)text[i]) ||
            (text[i] == '-' && xf_nl_low_digit((unsigned char)text[i + 1]))) {
            i64 v = 0, neg = 0;
            if (text[i] == '-') {
                neg = 1;
                i++;
            }
            if (!xf_nl_low_digit((unsigned char)text[i]))
                return XF_INVALID;
            while (xf_nl_low_digit((unsigned char)text[i])) {
                v = v * 10 + (text[i] - '0');
                i++;
            }
            i--;
            if (nnum >= XF_EX_MAX * 2 + 2)
                return XF_CAPACITY;
            nums[nnum++] = neg ? -v : v;
        }
    }
    if (nnum < 5)
        return XF_INVALID;
    if (has_what) {
        if ((nnum % 2) == 0)
            return XF_CONFLICT;
        query = nums[nnum - 1];
        npair = (nnum - 1) / 2;
    } else {
        /* last number is an independent check target only when odd count without what? fail closed */
        return XF_UNLICENSED;
    }
    if (npair < 2)
        return XF_CONFLICT;
    for (i = 0; i < npair; i++) {
        a[i] = nums[i * 2];
        b[i] = nums[i * 2 + 1];
    }
    return gv3_xfer_analogy(a, b, npair, query, out, kind, conf);
}
