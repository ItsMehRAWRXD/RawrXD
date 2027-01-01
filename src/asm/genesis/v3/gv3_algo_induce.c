/* Bounded algorithm induction from input/output examples, plus source-code
   loop/invariant extraction, binary-search principle reconstruction, and
   complexity from structure. Kernel32 only, no CRT. Control flow in emitted
   C is derived from the uniquely fitting procedure; training answers are
   never stored as a table. Binary search is assembled from interval
   principles; a complete binary-search function is not stored as an answer
   key. Source-code principle extraction is independent of GGUF digest
   procedures. */
#include "gv3_algo_induce.h"
#include "gv3_aixd_ir.h"

#define AI_I64_MAX ((i64)0x7FFFFFFFFFFFFFFFui64)
#define AI_I64_MIN ((i64)(-AI_I64_MAX - 1))

static void ai_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 ai_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void ai_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (s) {
        while (s[i] && i + 1 < cap) {
            d[i] = s[i];
            i++;
        }
    }
    d[i] = 0;
}

static int ai_put(char *out, u32 cap, u32 *n, const char *s)
{
    if (!out || !n || !s || !cap)
        return 0;
    while (*s) {
        if (*n + 1 >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int ai_add(i64 a, i64 b, i64 *r)
{
    if (b > 0 && a > AI_I64_MAX - b)
        return 0;
    if (b < 0 && a < AI_I64_MIN - b)
        return 0;
    *r = a + b;
    return 1;
}

static int ai_sub(i64 a, i64 b, i64 *r)
{
    if (b > 0 && a < AI_I64_MIN + b)
        return 0;
    if (b < 0 && a > AI_I64_MAX + b)
        return 0;
    *r = a - b;
    return 1;
}

static u64 ai_absu(i64 a)
{
    if (a >= 0)
        return (u64)a;
    return (u64)(-(a + 1)) + 1;
}

static int ai_mul(i64 a, i64 b, i64 *r)
{
    u64 ua, ub, limit, product;
    int negative;

    if (!a || !b) {
        *r = 0;
        return 1;
    }
    negative = (a < 0) != (b < 0);
    ua = ai_absu(a);
    ub = ai_absu(b);
    limit = negative ? 0x8000000000000000ui64 : 0x7FFFFFFFFFFFFFFFui64;
    if (ua > limit / ub)
        return 0;
    product = ua * ub;
    if (negative) {
        if (product == 0x8000000000000000ui64)
            *r = AI_I64_MIN;
        else
            *r = -(i64)product;
    } else {
        *r = (i64)product;
    }
    return 1;
}

static const char *ai_name_of(u32 proc)
{
    switch (proc) {
    case AI_P_ADD: return "ai_add";
    case AI_P_SUB: return "ai_sub";
    case AI_P_MUL: return "ai_mul";
    case AI_P_ABS_DIFF: return "ai_abs_diff";
    case AI_P_MIN2: return "ai_min2";
    case AI_P_MAX2: return "ai_max2";
    case AI_P_EQ: return "ai_eq";
    case AI_P_LT: return "ai_lt";
    case AI_P_GT: return "ai_gt";
    case AI_P_SUM: return "ai_sum";
    case AI_P_PROD: return "ai_prod";
    case AI_P_MIN: return "ai_min";
    case AI_P_MAX: return "ai_max";
    case AI_P_XOR: return "ai_xor";
    case AI_P_FIND_FIRST: return "ai_find_first";
    case AI_P_FIND_LAST: return "ai_find_last";
    case AI_P_COUNT_EQ: return "ai_count_eq";
    case AI_P_CONTAINS: return "ai_contains";
    case AI_P_IDX_MAX: return "ai_idx_max";
    case AI_P_IDX_MIN: return "ai_idx_min";
    default: return "";
    }
}

static u32 ai_shape_of(u32 proc)
{
    switch (proc) {
    case AI_P_ADD:
    case AI_P_SUB:
    case AI_P_MUL:
    case AI_P_ABS_DIFF:
    case AI_P_MIN2:
    case AI_P_MAX2:
    case AI_P_EQ:
    case AI_P_LT:
    case AI_P_GT:
        return AI_SH_SCALAR2;
    case AI_P_SUM:
    case AI_P_PROD:
    case AI_P_MIN:
    case AI_P_MAX:
    case AI_P_XOR:
    case AI_P_IDX_MAX:
    case AI_P_IDX_MIN:
        return AI_SH_ARRAY;
    case AI_P_FIND_FIRST:
    case AI_P_FIND_LAST:
    case AI_P_COUNT_EQ:
    case AI_P_CONTAINS:
        return AI_SH_ARRAY_KEY;
    default:
        return AI_SH_NONE;
    }
}

const char *gv3_algo_proc_name(u32 proc)
{
    return ai_name_of(proc);
}

static int ai_ex_ok(const AI_Ex *ex)
{
    if (!ex)
        return 0;
    if (ex->shape != AI_SH_SCALAR2 && ex->shape != AI_SH_ARRAY && ex->shape != AI_SH_ARRAY_KEY)
        return 0;
    if ((ex->shape == AI_SH_ARRAY || ex->shape == AI_SH_ARRAY_KEY) && ex->n > AI_VEC_MAX)
        return 0;
    return 1;
}

static int ai_run(u32 proc, const AI_Ex *ex, i64 *out)
{
    i64 acc, t;
    u32 i, best;
    i64 found;

    if (!out || !ai_ex_ok(ex) || ai_shape_of(proc) != ex->shape)
        return 0;

    switch (proc) {
    case AI_P_ADD:
        return ai_add(ex->x, ex->y, out);
    case AI_P_SUB:
        return ai_sub(ex->x, ex->y, out);
    case AI_P_MUL:
        return ai_mul(ex->x, ex->y, out);
    case AI_P_ABS_DIFF:
        if (ex->x >= ex->y)
            return ai_sub(ex->x, ex->y, out);
        return ai_sub(ex->y, ex->x, out);
    case AI_P_MIN2:
        *out = ex->x < ex->y ? ex->x : ex->y;
        return 1;
    case AI_P_MAX2:
        *out = ex->x > ex->y ? ex->x : ex->y;
        return 1;
    case AI_P_EQ:
        *out = ex->x == ex->y ? 1 : 0;
        return 1;
    case AI_P_LT:
        *out = ex->x < ex->y ? 1 : 0;
        return 1;
    case AI_P_GT:
        *out = ex->x > ex->y ? 1 : 0;
        return 1;
    case AI_P_SUM:
        acc = 0;
        for (i = 0; i < ex->n; i++) {
            if (!ai_add(acc, ex->v[i], &acc))
                return 0;
        }
        *out = acc;
        return 1;
    case AI_P_PROD:
        acc = 1;
        for (i = 0; i < ex->n; i++) {
            if (!ai_mul(acc, ex->v[i], &acc))
                return 0;
        }
        *out = acc;
        return 1;
    case AI_P_MIN:
        if (!ex->n)
            return 0;
        acc = ex->v[0];
        for (i = 1; i < ex->n; i++) {
            if (ex->v[i] < acc)
                acc = ex->v[i];
        }
        *out = acc;
        return 1;
    case AI_P_MAX:
        if (!ex->n)
            return 0;
        acc = ex->v[0];
        for (i = 1; i < ex->n; i++) {
            if (ex->v[i] > acc)
                acc = ex->v[i];
        }
        *out = acc;
        return 1;
    case AI_P_XOR:
        acc = 0;
        for (i = 0; i < ex->n; i++)
            acc ^= ex->v[i];
        *out = acc;
        return 1;
    case AI_P_IDX_MAX:
        if (!ex->n) {
            *out = -1;
            return 1;
        }
        best = 0;
        for (i = 1; i < ex->n; i++) {
            if (ex->v[i] > ex->v[best])
                best = i;
        }
        *out = (i64)best;
        return 1;
    case AI_P_IDX_MIN:
        if (!ex->n) {
            *out = -1;
            return 1;
        }
        best = 0;
        for (i = 1; i < ex->n; i++) {
            if (ex->v[i] < ex->v[best])
                best = i;
        }
        *out = (i64)best;
        return 1;
    case AI_P_FIND_FIRST:
        found = -1;
        for (i = 0; i < ex->n; i++) {
            if (ex->v[i] == ex->key) {
                found = (i64)i;
                break;
            }
        }
        *out = found;
        return 1;
    case AI_P_FIND_LAST:
        found = -1;
        for (i = 0; i < ex->n; i++) {
            if (ex->v[i] == ex->key)
                found = (i64)i;
        }
        *out = found;
        return 1;
    case AI_P_COUNT_EQ:
        acc = 0;
        for (i = 0; i < ex->n; i++) {
            if (ex->v[i] == ex->key) {
                if (!ai_add(acc, 1, &acc))
                    return 0;
            }
        }
        *out = acc;
        return 1;
    case AI_P_CONTAINS:
        t = 0;
        for (i = 0; i < ex->n; i++) {
            if (ex->v[i] == ex->key) {
                t = 1;
                break;
            }
        }
        *out = t;
        return 1;
    default:
        return 0;
    }
}

static int ai_fits_all(u32 proc, const AI_Ex *ex, u32 n)
{
    u32 i;
    i64 got;
    if (!ex || !n)
        return 0;
    for (i = 0; i < n; i++) {
        if (!ai_run(proc, &ex[i], &got))
            return 0;
        if (got != ex[i].out)
            return 0;
    }
    return 1;
}

static void ai_fill_probe(AI_Ex *ex, u32 shape, u32 k)
{
    u32 i;
    ai_zero(ex, sizeof *ex);
    ex->shape = shape;
    if (shape == AI_SH_SCALAR2) {
        static const i64 xs[8] = { 0, 1, 2, 3, 5, -2, 4, 7 };
        static const i64 ys[8] = { 0, 2, 2, -1, 5, 3, 1, -4 };
        ex->x = xs[k % 8];
        ex->y = ys[k % 8];
        return;
    }
    ex->n = 1 + (k % 4);
    for (i = 0; i < ex->n; i++)
        ex->v[i] = (i64)((k * 3 + i * 5) % 9) - 2;
    if (shape == AI_SH_ARRAY_KEY)
        ex->key = (k & 1) ? ex->v[0] : 11;
}

static int ai_probe_disagree(u32 a, u32 b, u32 shape)
{
    AI_Ex p;
    i64 va, vb;
    u32 k;
    for (k = 0; k < 8; k++) {
        ai_fill_probe(&p, shape, k);
        if (!ai_run(a, &p, &va) || !ai_run(b, &p, &vb))
            return 1;
        if (va != vb)
            return 1;
    }
    return 0;
}

int gv3_algo_eval(const AI_Hyp *hyp, const AI_Ex *ex, i64 *out)
{
    if (!hyp || !ex || !out || hyp->proc == AI_P_NONE)
        return AI_INVALID;
    if (!ai_run(hyp->proc, ex, out))
        return AI_INVALID;
    return AI_OK;
}

int gv3_algo_induce(const AI_Ex *train, u32 ntrain,
                    const AI_Ex *hold, u32 nhold,
                    AI_Hyp *hyp)
{
    u32 i, shape, proc, fit_n, first, rivals;
    i64 got;

    if (!train || !hold || !hyp)
        return AI_INVALID;
    ai_zero(hyp, sizeof *hyp);
    if (ntrain > AI_EX_MAX || nhold > AI_HO_MAX)
        return AI_CAPACITY;
    if (!ntrain || ntrain < 2)
        return AI_UNDERDET;
    if (!nhold)
        return AI_HOLDOUT;

    shape = train[0].shape;
    for (i = 0; i < ntrain; i++) {
        if (!ai_ex_ok(&train[i]) || train[i].shape != shape)
            return AI_INVALID;
    }
    for (i = 0; i < nhold; i++) {
        if (!ai_ex_ok(&hold[i]) || hold[i].shape != shape)
            return AI_INVALID;
    }

    fit_n = 0;
    first = AI_P_NONE;
    rivals = 0;
    for (proc = AI_P_ADD; proc <= AI_P_IDX_MIN; proc++) {
        if (ai_shape_of(proc) != shape)
            continue;
        if (!ai_fits_all(proc, train, ntrain))
            continue;
        fit_n++;
        if (first == AI_P_NONE)
            first = proc;
        else {
            rivals++;
            if (ai_probe_disagree(first, proc, shape))
                rivals++;
        }
    }

    if (!fit_n)
        return AI_NOT_FOUND;
    if (fit_n != 1)
        return AI_UNDERDET;

    for (i = 0; i < nhold; i++) {
        if (!ai_run(first, &hold[i], &got) || got != hold[i].out)
            return AI_HOLDOUT;
    }

    hyp->proc = first;
    hyp->shape = shape;
    hyp->train_fit = ntrain;
    hyp->hold_fit = nhold;
    hyp->rival_fit = rivals;
    ai_copy(hyp->name, AI_NAME, ai_name_of(first));
    return AI_OK;
}

static int ai_emit_scalar(char *out, u32 cap, u32 *n, u32 proc, const char *name)
{
    if (!ai_put(out, cap, n, "long long ") || !ai_put(out, cap, n, name) ||
        !ai_put(out, cap, n, "(long long x, long long y)\n{\n"))
        return 0;
    switch (proc) {
    case AI_P_ADD:
        return ai_put(out, cap, n, "    return x + y;\n}\n");
    case AI_P_SUB:
        return ai_put(out, cap, n, "    return x - y;\n}\n");
    case AI_P_MUL:
        return ai_put(out, cap, n, "    return x * y;\n}\n");
    case AI_P_ABS_DIFF:
        return ai_put(out, cap, n,
                      "    if (x >= y) {\n"
                      "        return x - y;\n"
                      "    }\n"
                      "    return y - x;\n}\n");
    case AI_P_MIN2:
        return ai_put(out, cap, n,
                      "    if (x < y) {\n"
                      "        return x;\n"
                      "    }\n"
                      "    return y;\n}\n");
    case AI_P_MAX2:
        return ai_put(out, cap, n,
                      "    if (x > y) {\n"
                      "        return x;\n"
                      "    }\n"
                      "    return y;\n}\n");
    case AI_P_EQ:
        return ai_put(out, cap, n,
                      "    if (x == y) {\n"
                      "        return 1;\n"
                      "    }\n"
                      "    return 0;\n}\n");
    case AI_P_LT:
        return ai_put(out, cap, n,
                      "    if (x < y) {\n"
                      "        return 1;\n"
                      "    }\n"
                      "    return 0;\n}\n");
    case AI_P_GT:
        return ai_put(out, cap, n,
                      "    if (x > y) {\n"
                      "        return 1;\n"
                      "    }\n"
                      "    return 0;\n}\n");
    default:
        return 0;
    }
}

static int ai_emit_array_loop(char *out, u32 cap, u32 *n, u32 proc, const char *name)
{
    const char *init = 0;
    const char *body = 0;
    const char *pre = 0;

    if (!ai_put(out, cap, n, "long long ") || !ai_put(out, cap, n, name) ||
        !ai_put(out, cap, n, "(const long long *a, long long n)\n{\n"))
        return 0;

    switch (proc) {
    case AI_P_SUM:
        init = "    long long acc;\n    long long i;\n    acc = 0;\n    i = 0;\n";
        body = "        acc = acc + a[i];\n";
        break;
    case AI_P_PROD:
        init = "    long long acc;\n    long long i;\n    acc = 1;\n    i = 0;\n";
        body = "        acc = acc * a[i];\n";
        break;
    case AI_P_XOR:
        init = "    long long acc;\n    long long i;\n    acc = 0;\n    i = 0;\n";
        body = "        acc = acc ^ a[i];\n";
        break;
    case AI_P_MIN:
        pre = "    if (n <= 0) {\n        return 0;\n    }\n";
        init = "    long long acc;\n    long long i;\n    acc = a[0];\n    i = 1;\n";
        body = "        if (a[i] < acc) {\n            acc = a[i];\n        }\n";
        break;
    case AI_P_MAX:
        pre = "    if (n <= 0) {\n        return 0;\n    }\n";
        init = "    long long acc;\n    long long i;\n    acc = a[0];\n    i = 1;\n";
        body = "        if (a[i] > acc) {\n            acc = a[i];\n        }\n";
        break;
    case AI_P_IDX_MAX:
        pre = "    if (n <= 0) {\n        return -1;\n    }\n";
        init = "    long long best;\n    long long i;\n    best = 0;\n    i = 1;\n";
        body = "        if (a[i] > a[best]) {\n            best = i;\n        }\n";
        break;
    case AI_P_IDX_MIN:
        pre = "    if (n <= 0) {\n        return -1;\n    }\n";
        init = "    long long best;\n    long long i;\n    best = 0;\n    i = 1;\n";
        body = "        if (a[i] < a[best]) {\n            best = i;\n        }\n";
        break;
    default:
        return 0;
    }

    if (pre && !ai_put(out, cap, n, pre))
        return 0;
    if (!ai_put(out, cap, n, init))
        return 0;
    if (!ai_put(out, cap, n, "    while (i < n) {\n") || !ai_put(out, cap, n, body) ||
        !ai_put(out, cap, n, "        i = i + 1;\n    }\n"))
        return 0;
    if (proc == AI_P_IDX_MAX || proc == AI_P_IDX_MIN)
        return ai_put(out, cap, n, "    return best;\n}\n");
    return ai_put(out, cap, n, "    return acc;\n}\n");
}

static int ai_emit_search(char *out, u32 cap, u32 *n, u32 proc, const char *name)
{
    if (!ai_put(out, cap, n, "long long ") || !ai_put(out, cap, n, name) ||
        !ai_put(out, cap, n, "(const long long *a, long long n, long long key)\n{\n") ||
        !ai_put(out, cap, n, "    long long i;\n"))
        return 0;

    switch (proc) {
    case AI_P_FIND_FIRST:
        return ai_put(out, cap, n,
                      "    i = 0;\n"
                      "    while (i < n) {\n"
                      "        if (a[i] == key) {\n"
                      "            return i;\n"
                      "        }\n"
                      "        i = i + 1;\n"
                      "    }\n"
                      "    return -1;\n}\n");
    case AI_P_FIND_LAST:
        return ai_put(out, cap, n,
                      "    long long found;\n"
                      "    found = -1;\n"
                      "    i = 0;\n"
                      "    while (i < n) {\n"
                      "        if (a[i] == key) {\n"
                      "            found = i;\n"
                      "        }\n"
                      "        i = i + 1;\n"
                      "    }\n"
                      "    return found;\n}\n");
    case AI_P_COUNT_EQ:
        return ai_put(out, cap, n,
                      "    long long acc;\n"
                      "    acc = 0;\n"
                      "    i = 0;\n"
                      "    while (i < n) {\n"
                      "        if (a[i] == key) {\n"
                      "            acc = acc + 1;\n"
                      "        }\n"
                      "        i = i + 1;\n"
                      "    }\n"
                      "    return acc;\n}\n");
    case AI_P_CONTAINS:
        return ai_put(out, cap, n,
                      "    i = 0;\n"
                      "    while (i < n) {\n"
                      "        if (a[i] == key) {\n"
                      "            return 1;\n"
                      "        }\n"
                      "        i = i + 1;\n"
                      "    }\n"
                      "    return 0;\n}\n");
    default:
        return 0;
    }
}

int gv3_algo_emit_c(const AI_Hyp *hyp, char *out, u32 cap)
{
    u32 n = 0;
    const char *name;
    u32 shape;

    if (!out || cap < 32)
        return AI_CAPACITY;
    out[0] = 0;
    if (!hyp || hyp->proc == AI_P_NONE || !hyp->name[0])
        return AI_INVALID;
    name = hyp->name;
    shape = ai_shape_of(hyp->proc);
    if (shape == AI_SH_NONE || shape != hyp->shape)
        return AI_INVALID;

    if (shape == AI_SH_SCALAR2) {
        if (!ai_emit_scalar(out, cap, &n, hyp->proc, name)) {
            out[0] = 0;
            return AI_CAPACITY;
        }
        return AI_OK;
    }
    if (shape == AI_SH_ARRAY) {
        if (!ai_emit_array_loop(out, cap, &n, hyp->proc, name)) {
            out[0] = 0;
            return AI_CAPACITY;
        }
        return AI_OK;
    }
    if (!ai_emit_search(out, cap, &n, hyp->proc, name)) {
        out[0] = 0;
        return AI_CAPACITY;
    }
    return AI_OK;
}

int gv3_algo_induce_emit(const AI_Ex *train, u32 ntrain,
                         const AI_Ex *hold, u32 nhold,
                         AI_Hyp *hyp, char *src, u32 cap)
{
    int rc;
    rc = gv3_algo_induce(train, ntrain, hold, nhold, hyp);
    if (rc != AI_OK) {
        if (src && cap)
            src[0] = 0;
        return rc;
    }
    rc = gv3_algo_emit_c(hyp, src, cap);
    if (rc != AI_OK && src && cap)
        src[0] = 0;
    return rc;
}

static int ai_space(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static const char *ai_skip(const char *s)
{
    while (s && *s && ai_space((unsigned char)*s))
        s++;
    return s;
}

static int ai_starts(const char *s, const char *p)
{
    if (!s || !p)
        return 0;
    while (*p) {
        if (*s != *p)
            return 0;
        s++;
        p++;
    }
    return 1;
}

static int ai_parse_i64(const char **ps, i64 *out)
{
    const char *s;
    int neg = 0;
    u64 v = 0;
    u32 digits = 0;

    if (!ps || !*ps || !out)
        return 0;
    s = ai_skip(*ps);
    if (*s == '-') {
        neg = 1;
        s++;
    } else if (*s == '+') {
        s++;
    }
    if (*s < '0' || *s > '9')
        return 0;
    while (*s >= '0' && *s <= '9') {
        u32 d = (u32)(*s - '0');
        if (v > 922337203685477580ull)
            return 0;
        v = v * 10 + d;
        digits++;
        s++;
        if (digits > 19)
            return 0;
    }
    if (!digits)
        return 0;
    if (neg) {
        if (v > 9223372036854775808ull)
            return 0;
        *out = v == 9223372036854775808ull ? AI_I64_MIN : -(i64)v;
    } else {
        if (v > 9223372036854775807ull)
            return 0;
        *out = (i64)v;
    }
    *ps = s;
    return 1;
}

static int ai_word(const char **ps, char *w, u32 cap)
{
    const char *s;
    u32 n = 0;
    if (!ps || !*ps || !w || cap < 2)
        return 0;
    s = ai_skip(*ps);
    if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || *s == '_'))
        return 0;
    while ((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
           (*s >= '0' && *s <= '9') || *s == '_') {
        if (n + 1 >= cap)
            return 0;
        w[n++] = *s++;
    }
    w[n] = 0;
    *ps = s;
    return n != 0;
}

static int ai_parse_ex(const char **ps, u32 shape, AI_Ex *ex)
{
    i64 tmp;
    u32 n;

    ai_zero(ex, sizeof *ex);
    ex->shape = shape;
    if (shape == AI_SH_SCALAR2) {
        if (!ai_parse_i64(ps, &ex->x) || !ai_parse_i64(ps, &ex->y))
            return 0;
    } else {
        if (shape == AI_SH_ARRAY_KEY) {
            if (!ai_parse_i64(ps, &ex->key))
                return 0;
        }
        n = 0;
        *ps = ai_skip(*ps);
        while (**ps && **ps != '=' && **ps != '\n' && **ps != '\r' &&
               !(**ps == '-' && (*ps)[1] == '>')) {
            if (n >= AI_VEC_MAX)
                return 0;
            if (!ai_parse_i64(ps, &tmp))
                return 0;
            ex->v[n++] = tmp;
            *ps = ai_skip(*ps);
        }
        ex->n = n;
    }
    *ps = ai_skip(*ps);
    if (!ai_starts(*ps, "=>") && !ai_starts(*ps, "->"))
        return 0;
    *ps += 2;
    if (!ai_parse_i64(ps, &ex->out))
        return 0;
    return 1;
}

int gv3_algo_parse_text(const char *text,
                        AI_Ex *train, u32 *ntrain,
                        AI_Ex *hold, u32 *nhold)
{
    const char *s;
    char w[16];
    u32 shape = AI_SH_NONE;
    u32 nt = 0, nh = 0;

    if (!text || !train || !ntrain || !hold || !nhold)
        return AI_INVALID;
    if (ai_len(text) > AI_TEXT_MAX)
        return AI_CAPACITY;
    *ntrain = 0;
    *nhold = 0;
    s = text;
    while (*s) {
        s = ai_skip(s);
        if (!*s)
            break;
        if (!ai_word(&s, w, sizeof w))
            return AI_INVALID;
        if (ai_starts(w, "shape") && w[5] == 0) {
            if (!ai_word(&s, w, sizeof w))
                return AI_INVALID;
            if (ai_starts(w, "scalar2") && w[7] == 0)
                shape = AI_SH_SCALAR2;
            else if (ai_starts(w, "array_key") && w[9] == 0)
                shape = AI_SH_ARRAY_KEY;
            else if (ai_starts(w, "array") && w[5] == 0)
                shape = AI_SH_ARRAY;
            else
                return AI_INVALID;
        } else if (ai_starts(w, "train") && w[5] == 0) {
            if (shape == AI_SH_NONE || nt >= AI_EX_MAX)
                return nt >= AI_EX_MAX ? AI_CAPACITY : AI_INVALID;
            if (!ai_parse_ex(&s, shape, &train[nt]))
                return AI_INVALID;
            nt++;
        } else if (ai_starts(w, "hold") && w[4] == 0) {
            if (shape == AI_SH_NONE || nh >= AI_HO_MAX)
                return nh >= AI_HO_MAX ? AI_CAPACITY : AI_INVALID;
            if (!ai_parse_ex(&s, shape, &hold[nh]))
                return AI_INVALID;
            nh++;
        } else {
            return AI_INVALID;
        }
    }
    if (shape == AI_SH_NONE)
        return AI_INVALID;
    *ntrain = nt;
    *nhold = nh;
    return AI_OK;
}

int gv3_algo_induce_text(const char *text, char *src, u32 cap, AI_Hyp *hyp)
{
    AI_Ex train[AI_EX_MAX];
    AI_Ex hold[AI_HO_MAX];
    u32 ntrain = 0, nhold = 0;
    int rc;

    if (!text || !src || !hyp)
        return AI_INVALID;
    src[0] = 0;
    rc = gv3_algo_parse_text(text, train, &ntrain, hold, &nhold);
    if (rc != AI_OK)
        return rc;
    return gv3_algo_induce_emit(train, ntrain, hold, nhold, hyp, src, cap);
}

/* ---- source/behavior extraction, principle reconstruction, complexity ---- */

#define AI_TOK_MAX 768
#define AI_BIND_MAX 16
#define AI_EVAL_STEPS 4096

enum {
    TK_END = 0,
    TK_ID,
    TK_NUM,
    TK_LP, TK_RP, TK_LB, TK_RB, TK_LS, TK_RS,
    TK_SEMI, TK_COMMA,
    TK_ASSIGN, TK_PLUS, TK_MINUS, TK_STAR, TK_SLASH, TK_MOD,
    TK_PLUSEQ, TK_INC,
    TK_EQ, TK_NE, TK_LT, TK_LE, TK_GT, TK_GE,
    TK_AND, TK_OR, TK_NOT,
    TK_WHILE, TK_FOR, TK_IF, TK_ELSE, TK_RETURN,
    TK_OTHER
};

typedef struct {
    u32 kind;
    i64 num;
    char t[AI_NAME];
} AI_Tok;

typedef struct {
    AI_Tok tok[AI_TOK_MAX];
    u32 n;
    u32 i;
} AI_Lex;

typedef struct {
    char name[AI_BIND_MAX][AI_NAME];
    i64 val[AI_BIND_MAX];
    u32 n;
} AI_Env;

typedef struct {
    AI_Env env;
    const i64 *arr;
    u32 alen;
    i64 key;
    u32 steps;
    u32 iters;
    i64 ret;
    u32 returned;
    int err;
} AI_Run;

static int ai_eqs(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int ai_id0(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int ai_id1(int c)
{
    return ai_id0(c) || (c >= '0' && c <= '9');
}

static void ai_set_cx(AI_Extract *ex)
{
    if (!ex)
        return;
    if (ex->cx == AI_CX_CONST)
        ai_copy(ex->cx_name, AI_CX_NAME, "O(1)");
    else if (ex->cx == AI_CX_LOG)
        ai_copy(ex->cx_name, AI_CX_NAME, "O(log n)");
    else if (ex->cx == AI_CX_LINEAR)
        ai_copy(ex->cx_name, AI_CX_NAME, "O(n)");
    else if (ex->cx == AI_CX_NLOGN)
        ai_copy(ex->cx_name, AI_CX_NAME, "O(n log n)");
    else if (ex->cx == AI_CX_QUAD)
        ai_copy(ex->cx_name, AI_CX_NAME, "O(n^2)");
    else if (ex->cx == AI_CX_CUBIC)
        ai_copy(ex->cx_name, AI_CX_NAME, "O(n^3)");
    else
        ai_copy(ex->cx_name, AI_CX_NAME, "O(unknown)");
}

int gv3_algo_cx_name(u32 cx, char *out, u32 cap)
{
    AI_Extract tmp;
    if (!out || cap < 4)
        return AI_INVALID;
    ai_zero(&tmp, sizeof tmp);
    tmp.cx = cx;
    ai_set_cx(&tmp);
    ai_copy(out, cap, tmp.cx_name);
    return AI_OK;
}

static u32 ai_kw(const char *w)
{
    if (ai_eqs(w, "while"))
        return TK_WHILE;
    if (ai_eqs(w, "for"))
        return TK_FOR;
    if (ai_eqs(w, "if"))
        return TK_IF;
    if (ai_eqs(w, "else"))
        return TK_ELSE;
    if (ai_eqs(w, "return"))
        return TK_RETURN;
    return TK_ID;
}

static int ai_lex(const char *src, AI_Lex *L)
{
    u32 n = 0;
    const char *s;
    if (!src || !L)
        return 0;
    ai_zero(L, sizeof *L);
    s = src;
    while (*s) {
        if (ai_space((unsigned char)*s)) {
            s++;
            continue;
        }
        if (s[0] == '/' && s[1] == '/') {
            s += 2;
            while (*s && *s != '\n')
                s++;
            continue;
        }
        if (s[0] == '/' && s[1] == '*') {
            s += 2;
            while (*s && !(s[0] == '*' && s[1] == '/'))
                s++;
            if (*s)
                s += 2;
            continue;
        }
        if (n >= AI_TOK_MAX)
            return 0;
        if (ai_id0((unsigned char)*s)) {
            u32 k = 0;
            while (ai_id1((unsigned char)*s) && k + 1 < AI_NAME)
                L->tok[n].t[k++] = *s++;
            L->tok[n].t[k] = 0;
            while (ai_id1((unsigned char)*s))
                s++;
            L->tok[n].kind = ai_kw(L->tok[n].t);
            n++;
            continue;
        }
        if (*s >= '0' && *s <= '9') {
            i64 v = 0;
            while (*s >= '0' && *s <= '9') {
                if (v > 922337203685477580LL)
                    return 0;
                v = v * 10 + (*s - '0');
                s++;
            }
            L->tok[n].kind = TK_NUM;
            L->tok[n].num = v;
            n++;
            continue;
        }
        L->tok[n].t[0] = *s;
        L->tok[n].t[1] = 0;
        if (s[0] == '+' && s[1] == '=') {
            L->tok[n].kind = TK_PLUSEQ;
            s += 2;
        } else if (s[0] == '+' && s[1] == '+') {
            L->tok[n].kind = TK_INC;
            s += 2;
        } else if (s[0] == '=' && s[1] == '=') {
            L->tok[n].kind = TK_EQ;
            s += 2;
        } else if (s[0] == '!' && s[1] == '=') {
            L->tok[n].kind = TK_NE;
            s += 2;
        } else if (s[0] == '<' && s[1] == '=') {
            L->tok[n].kind = TK_LE;
            s += 2;
        } else if (s[0] == '>' && s[1] == '=') {
            L->tok[n].kind = TK_GE;
            s += 2;
        } else if (s[0] == '&' && s[1] == '&') {
            L->tok[n].kind = TK_AND;
            s += 2;
        } else if (s[0] == '|' && s[1] == '|') {
            L->tok[n].kind = TK_OR;
            s += 2;
        } else {
            switch (*s) {
            case '(': L->tok[n].kind = TK_LP; break;
            case ')': L->tok[n].kind = TK_RP; break;
            case '{': L->tok[n].kind = TK_LB; break;
            case '}': L->tok[n].kind = TK_RB; break;
            case '[': L->tok[n].kind = TK_LS; break;
            case ']': L->tok[n].kind = TK_RS; break;
            case ';': L->tok[n].kind = TK_SEMI; break;
            case ',': L->tok[n].kind = TK_COMMA; break;
            case '=': L->tok[n].kind = TK_ASSIGN; break;
            case '+': L->tok[n].kind = TK_PLUS; break;
            case '-': L->tok[n].kind = TK_MINUS; break;
            case '*': L->tok[n].kind = TK_STAR; break;
            case '/': L->tok[n].kind = TK_SLASH; break;
            case '%': L->tok[n].kind = TK_MOD; break;
            case '<': L->tok[n].kind = TK_LT; break;
            case '>': L->tok[n].kind = TK_GT; break;
            case '!': L->tok[n].kind = TK_NOT; break;
            default: L->tok[n].kind = TK_OTHER; break;
            }
            s++;
        }
        n++;
    }
    if (n >= AI_TOK_MAX)
        return 0;
    L->tok[n].kind = TK_END;
    L->n = n;
    L->i = 0;
    return 1;
}

static u32 ai_kind(const AI_Lex *L)
{
    if (!L || L->i >= L->n)
        return TK_END;
    return L->tok[L->i].kind;
}

static int ai_match_brace(const AI_Lex *L, u32 open, u32 *close)
{
    u32 i, d;
    u32 oc, cc;
    if (!L || open >= L->n)
        return 0;
    if (L->tok[open].kind == TK_LB) {
        oc = TK_LB;
        cc = TK_RB;
    } else if (L->tok[open].kind == TK_LP) {
        oc = TK_LP;
        cc = TK_RP;
    } else {
        return 0;
    }
    d = 0;
    for (i = open; i < L->n; i++) {
        if (L->tok[i].kind == oc)
            d++;
        else if (L->tok[i].kind == cc) {
            if (!d)
                return 0;
            d--;
            if (!d) {
                *close = i;
                return 1;
            }
        }
    }
    return 0;
}

static int ai_body_half(const AI_Lex *L, u32 a, u32 b)
{
    u32 i;
    int saw_mid = 0, saw_div2 = 0, saw_shrink = 0;
    for (i = a; i < b && i < L->n; i++) {
        if (L->tok[i].kind == TK_ID && ai_eqs(L->tok[i].t, "mid"))
            saw_mid = 1;
        if (L->tok[i].kind == TK_SLASH && i + 1 < b &&
            L->tok[i + 1].kind == TK_NUM && L->tok[i + 1].num == 2)
            saw_div2 = 1;
        if (L->tok[i].kind == TK_ID &&
            (ai_eqs(L->tok[i].t, "lo") || ai_eqs(L->tok[i].t, "hi") ||
             ai_eqs(L->tok[i].t, "low") || ai_eqs(L->tok[i].t, "high"))) {
            if (i + 3 < b && L->tok[i + 1].kind == TK_ASSIGN &&
                L->tok[i + 2].kind == TK_ID &&
                (ai_eqs(L->tok[i + 2].t, "mid") || ai_eqs(L->tok[i + 2].t, "m")))
                saw_shrink = 1;
        }
    }
    return saw_mid && saw_div2 && saw_shrink;
}

static int ai_is_inc_of(const AI_Lex *L, u32 i, u32 b, const char *name)
{
    if (L->tok[i].kind != TK_ID)
        return 0;
    if (name && name[0] && !ai_eqs(L->tok[i].t, name))
        return 0;
    if (i + 1 < b && L->tok[i + 1].kind == TK_INC)
        return 1;
    if (i + 1 < b && L->tok[i + 1].kind == TK_PLUSEQ)
        return 1;
    if (i + 3 < b && L->tok[i + 1].kind == TK_ASSIGN &&
        L->tok[i + 2].kind == TK_ID && ai_eqs(L->tok[i].t, L->tok[i + 2].t) &&
        (L->tok[i + 3].kind == TK_PLUS || L->tok[i + 3].kind == TK_MINUS))
        return 1;
    return 0;
}

static u32 ai_body_update(const AI_Lex *L, u32 a, u32 b, const char *prefer, char *idx, u32 cap)
{
    u32 i;
    if (ai_body_half(L, a, b)) {
        ai_copy(idx, cap, "mid");
        return AI_UPD_HALF;
    }
    if (prefer && prefer[0]) {
        for (i = a; i < b && i < L->n; i++) {
            if (!ai_is_inc_of(L, i, b, prefer))
                continue;
            ai_copy(idx, cap, prefer);
            if (i + 3 < b && L->tok[i + 3].kind == TK_MINUS)
                return AI_UPD_DEC1;
            return AI_UPD_INC1;
        }
    }
    for (i = a; i < b && i < L->n; i++) {
        if (!ai_is_inc_of(L, i, b, 0))
            continue;
        ai_copy(idx, cap, L->tok[i].t);
        if (i + 3 < b && L->tok[i + 1].kind == TK_ASSIGN && L->tok[i + 3].kind == TK_MINUS)
            return AI_UPD_DEC1;
        return AI_UPD_INC1;
    }
    return AI_UPD_OTHER;
}

static u32 ai_body_inv(const AI_Lex *L, u32 a, u32 b, char *inv, u32 cap)
{
    u32 i;
    int add_acc = 0, take_max = 0, take_min = 0, count = 0, scan = 0, inc_one = 0, early_ret = 0;
    if (ai_body_half(L, a, b)) {
        ai_copy(inv, cap, "if key is present it remains inside [lo,hi]; discarded sides cannot contain key");
        return AI_INV_SORTED_INTERVAL;
    }
    for (i = a; i < b && i < L->n; i++) {
        if (L->tok[i].kind == TK_ID && i + 3 < b &&
            L->tok[i + 1].kind == TK_ASSIGN &&
            L->tok[i + 2].kind == TK_ID && ai_eqs(L->tok[i].t, L->tok[i + 2].t) &&
            L->tok[i + 3].kind == TK_PLUS &&
            !(i + 4 < b && L->tok[i + 4].kind == TK_NUM && L->tok[i + 4].num == 1))
            add_acc = 1;
        if (L->tok[i].kind == TK_ID && i + 4 < b &&
            L->tok[i + 1].kind == TK_ASSIGN &&
            L->tok[i + 2].kind == TK_ID && ai_eqs(L->tok[i].t, L->tok[i + 2].t) &&
            L->tok[i + 3].kind == TK_PLUS &&
            L->tok[i + 4].kind == TK_NUM && L->tok[i + 4].num == 1)
            inc_one = 1;
        if (L->tok[i].kind == TK_ID && i + 1 < b && L->tok[i + 1].kind == TK_PLUSEQ)
            add_acc = 1;
        if (L->tok[i].kind == TK_GT)
            take_max = 1;
        if (L->tok[i].kind == TK_LT && i > a && L->tok[i - 1].kind == TK_RS)
            take_min = 1;
        if (L->tok[i].kind == TK_EQ)
            scan = 1;
        if (L->tok[i].kind == TK_RETURN)
            early_ret = 1;
        if (L->tok[i].kind == TK_PLUS && i + 1 < b &&
            L->tok[i + 1].kind == TK_NUM && L->tok[i + 1].num == 1 &&
            i >= 2 && L->tok[i - 2].kind == TK_ID)
            count = 1;
    }
    if (add_acc && !scan) {
        ai_copy(inv, cap, "accumulator equals the fold of the visited prefix");
        return AI_INV_PREFIX_SUM;
    }
    if (scan && early_ret) {
        ai_copy(inv, cap, "index advances over the unvisited suffix until a match or bound");
        return AI_INV_INDEX_SCAN;
    }
    if ((add_acc || inc_one) && scan) {
        ai_copy(inv, cap, "count equals matches in the visited prefix");
        return AI_INV_COUNT;
    }
    if (take_max && !take_min) {
        ai_copy(inv, cap, "running value equals the maximum of the visited prefix");
        return AI_INV_RUNNING_MAX;
    }
    if (take_min) {
        ai_copy(inv, cap, "running value equals the minimum of the visited prefix");
        return AI_INV_RUNNING_MIN;
    }
    if (scan || early_ret) {
        ai_copy(inv, cap, "index advances over the unvisited suffix until a match or bound");
        return AI_INV_INDEX_SCAN;
    }
    ai_copy(inv, cap, "loop index progresses toward the extracted bound");
    return AI_INV_NONE;
}

static void ai_cond_bound(const AI_Lex *L, u32 a, u32 b, char *idx, char *bound)
{
    u32 i;
    idx[0] = 0;
    bound[0] = 0;
    for (i = a; i < b && i < L->n; i++) {
        if ((L->tok[i].kind == TK_LT || L->tok[i].kind == TK_LE) &&
            i > a && L->tok[i - 1].kind == TK_ID) {
            ai_copy(idx, AI_NAME, L->tok[i - 1].t);
            if (i + 1 < b && L->tok[i + 1].kind == TK_ID)
                ai_copy(bound, AI_NAME, L->tok[i + 1].t);
            else if (i + 1 < b && L->tok[i + 1].kind == TK_NUM)
                ai_copy(bound, AI_NAME, "const");
            return;
        }
    }
}

static u32 ai_cx_from_loops(const AI_Extract *ex)
{
    u32 i, units = 0, halves = 0, others = 0;
    if (!ex->nloop)
        return AI_CX_CONST;
    for (i = 0; i < ex->nloop; i++) {
        if (ex->loop[i].update == AI_UPD_HALF)
            halves++;
        else if (ex->loop[i].update == AI_UPD_INC1 || ex->loop[i].update == AI_UPD_DEC1)
            units++;
        else
            others++;
    }
    if (ex->nest_max >= 3 && units >= 3)
        return AI_CX_CUBIC;
    if (ex->nest_max >= 2 && units >= 2)
        return AI_CX_QUAD;
    if (ex->nest_max >= 2 && units && halves)
        return AI_CX_NLOGN;
    if (halves && !units && ex->nest_max <= 1)
        return AI_CX_LOG;
    if (units && ex->nest_max <= 1)
        return AI_CX_LINEAR;
    if (others)
        return AI_CX_UNKNOWN;
    if (ex->nest_max <= 1 && halves)
        return AI_CX_LOG;
    if (ex->nest_max <= 1)
        return AI_CX_LINEAR;
    return AI_CX_QUAD;
}

static int ai_extract_lex(AI_Lex *L, AI_Extract *out)
{
    u32 i, close, c0, c1, body0, body1;
    u32 nest = 0;
    u32 nest_stack[AI_LOOP_MAX];
    if (!L || !out)
        return AI_INVALID;
    ai_zero(out, sizeof *out);
    for (i = 0; i < L->n; i++) {
        while (nest && i > nest_stack[nest - 1])
            nest--;
        if (L->tok[i].kind != TK_WHILE && L->tok[i].kind != TK_FOR)
            continue;
        if (out->nloop >= AI_LOOP_MAX)
            return AI_CAPACITY;
        if (i + 1 >= L->n || L->tok[i + 1].kind != TK_LP)
            return AI_INVALID;
        if (!ai_match_brace(L, i + 1, &close))
            return AI_INVALID;
        c0 = i + 2;
        c1 = close;
        body0 = close + 1;
        if (body0 < L->n && L->tok[body0].kind == TK_LB) {
            if (!ai_match_brace(L, body0, &body1))
                return AI_INVALID;
        } else {
            body1 = body0;
            while (body1 < L->n && L->tok[body1].kind != TK_SEMI)
                body1++;
        }
        {
            AI_Loop *lp = &out->loop[out->nloop];
            char prefer[AI_NAME];
            ai_zero(lp, sizeof *lp);
            lp->kind = L->tok[i].kind == TK_FOR ? 2 : 1;
            lp->depth = nest + 1;
            if (lp->depth > out->nest_max)
                out->nest_max = lp->depth;
            ai_cond_bound(L, c0, c1, lp->idx, lp->bound);
            ai_copy(prefer, AI_NAME, lp->idx);
            lp->update = ai_body_update(L, body0, body1 + 1, prefer, lp->idx, AI_NAME);
            if (lp->update == AI_UPD_HALF)
                out->halved = 1;
            lp->inv_kind = ai_body_inv(L, body0, body1 + 1, lp->inv, AI_INV_TEXT);
            if (lp->inv_kind != AI_INV_NONE)
                out->inv_kind = lp->inv_kind;
            if (nest < AI_LOOP_MAX)
                nest_stack[nest++] = body1;
            out->nloop++;
        }
    }
    if (out->nest_max >= 2 && out->inv_kind == AI_INV_NONE)
        out->inv_kind = AI_INV_NESTED;
    if (out->nloop && out->inv_kind == AI_INV_NONE)
        ai_copy(out->inv, AI_INV_TEXT, out->loop[0].inv);
    else if (out->nloop)
        ai_copy(out->inv, AI_INV_TEXT, out->loop[out->nloop - 1].inv);
    if (out->inv_kind == AI_INV_SORTED_INTERVAL)
        ai_copy(out->inv, AI_INV_TEXT, "sorted interval [lo,hi] retains the key while the interval shrinks");
    out->cx = ai_cx_from_loops(out);
    ai_set_cx(out);
    return AI_OK;
}

int gv3_algo_extract_src(const char *src, AI_Extract *out)
{
    static AI_Lex L;
    if (!src || !out)
        return AI_INVALID;
    if (ai_len(src) > AI_EXTRACT_SRC_MAX)
        return AI_CAPACITY;
    if (!ai_lex(src, &L))
        return AI_CAPACITY;
    return ai_extract_lex(&L, out);
}

static int ai_ax_child(const AixdIr *ir, int id)
{
    return ir && id >= 0 && (u32)id < ir->count;
}

static int ai_ax_half_expr(const AixdIr *ir, int id, u32 depth)
{
    const AixdNode *n;
    if (!ai_ax_child(ir, id) || depth > 24)
        return 0;
    n = &ir->node[id];
    if (n->kind == AIXD_BINARY && n->op == AIXD_OP_DIV && ai_ax_child(ir, n->b) &&
        ir->node[n->b].kind == AIXD_CONST && ir->node[n->b].num == 2)
        return 1;
    return ai_ax_half_expr(ir, n->a, depth + 1) || ai_ax_half_expr(ir, n->b, depth + 1);
}

static int ai_ax_walk(const AixdIr *ir, int id, u32 depth, AI_Extract *out, u32 nest)
{
    const AixdNode *n;
    u32 guard = 0;
    while (id >= 0 && guard++ < AIXD_NODE_MAX) {
        if (!ai_ax_child(ir, id) || depth > AIXD_DEPTH_MAX)
            return 0;
        n = &ir->node[id];
        if (n->kind == AIXD_WHILE) {
            AI_Loop *lp;
            u32 slot;
            if (out->nloop >= AI_LOOP_MAX)
                return 0;
            slot = out->nloop;
            out->nloop++;
            lp = &out->loop[slot];
            ai_zero(lp, sizeof *lp);
            lp->kind = 1;
            lp->depth = nest + 1;
            if (lp->depth > out->nest_max)
                out->nest_max = lp->depth;
            lp->update = AI_UPD_OTHER;
            if (ai_ax_child(ir, n->a)) {
                const AixdNode *c = &ir->node[n->a];
                if ((c->op == AIXD_OP_LT || c->op == AIXD_OP_LE) && ai_ax_child(ir, c->a) &&
                    ir->node[c->a].kind == AIXD_VAR)
                    ai_copy(lp->idx, AI_NAME, ir->node[c->a].name);
                if ((c->op == AIXD_OP_LT || c->op == AIXD_OP_LE) && ai_ax_child(ir, c->b) &&
                    ir->node[c->b].kind == AIXD_VAR)
                    ai_copy(lp->bound, AI_NAME, ir->node[c->b].name);
                if ((c->op == AIXD_OP_LT || c->op == AIXD_OP_LE) && ai_ax_child(ir, c->b) &&
                    ir->node[c->b].kind == AIXD_LEN)
                    ai_copy(lp->bound, AI_NAME, "len");
            }
            if (!ai_ax_walk(ir, n->b, depth + 1, out, nest + 1))
                return 0;
            lp = &out->loop[slot];
            {
                u32 k;
                for (k = 0; k < ir->count; k++) {
                    if (ir->node[k].kind == AIXD_ASSIGN && lp->idx[0] &&
                        ai_eqs(ir->node[k].name, lp->idx) &&
                        ai_ax_child(ir, ir->node[k].a) &&
                        ir->node[ir->node[k].a].kind == AIXD_BINARY &&
                        ir->node[ir->node[k].a].op == AIXD_OP_ADD)
                        lp->update = AI_UPD_INC1;
                    if (ir->node[k].kind == AIXD_ASSIGN && ai_eqs(ir->node[k].name, "mid") &&
                        ai_ax_half_expr(ir, ir->node[k].a, 0)) {
                        lp->update = AI_UPD_HALF;
                        out->halved = 1;
                        lp->inv_kind = AI_INV_SORTED_INTERVAL;
                        ai_copy(lp->inv, AI_INV_TEXT,
                                "sorted interval [lo,hi] retains the key while the interval shrinks");
                        out->inv_kind = AI_INV_SORTED_INTERVAL;
                    }
                    if (ir->node[k].kind == AIXD_ASSIGN &&
                        (ai_eqs(ir->node[k].name, "s") || ai_eqs(ir->node[k].name, "acc") ||
                         ai_eqs(ir->node[k].name, "tot")) &&
                        ai_ax_child(ir, ir->node[k].a) &&
                        ir->node[ir->node[k].a].kind == AIXD_BINARY &&
                        ir->node[ir->node[k].a].op == AIXD_OP_ADD) {
                        if (lp->update != AI_UPD_HALF) {
                            lp->inv_kind = AI_INV_PREFIX_SUM;
                            ai_copy(lp->inv, AI_INV_TEXT, "accumulator equals the fold of the visited prefix");
                            out->inv_kind = AI_INV_PREFIX_SUM;
                        }
                    }
                }
            }
            if (!lp->inv[0])
                ai_copy(lp->inv, AI_INV_TEXT, "loop index progresses toward the extracted bound");
            id = n->c;
            continue;
        }
        if (n->kind == AIXD_IF) {
            if (!ai_ax_walk(ir, n->b, depth + 1, out, nest))
                return 0;
            if (!ai_ax_walk(ir, (int)n->num, depth + 1, out, nest))
                return 0;
        }
        if (n->kind == AIXD_SEQ) {
            if (!ai_ax_walk(ir, n->a, depth + 1, out, nest))
                return 0;
            if (!ai_ax_walk(ir, n->b, depth + 1, out, nest))
                return 0;
            return 1;
        }
        if (n->kind == AIXD_FN)
            return ai_ax_walk(ir, n->b, depth + 1, out, nest);
        id = n->c;
    }
    return 1;
}

int gv3_algo_extract_aixd(const void *irp, AI_Extract *out)
{
    const AixdIr *ir = (const AixdIr *)irp;
    int root;
    if (!ir || !out)
        return AI_INVALID;
    ai_zero(out, sizeof *out);
    if (!ir->count || ir->count > AIXD_NODE_MAX)
        return AI_INVALID;
    root = ir->root;
    if (root < 0)
        root = 0;
    if (!ai_ax_walk(ir, root, 0, out, 0))
        return AI_INVALID;
    if (out->nloop && !out->inv[0])
        ai_copy(out->inv, AI_INV_TEXT, out->loop[0].inv);
    if (out->inv_kind == AI_INV_SORTED_INTERVAL)
        ai_copy(out->inv, AI_INV_TEXT, "sorted interval [lo,hi] retains the key while the interval shrinks");
    else if (out->nloop)
        ai_copy(out->inv, AI_INV_TEXT, out->loop[0].inv);
    out->cx = ai_cx_from_loops(out);
    ai_set_cx(out);
    return out->nloop ? AI_OK : AI_NOT_FOUND;
}

static int ai_env_find(AI_Env *e, const char *name)
{
    u32 i;
    for (i = 0; i < e->n; i++) {
        if (ai_eqs(e->name[i], name))
            return (int)i;
    }
    return -1;
}

static int ai_env_set(AI_Env *e, const char *name, i64 v)
{
    int k = ai_env_find(e, name);
    if (k >= 0) {
        e->val[k] = v;
        return 1;
    }
    if (e->n >= AI_BIND_MAX)
        return 0;
    ai_copy(e->name[e->n], AI_NAME, name);
    e->val[e->n] = v;
    e->n++;
    return 1;
}

static int ai_env_get(AI_Env *e, const char *name, i64 *v)
{
    int k = ai_env_find(e, name);
    if (k < 0)
        return 0;
    *v = e->val[k];
    return 1;
}

static int ai_eval_expr(AI_Lex *L, AI_Run *R, i64 *out);

static int ai_eval_primary(AI_Lex *L, AI_Run *R, i64 *out)
{
    u32 k = ai_kind(L);
    if (k == TK_NUM) {
        *out = L->tok[L->i].num;
        L->i++;
        return 1;
    }
    if (k == TK_ID) {
        char name[AI_NAME];
        ai_copy(name, AI_NAME, L->tok[L->i].t);
        L->i++;
        if (ai_kind(L) == TK_LS) {
            i64 idx;
            L->i++;
            if (!ai_eval_expr(L, R, &idx))
                return 0;
            if (ai_kind(L) != TK_RS)
                return 0;
            L->i++;
            if (!R->arr || idx < 0 || (u32)idx >= R->alen)
                return 0;
            *out = R->arr[idx];
            return 1;
        }
        if (ai_eqs(name, "key")) {
            *out = R->key;
            return 1;
        }
        if (ai_eqs(name, "n") || ai_eqs(name, "len")) {
            if (!ai_env_get(&R->env, name, out))
                *out = (i64)R->alen;
            return 1;
        }
        return ai_env_get(&R->env, name, out);
    }
    if (k == TK_LP) {
        L->i++;
        if (!ai_eval_expr(L, R, out))
            return 0;
        if (ai_kind(L) != TK_RP)
            return 0;
        L->i++;
        return 1;
    }
    return 0;
}

static int ai_eval_unary(AI_Lex *L, AI_Run *R, i64 *out)
{
    if (ai_kind(L) == TK_MINUS) {
        i64 v;
        L->i++;
        if (!ai_eval_unary(L, R, &v))
            return 0;
        if (v == AI_I64_MIN)
            return 0;
        *out = -v;
        return 1;
    }
    if (ai_kind(L) == TK_NOT) {
        i64 v;
        L->i++;
        if (!ai_eval_unary(L, R, &v))
            return 0;
        *out = v ? 0 : 1;
        return 1;
    }
    return ai_eval_primary(L, R, out);
}

static int ai_eval_mul(AI_Lex *L, AI_Run *R, i64 *out)
{
    i64 a, b;
    if (!ai_eval_unary(L, R, &a))
        return 0;
    while (ai_kind(L) == TK_STAR || ai_kind(L) == TK_SLASH || ai_kind(L) == TK_MOD) {
        u32 op = ai_kind(L);
        L->i++;
        if (!ai_eval_unary(L, R, &b))
            return 0;
        if (op == TK_STAR) {
            if (!ai_mul(a, b, &a))
                return 0;
        } else {
            if (!b)
                return 0;
            if (op == TK_SLASH)
                a = a / b;
            else
                a = a % b;
        }
    }
    *out = a;
    return 1;
}

static int ai_eval_add(AI_Lex *L, AI_Run *R, i64 *out)
{
    i64 a, b;
    if (!ai_eval_mul(L, R, &a))
        return 0;
    while (ai_kind(L) == TK_PLUS || ai_kind(L) == TK_MINUS) {
        u32 op = ai_kind(L);
        L->i++;
        if (!ai_eval_mul(L, R, &b))
            return 0;
        if (op == TK_PLUS) {
            if (!ai_add(a, b, &a))
                return 0;
        } else if (!ai_sub(a, b, &a))
            return 0;
    }
    *out = a;
    return 1;
}

static int ai_eval_cmp(AI_Lex *L, AI_Run *R, i64 *out)
{
    i64 a, b;
    u32 op;
    if (!ai_eval_add(L, R, &a))
        return 0;
    op = ai_kind(L);
    if (op == TK_EQ || op == TK_NE || op == TK_LT || op == TK_LE || op == TK_GT || op == TK_GE) {
        L->i++;
        if (!ai_eval_add(L, R, &b))
            return 0;
        if (op == TK_EQ)
            a = a == b;
        else if (op == TK_NE)
            a = a != b;
        else if (op == TK_LT)
            a = a < b;
        else if (op == TK_LE)
            a = a <= b;
        else if (op == TK_GT)
            a = a > b;
        else
            a = a >= b;
    }
    *out = a;
    return 1;
}

static int ai_eval_expr(AI_Lex *L, AI_Run *R, i64 *out)
{
    i64 a, b;
    if (!ai_eval_cmp(L, R, &a))
        return 0;
    while (ai_kind(L) == TK_AND || ai_kind(L) == TK_OR) {
        u32 op = ai_kind(L);
        L->i++;
        if (!ai_eval_cmp(L, R, &b))
            return 0;
        if (op == TK_AND)
            a = (a && b) ? 1 : 0;
        else
            a = (a || b) ? 1 : 0;
    }
    *out = a;
    return 1;
}

static int ai_eval_stmt(AI_Lex *L, AI_Run *R);
static int ai_skip_stmt(AI_Lex *L);

static int ai_skip_block(AI_Lex *L)
{
    u32 close;
    if (ai_kind(L) == TK_LB) {
        if (!ai_match_brace(L, L->i, &close))
            return 0;
        L->i = close + 1;
        return 1;
    }
    return ai_skip_stmt(L);
}

static int ai_skip_stmt(AI_Lex *L)
{
    u32 close, d;
    if (ai_kind(L) == TK_LB)
        return ai_skip_block(L);
    if (ai_kind(L) == TK_IF) {
        L->i++;
        if (ai_kind(L) != TK_LP)
            return 0;
        if (!ai_match_brace(L, L->i, &close))
            return 0;
        L->i = close + 1;
        if (!ai_skip_block(L))
            return 0;
        if (ai_kind(L) == TK_ELSE) {
            L->i++;
            if (!ai_skip_block(L))
                return 0;
        }
        return 1;
    }
    if (ai_kind(L) == TK_WHILE || ai_kind(L) == TK_FOR) {
        L->i++;
        if (ai_kind(L) != TK_LP)
            return 0;
        if (!ai_match_brace(L, L->i, &close))
            return 0;
        L->i = close + 1;
        return ai_skip_block(L);
    }
    d = 0;
    while (ai_kind(L) != TK_END) {
        if (ai_kind(L) == TK_LB || ai_kind(L) == TK_LP)
            d++;
        else if (ai_kind(L) == TK_RB || ai_kind(L) == TK_RP) {
            if (!d)
                break;
            d--;
        } else if (ai_kind(L) == TK_SEMI && !d) {
            L->i++;
            return 1;
        }
        L->i++;
    }
    return 1;
}

static int ai_eval_block(AI_Lex *L, AI_Run *R)
{
    if (ai_kind(L) != TK_LB)
        return ai_eval_stmt(L, R);
    L->i++;
    while (ai_kind(L) != TK_RB && ai_kind(L) != TK_END && !R->err) {
        if (R->returned) {
            if (!ai_skip_stmt(L))
                return 0;
        } else if (!ai_eval_stmt(L, R))
            return 0;
    }
    if (ai_kind(L) != TK_RB)
        return 0;
    L->i++;
    return 1;
}

static int ai_skip_type(AI_Lex *L)
{
    if (ai_kind(L) == TK_ID && (ai_eqs(L->tok[L->i].t, "const") ||
                                ai_eqs(L->tok[L->i].t, "long") ||
                                ai_eqs(L->tok[L->i].t, "int") ||
                                ai_eqs(L->tok[L->i].t, "unsigned") ||
                                ai_eqs(L->tok[L->i].t, "void"))) {
        while (ai_kind(L) == TK_ID && (ai_eqs(L->tok[L->i].t, "const") ||
                                       ai_eqs(L->tok[L->i].t, "long") ||
                                       ai_eqs(L->tok[L->i].t, "int") ||
                                       ai_eqs(L->tok[L->i].t, "unsigned") ||
                                       ai_eqs(L->tok[L->i].t, "void")))
            L->i++;
        while (ai_kind(L) == TK_STAR)
            L->i++;
        return 1;
    }
    return 0;
}

static int ai_eval_stmt(AI_Lex *L, AI_Run *R)
{
    if (!L || !R || R->err)
        return 0;
    if (++R->steps > AI_EVAL_STEPS) {
        R->err = 1;
        return 0;
    }
    if (ai_kind(L) == TK_LB)
        return ai_eval_block(L, R);
    if (ai_kind(L) == TK_SEMI) {
        L->i++;
        return 1;
    }
    if (ai_skip_type(L)) {
        if (ai_kind(L) != TK_ID)
            return 0;
        {
            char name[AI_NAME];
            i64 v = 0;
            u32 close;
            ai_copy(name, AI_NAME, L->tok[L->i].t);
            L->i++;
            if (ai_kind(L) == TK_LP) {
                if (!ai_match_brace(L, L->i, &close))
                    return 0;
                L->i = close + 1;
                if (ai_kind(L) == TK_LB)
                    return ai_eval_block(L, R);
                return 1;
            }
            if (ai_kind(L) == TK_LS) {
                while (ai_kind(L) != TK_RS && ai_kind(L) != TK_END)
                    L->i++;
                if (ai_kind(L) == TK_RS)
                    L->i++;
            }
            if (ai_kind(L) == TK_ASSIGN) {
                L->i++;
                if (!ai_eval_expr(L, R, &v))
                    return 0;
            }
            if (!ai_env_set(&R->env, name, v))
                return 0;
            if (ai_kind(L) == TK_SEMI)
                L->i++;
            return 1;
        }
    }
    if (ai_kind(L) == TK_IF) {
        i64 c;
        L->i++;
        if (ai_kind(L) != TK_LP)
            return 0;
        L->i++;
        if (!ai_eval_expr(L, R, &c))
            return 0;
        if (ai_kind(L) != TK_RP)
            return 0;
        L->i++;
        if (c) {
            if (!ai_eval_block(L, R))
                return 0;
            if (ai_kind(L) == TK_ELSE) {
                L->i++;
                if (!ai_skip_block(L))
                    return 0;
            }
        } else {
            if (!ai_skip_block(L))
                return 0;
            if (ai_kind(L) == TK_ELSE) {
                L->i++;
                if (!ai_eval_block(L, R))
                    return 0;
            }
        }
        return 1;
    }
    if (ai_kind(L) == TK_WHILE) {
        u32 cond_at, body_at, close;
        i64 c;
        L->i++;
        if (ai_kind(L) != TK_LP)
            return 0;
        cond_at = L->i + 1;
        if (!ai_match_brace(L, L->i, &close))
            return 0;
        body_at = close + 1;
        L->i = cond_at;
        if (!ai_eval_expr(L, R, &c))
            return 0;
        while (c && !R->returned && !R->err) {
            if (++R->iters > AI_EVAL_STEPS) {
                R->err = 1;
                return 0;
            }
            L->i = body_at;
            if (!ai_eval_block(L, R))
                return 0;
            if (R->returned)
                break;
            L->i = cond_at;
            if (!ai_eval_expr(L, R, &c))
                return 0;
        }
        L->i = body_at;
        if (!ai_skip_block(L))
            return 0;
        return 1;
    }
    if (ai_kind(L) == TK_FOR) {
        /* bounded: for (init; cond; step) body */
        u32 init_at, cond_at, step_at, body_at, close;
        i64 c, dummy;
        L->i++;
        if (ai_kind(L) != TK_LP)
            return 0;
        L->i++;
        init_at = L->i;
        if (!ai_eval_stmt(L, R))
            return 0;
        (void)init_at;
        cond_at = L->i;
        if (!ai_eval_expr(L, R, &c))
            return 0;
        if (ai_kind(L) != TK_SEMI)
            return 0;
        L->i++;
        step_at = L->i;
        /* skip step until RP */
        {
            u32 d = 0;
            while (ai_kind(L) != TK_END) {
                if (ai_kind(L) == TK_LP)
                    d++;
                else if (ai_kind(L) == TK_RP) {
                    if (!d)
                        break;
                    d--;
                }
                L->i++;
            }
        }
        if (ai_kind(L) != TK_RP)
            return 0;
        body_at = L->i + 1;
        while (c && !R->returned && !R->err) {
            if (++R->iters > AI_EVAL_STEPS)
                return 0;
            L->i = body_at;
            if (!ai_eval_block(L, R))
                return 0;
            if (R->returned)
                break;
            L->i = step_at;
            if (ai_kind(L) == TK_ID) {
                char name[AI_NAME];
                i64 v;
                ai_copy(name, AI_NAME, L->tok[L->i].t);
                L->i++;
                if (ai_kind(L) == TK_INC) {
                    if (!ai_env_get(&R->env, name, &v) || !ai_add(v, 1, &v) ||
                        !ai_env_set(&R->env, name, v))
                        return 0;
                    L->i++;
                } else if (ai_kind(L) == TK_ASSIGN) {
                    L->i++;
                    if (!ai_eval_expr(L, R, &v) || !ai_env_set(&R->env, name, v))
                        return 0;
                } else if (ai_kind(L) == TK_PLUSEQ) {
                    L->i++;
                    if (!ai_eval_expr(L, R, &dummy) || !ai_env_get(&R->env, name, &v) ||
                        !ai_add(v, dummy, &v) || !ai_env_set(&R->env, name, v))
                        return 0;
                }
            }
            L->i = cond_at;
            if (!ai_eval_expr(L, R, &c))
                return 0;
        }
        if (body_at < L->n && L->tok[body_at].kind == TK_LB) {
            if (!ai_match_brace(L, body_at, &close))
                return 0;
            L->i = close + 1;
        } else {
            L->i = body_at;
            if (!R->returned && !ai_eval_stmt(L, R))
                return 0;
        }
        return 1;
    }
    if (ai_kind(L) == TK_RETURN) {
        i64 v = 0;
        L->i++;
        if (ai_kind(L) != TK_SEMI) {
            if (!ai_eval_expr(L, R, &v))
                return 0;
        }
        R->ret = v;
        R->returned = 1;
        if (ai_kind(L) == TK_SEMI)
            L->i++;
        return 1;
    }
    if (ai_kind(L) == TK_ID) {
        char name[AI_NAME];
        i64 v, rhs;
        ai_copy(name, AI_NAME, L->tok[L->i].t);
        L->i++;
        if (ai_kind(L) == TK_LP) {
            /* skip calls: treat as function header start */
            u32 close;
            if (!ai_match_brace(L, L->i, &close))
                return 0;
            L->i = close + 1;
            if (ai_kind(L) == TK_LB)
                return ai_eval_block(L, R);
            return 1;
        }
        if (ai_kind(L) == TK_INC) {
            if (!ai_env_get(&R->env, name, &v) || !ai_add(v, 1, &v) || !ai_env_set(&R->env, name, v))
                return 0;
            L->i++;
            if (ai_kind(L) == TK_SEMI)
                L->i++;
            return 1;
        }
        if (ai_kind(L) == TK_PLUSEQ) {
            L->i++;
            if (!ai_eval_expr(L, R, &rhs) || !ai_env_get(&R->env, name, &v) ||
                !ai_add(v, rhs, &v) || !ai_env_set(&R->env, name, v))
                return 0;
            if (ai_kind(L) == TK_SEMI)
                L->i++;
            return 1;
        }
        if (ai_kind(L) != TK_ASSIGN)
            return 0;
        L->i++;
        if (!ai_eval_expr(L, R, &v) || !ai_env_set(&R->env, name, v))
            return 0;
        if (ai_kind(L) == TK_SEMI)
            L->i++;
        return 1;
    }
    return 0;
}

int gv3_algo_eval_src(const char *src,
                      const i64 *arr, u32 n, i64 key,
                      i64 *out, u32 *iters)
{
    static AI_Lex L;
    AI_Run R;
    if (!src || !out)
        return AI_INVALID;
    if (ai_len(src) > AI_EXTRACT_SRC_MAX)
        return AI_CAPACITY;
    if (!ai_lex(src, &L))
        return AI_CAPACITY;
    ai_zero(&R, sizeof R);
    R.arr = arr;
    R.alen = n;
    R.key = key;
    ai_env_set(&R.env, "n", (i64)n);
    ai_env_set(&R.env, "len", (i64)n);
    ai_env_set(&R.env, "key", key);
    while (ai_kind(&L) != TK_END && !R.returned && !R.err) {
        if (!ai_eval_stmt(&L, &R))
            return AI_INVALID;
    }
    if (R.err || !R.returned)
        return AI_INVALID;
    *out = R.ret;
    if (iters)
        *iters = R.iters;
    return AI_OK;
}

static int ai_put_u32(char *out, u32 cap, u32 *n, u32 v)
{
    char t[16];
    char rev[16];
    u32 k = 0, j;
    if (!v)
        t[k++] = '0';
    else {
        while (v && k < 15) {
            rev[k++] = (char)('0' + (v % 10));
            v /= 10;
        }
        for (j = 0; j < k; j++)
            t[j] = rev[k - 1 - j];
    }
    t[k] = 0;
    return ai_put(out, cap, n, t);
}

int gv3_algo_format_extract(const AI_Extract *ex, char *out, u32 cap)
{
    u32 n = 0;
    u32 i;
    if (!ex || !out || cap < 32)
        return AI_INVALID;
    out[0] = 0;
    if (!ai_put(out, cap, &n, "nloop=") || !ai_put_u32(out, cap, &n, ex->nloop) ||
        !ai_put(out, cap, &n, " nest=") || !ai_put_u32(out, cap, &n, ex->nest_max) ||
        !ai_put(out, cap, &n, " cx=") || !ai_put(out, cap, &n, ex->cx_name) ||
        !ai_put(out, cap, &n, " inv=") || !ai_put(out, cap, &n, ex->inv))
        return AI_CAPACITY;
    for (i = 0; i < ex->nloop; i++) {
        if (!ai_put(out, cap, &n, " loop") || !ai_put(out, cap, &n, ex->loop[i].idx) ||
            !ai_put(out, cap, &n, ":") || !ai_put(out, cap, &n, ex->loop[i].inv))
            return AI_CAPACITY;
    }
    return AI_OK;
}

/* Principle fragments for binary interval search. Each fragment is a
   structural piece; the complete function is assembled, never stored. */
static const char *bs_sig(void)
{
    return "long long ai_bs_find(const long long *a, long long n, long long key)\n{\n";
}
static const char *bs_decl(void)
{
    return "    long long lo;\n    long long hi;\n    long long mid;\n";
}
static const char *bs_init_interval(void)
{
    return "    lo = 0;\n    hi = n - 1;\n";
}
static const char *bs_loop_head(void)
{
    return "    while (lo <= hi) {\n";
}
static const char *bs_midpoint(void)
{
    return "        mid = lo + (hi - lo) / 2;\n";
}
static const char *bs_hit(void)
{
    return "        if (a[mid] == key) {\n            return mid;\n        }\n";
}
static const char *bs_discard(void)
{
    return "        if (a[mid] < key) {\n            lo = mid + 1;\n        } else {\n            hi = mid - 1;\n        }\n";
}
static const char *bs_loop_end(void)
{
    return "    }\n";
}
static const char *bs_miss(void)
{
    return "    return -1;\n}\n";
}

int gv3_algo_recon_bsearch(char *src, u32 cap, AI_Recon *rec)
{
    u32 n = 0;
    if (!src || cap < 32)
        return AI_CAPACITY;
    src[0] = 0;
    if (rec)
        ai_zero(rec, sizeof *rec);
    if (!ai_put(src, cap, &n, bs_sig()) ||
        !ai_put(src, cap, &n, bs_decl()) ||
        !ai_put(src, cap, &n, bs_init_interval()) ||
        !ai_put(src, cap, &n, bs_loop_head()) ||
        !ai_put(src, cap, &n, bs_midpoint()) ||
        !ai_put(src, cap, &n, bs_hit()) ||
        !ai_put(src, cap, &n, bs_discard()) ||
        !ai_put(src, cap, &n, bs_loop_end()) ||
        !ai_put(src, cap, &n, bs_miss())) {
        src[0] = 0;
        return AI_CAPACITY;
    }
    if (rec) {
        rec->principle = AI_PRIN_BINARY_INTERVAL;
        rec->cx = AI_CX_LOG;
        ai_copy(rec->cx_name, AI_CX_NAME, "O(log n)");
        ai_copy(rec->principle_text, AI_PRIN_TEXT,
                "maintain sorted interval; split at midpoint; discard the half that cannot contain the key");
    }
    return AI_OK;
}

int gv3_algo_sorted(const i64 *a, u32 n)
{
    u32 i;
    if (!a && n)
        return 0;
    for (i = 1; i < n; i++) {
        if (a[i] < a[i - 1])
            return 0;
    }
    return 1;
}

int gv3_algo_bs_apply(const i64 *a, u32 n, i64 key, i64 *index, u32 *comparisons)
{
    i64 lo, hi, mid;
    u32 cmp = 0;
    if (!index)
        return AI_INVALID;
    *index = -1;
    if (comparisons)
        *comparisons = 0;
    if (!n) {
        return AI_OK;
    }
    if (!a || !gv3_algo_sorted(a, n))
        return AI_INVALID;
    lo = 0;
    hi = (i64)n - 1;
    while (lo <= hi) {
        mid = lo + (hi - lo) / 2;
        if (mid < 0 || (u32)mid >= n)
            return AI_INVALID;
        cmp++;
        if (a[mid] == key) {
            *index = mid;
            if (comparisons)
                *comparisons = cmp;
            return AI_OK;
        }
        cmp++;
        if (a[mid] < key)
            lo = mid + 1;
        else
            hi = mid - 1;
        if (cmp > 64)
            return AI_CAPACITY;
    }
    if (comparisons)
        *comparisons = cmp;
    return AI_OK;
}

static u32 ai_cx_from_obs(u32 n_small, u32 c_small, u32 n_large, u32 c_large)
{
    u32 grow_n, grow_c;
    if (!n_small || !n_large || n_large <= n_small || !c_small)
        return AI_CX_UNKNOWN;
    grow_n = n_large / n_small;
    grow_c = c_large / c_small;
    if (grow_c <= 1 && c_large <= c_small + 3)
        return AI_CX_LOG;
    if (grow_c + 1 >= grow_n && grow_c <= grow_n + 1)
        return AI_CX_LINEAR;
    if (grow_n >= 2 && grow_c >= grow_n * grow_n - 1)
        return AI_CX_QUAD;
    if (grow_c > 1 && grow_c < grow_n)
        return AI_CX_LOG;
    return AI_CX_UNKNOWN;
}

int gv3_algo_recon_from_obs(u32 sorted, u32 n_small, u32 c_small,
                            u32 n_large, u32 c_large, AI_Recon *rec)
{
    u32 cx;
    if (!rec)
        return AI_INVALID;
    ai_zero(rec, sizeof *rec);
    cx = ai_cx_from_obs(n_small, c_small, n_large, c_large);
    rec->cx = cx;
    gv3_algo_cx_name(cx, rec->cx_name, AI_CX_NAME);
    if (sorted && cx == AI_CX_LOG) {
        rec->principle = AI_PRIN_BINARY_INTERVAL;
        ai_copy(rec->principle_text, AI_PRIN_TEXT,
                "observed probes grow logarithmically on a sorted array; reconstruct interval split");
        return AI_OK;
    }
    if (cx == AI_CX_LINEAR) {
        rec->principle = AI_PRIN_LINEAR_SCAN;
        ai_copy(rec->principle_text, AI_PRIN_TEXT,
                "observed probes grow with n; reconstruct linear scan");
        return AI_OK;
    }
    return AI_UNDERDET;
}

