/* Bounded 1111X capability acquisition. Kernel32 only, no CRT.
   Induces a previously unseen unary affine, binary linear, or sequential
   reduce capability from verified observations, retains the unique fit,
   and reuses it on held-out queries without repeating the search.
   No held-out answers are stored. 1111X speedup is not claimed.
*/
#include "gv3_1111x.h"

#define X11_IMAX 0x7FFFFFFFFFFFFFFFll
#define X11_IMIN (-X11_IMAX - 1)

static X11Cap s_cap[X11_STORE_MAX];
static x11_u32 s_ncap;
static x11_u64 s_acq_us;
static x11_u64 s_reuse_us;
static x11_u64 s_acq_ns;
static x11_u64 s_reuse_ns;
static x11_u64 s_acq_ticks;
static x11_u64 s_reuse_ticks;
static x11_u64 s_qpc_freq;
static x11_u32 s_search_ops;
static x11_u32 s_was_reuse;

static void x11_zero(void *d, x11_u64 n)
{
    unsigned char *p = (unsigned char *)d;
    while (n--)
        *p++ = 0;
}

static void x11_copy(void *d, const void *s, x11_u64 n)
{
    unsigned char *dd = (unsigned char *)d;
    const unsigned char *ss = (const unsigned char *)s;
    while (n--)
        *dd++ = *ss++;
}

static x11_u32 x11_len(const char *s)
{
    x11_u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char x11_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int x11_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (x11_low(*a) != x11_low(*b))
            return 0;
        a++;
        b++;
    }
    return !*a && !*b;
}

static int x11_name_ok(const char *name)
{
    x11_u32 i, n;
    if (!name || !name[0])
        return 0;
    n = x11_len(name);
    if (n >= X11_NAME)
        return 0;
    for (i = 0; i < n; i++) {
        char c = x11_low(name[i]);
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return 1;
}

static void x11_norm(char *d, const char *s)
{
    x11_u32 i = 0;
    x11_zero(d, X11_NAME);
    while (s && *s && i + 1 < X11_NAME) {
        char c = x11_low(*s++);
        if (c == '_')
            c = '-';
        d[i++] = c;
    }
}

static x11_u64 x11_qpc_now(void)
{
    LARGE_INTEGER c, f;
    if (!QueryPerformanceFrequency(&f) || f.QuadPart <= 0)
        return 0;
    s_qpc_freq = (x11_u64)f.QuadPart;
    if (!QueryPerformanceCounter(&c) || c.QuadPart < 0)
        return 0;
    return (x11_u64)c.QuadPart;
}

static x11_u64 x11_ticks_to_ns(x11_u64 ticks)
{
    x11_u64 q, r;
    if (!s_qpc_freq)
        return 0;
    q = ticks / s_qpc_freq;
    r = ticks % s_qpc_freq;
    return q * 1000000000ull + (r * 1000000000ull) / s_qpc_freq;
}

static void x11_store_elapsed(x11_u64 t0, x11_u64 *ticks, x11_u64 *ns, x11_u64 *us)
{
    x11_u64 t1 = x11_qpc_now();
    x11_u64 dt;
    if (!t0 || !t1 || t1 < t0) {
        *ticks = 0;
        *ns = 0;
        *us = 0;
        return;
    }
    dt = t1 - t0;
    *ticks = dt;
    *ns = x11_ticks_to_ns(dt);
    *us = *ns / 1000ull;
}

static int x11_add(x11_i64 a, x11_i64 b, x11_i64 *out)
{
    if (!out)
        return 0;
    if (b > 0 && a > X11_IMAX - b)
        return 0;
    if (b < 0 && a < X11_IMIN - b)
        return 0;
    *out = a + b;
    return 1;
}

static int x11_sub(x11_i64 a, x11_i64 b, x11_i64 *out)
{
    if (!out)
        return 0;
    if (b > 0 && a < X11_IMIN + b)
        return 0;
    if (b < 0 && a > X11_IMAX + b)
        return 0;
    *out = a - b;
    return 1;
}

static int x11_mul(x11_i64 a, x11_i64 b, x11_i64 *out)
{
    x11_u64 ua, ub, lim, p;
    int neg;
    if (!out)
        return 0;
    if (!a || !b) {
        *out = 0;
        return 1;
    }
    neg = (a < 0) != (b < 0);
    ua = a < 0 ? (x11_u64)(-(a + 1)) + 1ull : (x11_u64)a;
    ub = b < 0 ? (x11_u64)(-(b + 1)) + 1ull : (x11_u64)b;
    lim = neg ? 0x8000000000000000ull : 0x7FFFFFFFFFFFFFFFull;
    if (ub && ua > lim / ub)
        return 0;
    p = ua * ub;
    if (!neg)
        *out = (x11_i64)p;
    else if (p == 0x8000000000000000ull)
        *out = X11_IMIN;
    else
        *out = -(x11_i64)p;
    return 1;
}

static int x11_div_exact(x11_i64 num, x11_i64 den, x11_i64 *out)
{
    if (!out || !den)
        return 0;
    if (num == X11_IMIN && den == -1)
        return 0;
    if (num % den)
        return 0;
    *out = num / den;
    return 1;
}

static int x11_xor(x11_i64 a, x11_i64 b, x11_i64 *out)
{
    if (!out)
        return 0;
    *out = a ^ b;
    return 1;
}

static int find_cap(const char *name)
{
    char n[X11_NAME];
    x11_u32 i;
    if (!x11_name_ok(name))
        return -1;
    x11_norm(n, name);
    for (i = 0; i < s_ncap; i++) {
        if (x11_ieq(s_cap[i].name, n))
            return (int)i;
    }
    return -1;
}

static int obs_verified(const X11Obs *obs, x11_u32 n)
{
    x11_u32 i;
    if (!obs || !n || n > X11_OBS_MAX)
        return 0;
    for (i = 0; i < n; i++) {
        if (!obs[i].verified)
            return 0;
    }
    return 1;
}

static int seq_same(const X11Obs *a, const X11Obs *b)
{
    x11_u32 i;
    if (a->n != b->n)
        return 0;
    for (i = 0; i < a->n; i++) {
        if (a->v[i] != b->v[i])
            return 0;
    }
    return 1;
}

static int detect_conflict(x11_u32 kind, const X11Obs *obs, x11_u32 n)
{
    x11_u32 i, j;
    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            if (kind == X11_KIND_UNARY) {
                if (obs[i].x == obs[j].x && obs[i].out != obs[j].out)
                    return 1;
            } else if (kind == X11_KIND_BINARY) {
                if (obs[i].x == obs[j].x && obs[i].z == obs[j].z && obs[i].out != obs[j].out)
                    return 1;
            } else if (kind == X11_KIND_SEQ) {
                if (seq_same(&obs[i], &obs[j]) && obs[i].out != obs[j].out)
                    return 1;
            }
        }
    }
    return 0;
}

static int apply_unary(const X11Cap *c, x11_i64 x, x11_i64 *out)
{
    x11_i64 t;
    if (!c || !out)
        return X11_INVALID;
    if (!x11_mul(c->a, x, &t) || !x11_add(t, c->b, out))
        return X11_OVERFLOW;
    return X11_OK;
}

static int apply_binary(const X11Cap *c, x11_i64 x, x11_i64 z, x11_i64 *out)
{
    x11_i64 t, u, v;
    if (!c || !out)
        return X11_INVALID;
    if (!x11_mul(c->p, x, &t) || !x11_mul(c->q, z, &u) || !x11_add(t, u, &v) || !x11_add(v, c->r, out))
        return X11_OVERFLOW;
    return X11_OK;
}

static int apply_reduce(x11_u32 red, const x11_i64 *v, x11_u32 n, x11_i64 *out)
{
    x11_u32 i;
    x11_i64 acc;
    if (!v || !n || n > X11_SEQ_MAX || !out)
        return X11_INVALID;
    acc = v[0];
    for (i = 1; i < n; i++) {
        if (red == X11_RED_SUM) {
            if (!x11_add(acc, v[i], &acc))
                return X11_OVERFLOW;
        } else if (red == X11_RED_PROD) {
            if (!x11_mul(acc, v[i], &acc))
                return X11_OVERFLOW;
        } else if (red == X11_RED_MIN) {
            if (v[i] < acc)
                acc = v[i];
        } else if (red == X11_RED_MAX) {
            if (v[i] > acc)
                acc = v[i];
        } else if (red == X11_RED_XOR) {
            if (!x11_xor(acc, v[i], &acc))
                return X11_OVERFLOW;
        } else {
            return X11_UNSUPPORTED;
        }
    }
    *out = acc;
    return X11_OK;
}

static int apply_seq(const X11Cap *c, const x11_i64 *v, x11_u32 n, x11_i64 *out)
{
    if (!c)
        return X11_INVALID;
    return apply_reduce(c->reduce, v, n, out);
}

static int apply_obs(const X11Cap *c, x11_u32 kind, const X11Obs *o, x11_i64 *got)
{
    if (!c || !o || !got)
        return X11_INVALID;
    if (kind == X11_KIND_UNARY)
        return apply_unary(c, o->x, got);
    if (kind == X11_KIND_BINARY)
        return apply_binary(c, o->x, o->z, got);
    if (kind == X11_KIND_SEQ) {
        if (!o->n)
            return X11_INVALID;
        return apply_seq(c, o->v, o->n, got);
    }
    return X11_UNSUPPORTED;
}

static int induce_unary(const X11Obs *obs, x11_u32 n, X11Cap *c)
{
    x11_u32 i, j;
    x11_i64 dx, dy, a, b, t, got;
    int found = 0;
    if (n < X11_LEARN_MIN_UNARY)
        return X11_UNDERDET;
    for (i = 0; i < n && !found; i++) {
        for (j = i + 1; j < n; j++) {
            s_search_ops++;
            if (!x11_sub(obs[j].x, obs[i].x, &dx) || !x11_sub(obs[j].out, obs[i].out, &dy))
                return X11_OVERFLOW;
            if (!dx)
                continue;
            if (!x11_div_exact(dy, dx, &a))
                continue;
            if (!x11_mul(a, obs[i].x, &t) || !x11_sub(obs[i].out, t, &b))
                return X11_OVERFLOW;
            c->a = a;
            c->b = b;
            found = 1;
            break;
        }
    }
    if (!found)
        return X11_UNDERDET;
    for (i = 0; i < n; i++) {
        s_search_ops++;
        if (apply_unary(c, obs[i].x, &got) != X11_OK)
            return X11_OVERFLOW;
        if (got != obs[i].out)
            return X11_UNSUPPORTED;
    }
    return X11_OK;
}

static int induce_binary(const X11Obs *obs, x11_u32 n, X11Cap *c)
{
    x11_u32 i, j, k;
    int found = 0;
    if (n < X11_LEARN_MIN_BINARY)
        return X11_UNDERDET;
    for (i = 0; i < n && !found; i++) {
        for (j = i + 1; j < n && !found; j++) {
            for (k = j + 1; k < n; k++) {
                x11_i64 dx2, dz2, dy2, dx3, dz3, dy3;
                x11_i64 det, np, nq, p, q, r, t, u;
                s_search_ops++;
                if (!x11_sub(obs[j].x, obs[i].x, &dx2) || !x11_sub(obs[j].z, obs[i].z, &dz2) ||
                    !x11_sub(obs[j].out, obs[i].out, &dy2) || !x11_sub(obs[k].x, obs[i].x, &dx3) ||
                    !x11_sub(obs[k].z, obs[i].z, &dz3) || !x11_sub(obs[k].out, obs[i].out, &dy3))
                    return X11_OVERFLOW;
                if (!x11_mul(dx2, dz3, &t) || !x11_mul(dx3, dz2, &u) || !x11_sub(t, u, &det))
                    return X11_OVERFLOW;
                if (!det)
                    continue;
                if (!x11_mul(dy2, dz3, &t) || !x11_mul(dy3, dz2, &u) || !x11_sub(t, u, &np))
                    return X11_OVERFLOW;
                if (!x11_mul(dx2, dy3, &t) || !x11_mul(dx3, dy2, &u) || !x11_sub(t, u, &nq))
                    return X11_OVERFLOW;
                if (!x11_div_exact(np, det, &p) || !x11_div_exact(nq, det, &q))
                    continue;
                if (!x11_mul(p, obs[i].x, &t) || !x11_mul(q, obs[i].z, &u) || !x11_add(t, u, &t) ||
                    !x11_sub(obs[i].out, t, &r))
                    return X11_OVERFLOW;
                c->p = p;
                c->q = q;
                c->r = r;
                found = 1;
                break;
            }
        }
    }
    if (!found)
        return X11_UNDERDET;
    for (i = 0; i < n; i++) {
        x11_i64 got;
        s_search_ops++;
        if (apply_binary(c, obs[i].x, obs[i].z, &got) != X11_OK)
            return X11_OVERFLOW;
        if (got != obs[i].out)
            return X11_UNSUPPORTED;
    }
    return X11_OK;
}

static int induce_seq(const X11Obs *obs, x11_u32 n, X11Cap *c)
{
    x11_u32 red, i, hits, winner;
    x11_i64 got;
    int rc;
    if (n < X11_LEARN_MIN_SEQ)
        return X11_UNDERDET;
    for (i = 0; i < n; i++) {
        if (!obs[i].n || obs[i].n > X11_SEQ_MAX)
            return X11_INVALID;
    }
    hits = 0;
    winner = X11_RED_NONE;
    for (red = X11_RED_SUM; red <= X11_RED_XOR; red++) {
        x11_u32 fit = 1;
        for (i = 0; i < n; i++) {
            s_search_ops++;
            rc = apply_reduce(red, obs[i].v, obs[i].n, &got);
            if (rc == X11_OVERFLOW)
                return X11_OVERFLOW;
            if (rc != X11_OK || got != obs[i].out) {
                fit = 0;
                break;
            }
        }
        if (fit) {
            hits++;
            winner = red;
        }
    }
    if (hits == 0)
        return X11_UNSUPPORTED;
    if (hits != 1)
        return X11_UNDERDET;
    c->reduce = winner;
    return X11_OK;
}

void gv3_1111x_clear(void)
{
    x11_zero(s_cap, sizeof s_cap);
    s_ncap = 0;
    s_acq_us = 0;
    s_reuse_us = 0;
    s_acq_ns = 0;
    s_reuse_ns = 0;
    s_acq_ticks = 0;
    s_reuse_ticks = 0;
    s_search_ops = 0;
    s_was_reuse = 0;
}

int gv3_1111x_acquire(const char *name, x11_u32 kind, const X11Obs *obs, x11_u32 n)
{
    X11Cap tmp;
    char nn[X11_NAME];
    int id, rc;
    x11_u64 t0;
    s_search_ops = 0;
    s_was_reuse = 0;
    t0 = x11_qpc_now();
    if (!x11_name_ok(name) || !obs)
        return X11_INVALID;
    if (kind != X11_KIND_UNARY && kind != X11_KIND_BINARY && kind != X11_KIND_SEQ)
        return X11_UNSUPPORTED;
    if (!n || n > X11_OBS_MAX)
        return X11_INVALID;
    if (!obs_verified(obs, n))
        return X11_UNVERIFIED;
    if (detect_conflict(kind, obs, n))
        return X11_CONFLICT;
    x11_zero(&tmp, sizeof tmp);
    if (kind == X11_KIND_UNARY)
        rc = induce_unary(obs, n, &tmp);
    else if (kind == X11_KIND_BINARY)
        rc = induce_binary(obs, n, &tmp);
    else
        rc = induce_seq(obs, n, &tmp);
    if (rc != X11_OK)
        return rc;
    x11_norm(nn, name);
    id = find_cap(nn);
    if (id < 0) {
        if (s_ncap >= X11_STORE_MAX)
            return X11_CAPACITY;
        id = (int)s_ncap++;
    } else if (s_cap[id].verified) {
        if (s_cap[id].kind != kind)
            return X11_CONFLICT;
        if (kind == X11_KIND_UNARY && (s_cap[id].a != tmp.a || s_cap[id].b != tmp.b))
            return X11_CONFLICT;
        if (kind == X11_KIND_BINARY &&
            (s_cap[id].p != tmp.p || s_cap[id].q != tmp.q || s_cap[id].r != tmp.r))
            return X11_CONFLICT;
        if (kind == X11_KIND_SEQ && s_cap[id].reduce != tmp.reduce)
            return X11_CONFLICT;
    }
    x11_copy(&s_cap[id], &tmp, sizeof tmp);
    x11_copy(s_cap[id].name, nn, X11_NAME);
    s_cap[id].kind = kind;
    s_cap[id].verified = 1;
    s_cap[id].examples = n;
    x11_store_elapsed(t0, &s_acq_ticks, &s_acq_ns, &s_acq_us);
    return X11_OK;
}

static int reuse_ready(const char *name, x11_u32 kind, int *id)
{
    int i;
    s_search_ops = 0;
    s_was_reuse = 1;
    if (!id)
        return X11_INVALID;
    i = find_cap(name);
    if (i < 0)
        return X11_GAP;
    if (!s_cap[i].verified)
        return X11_UNVERIFIED;
    if (s_cap[i].kind != kind)
        return X11_UNSUPPORTED;
    *id = i;
    return X11_OK;
}

int gv3_1111x_reuse_unary(const char *name, x11_i64 x, x11_i64 *out)
{
    int id, rc;
    x11_u64 t0 = x11_qpc_now();
    rc = reuse_ready(name, X11_KIND_UNARY, &id);
    if (rc != X11_OK)
        return rc;
    rc = apply_unary(&s_cap[id], x, out);
    x11_store_elapsed(t0, &s_reuse_ticks, &s_reuse_ns, &s_reuse_us);
    return rc;
}

int gv3_1111x_reuse_binary(const char *name, x11_i64 x, x11_i64 z, x11_i64 *out)
{
    int id, rc;
    x11_u64 t0 = x11_qpc_now();
    rc = reuse_ready(name, X11_KIND_BINARY, &id);
    if (rc != X11_OK)
        return rc;
    rc = apply_binary(&s_cap[id], x, z, out);
    x11_store_elapsed(t0, &s_reuse_ticks, &s_reuse_ns, &s_reuse_us);
    return rc;
}

int gv3_1111x_reuse_seq(const char *name, const x11_i64 *v, x11_u32 n, x11_i64 *out)
{
    int id, rc;
    x11_u64 t0 = x11_qpc_now();
    rc = reuse_ready(name, X11_KIND_SEQ, &id);
    if (rc != X11_OK)
        return rc;
    rc = apply_seq(&s_cap[id], v, n, out);
    x11_store_elapsed(t0, &s_reuse_ticks, &s_reuse_ns, &s_reuse_us);
    return rc;
}

int gv3_1111x_check(const char *name, x11_u32 kind, const X11Obs *obs, x11_u32 n)
{
    int id;
    x11_u32 i;
    x11_i64 got;
    int rc;
    if (!obs || !n || n > X11_OBS_MAX)
        return X11_INVALID;
    if (kind != X11_KIND_UNARY && kind != X11_KIND_BINARY && kind != X11_KIND_SEQ)
        return X11_UNSUPPORTED;
    if (!obs_verified(obs, n))
        return X11_UNVERIFIED;
    if (detect_conflict(kind, obs, n))
        return X11_CONFLICT;
    id = find_cap(name);
    if (id < 0)
        return X11_GAP;
    if (!s_cap[id].verified)
        return X11_UNVERIFIED;
    if (s_cap[id].kind != kind)
        return X11_UNSUPPORTED;
    for (i = 0; i < n; i++) {
        rc = apply_obs(&s_cap[id], kind, &obs[i], &got);
        if (rc != X11_OK)
            return rc;
        if (got != obs[i].out)
            return X11_HOLDOUT;
    }
    return X11_OK;
}

x11_u32 gv3_1111x_verified(const char *name)
{
    int id = find_cap(name);
    if (id < 0)
        return 0;
    return s_cap[id].verified ? 1u : 0u;
}

x11_u32 gv3_1111x_count(void)
{
    return s_ncap;
}

x11_u64 gv3_1111x_last_acquire_us(void)
{
    return s_acq_us;
}

x11_u64 gv3_1111x_last_reuse_us(void)
{
    return s_reuse_us;
}

x11_u64 gv3_1111x_last_acquire_ns(void)
{
    return s_acq_ns;
}

x11_u64 gv3_1111x_last_reuse_ns(void)
{
    return s_reuse_ns;
}

x11_u64 gv3_1111x_last_acquire_ticks(void)
{
    return s_acq_ticks;
}

x11_u64 gv3_1111x_last_reuse_ticks(void)
{
    return s_reuse_ticks;
}

x11_u64 gv3_1111x_qpc_freq(void)
{
    if (!s_qpc_freq)
        (void)x11_qpc_now();
    return s_qpc_freq;
}

x11_u32 gv3_1111x_last_search_ops(void)
{
    return s_search_ops;
}

x11_u32 gv3_1111x_last_was_reuse(void)
{
    return s_was_reuse;
}

int gv3_1111x_cap(const char *name, X11Cap *out)
{
    int id;
    if (!out)
        return X11_INVALID;
    id = find_cap(name);
    if (id < 0)
        return X11_GAP;
    x11_copy(out, &s_cap[id], sizeof *out);
    return X11_OK;
}

const char *gv3_1111x_kind_name(x11_u32 kind)
{
    if (kind == X11_KIND_UNARY)
        return "unary-affine";
    if (kind == X11_KIND_BINARY)
        return "binary-linear";
    if (kind == X11_KIND_SEQ)
        return "seq-reduce";
    return "unsupported";
}

const char *gv3_1111x_reduce_name(x11_u32 reduce)
{
    if (reduce == X11_RED_SUM)
        return "sum";
    if (reduce == X11_RED_PROD)
        return "prod";
    if (reduce == X11_RED_MIN)
        return "min";
    if (reduce == X11_RED_MAX)
        return "max";
    if (reduce == X11_RED_XOR)
        return "xor";
    return "none";
}
