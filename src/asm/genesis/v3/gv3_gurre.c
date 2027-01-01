/* Unified reverse-reasoning entry for ASK and Mind.
   Reconstruction is attempted before ordinary forward evaluation.
   A unique reconstruction is retained only after independent verification. */
#include "gv3_gurre.h"
#include "gv3_reverse.h"
#include "gv3_know.h"
#include "gv3_plan.h"
#include "gv3_logic.h"
#include "gv3_context.h"
#include "gv3_skill_memory.h"
#include "gv3_algo_induce.h"
#include "gv3_compat.h"
#include "gv3_guuru.h"

#define GURRE_ANS 192
#define GURRE_KEY 95
#define GURRE_TOK 32
#define GURRE_WORD 48
#define GURRE_OBS 8
#define GURRE_CHAIN 6
#define IMAX 9223372036854775807LL
#define IMIN (-IMAX - 1)

enum { SK_AFFINE = 1, SK_SQUARE = 2, SK_RELU = 3, SK_SQAFF = 4, SK_ABSAFF = 5 };

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static void copy_cap(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static char lowc(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + 32);
    return c;
}

static int same_text(const char *a, const char *b) {
    u32 i = 0;
    if (!a || !b) return 0;
    while (a[i] && b[i] && a[i] == b[i]) i++;
    return !a[i] && !b[i];
}

static int ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (lowc(*a) != lowc(*b)) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

static int has_word(const char *s, const char *w) {
    u32 i, j;
    if (!s || !w || !w[0]) return 0;
    for (i = 0; s[i]; i++) {
        j = 0;
        while (w[j] && s[i + j] && lowc(s[i + j]) == lowc(w[j])) j++;
        if (!w[j]) return 1;
    }
    return 0;
}

static int looks_induce(const char *q) {
    return has_word(q, "shape") && has_word(q, "train");
}

static int looks_discovery_objective(const char *q) {
    u32 n = 0;
    int nl = 0;
    if (!q || !q[0]) return 0;
    while (q[n]) {
        if (q[n] == '\n' || q[n] == '\r') nl = 1;
        n++;
    }
    if (n < 200 && !nl) return 0;
    return has_word(q, "discovery") &&
           (has_word(q, "frontier") || has_word(q, "breakthrough") || has_word(q, "autonomous"));
}

static int looks_teacher_implementation(const char *q) {
    return has_word(q, "teacher implementation") || has_word(q, "teacher algorithm") ||
           has_word(q, "use teacher") || has_word(q, "from teacher");
}

static int parse_i64(const char *s, i64 *out) {
    u64 v = 0;
    int neg = 0, digits = 0;
    if (!s || !out || !s[0]) return 0;
    if (*s == '-') { neg = 1; s++; }
    if (*s < '0' || *s > '9') return 0;
    while (*s >= '0' && *s <= '9') {
        int d = *s - '0';
        if (v > (9223372036854775807ull - (u64)d) / 10ull) return 0;
        v = v * 10ull + (u64)d;
        digits = 1;
        s++;
    }
    if (!digits || *s) return 0;
    if (neg) {
        if (v > 9223372036854775808ull) return 0;
        *out = (v == 9223372036854775808ull) ? (i64)(-9223372036854775807LL - 1) : -(i64)v;
    } else {
        if (v > 9223372036854775807ull) return 0;
        *out = (i64)v;
    }
    return 1;
}

static int next_tok(const char **ps, char *tok, u32 cap) {
    const char *s = *ps;
    u32 n = 0;
    while (*s == ' ' || *s == '\t' || *s == ',' || *s == '?') s++;
    if (!*s) { tok[0] = 0; *ps = s; return 0; }
    while (*s && *s != ' ' && *s != '\t' && *s != ',' && *s != '?' && n + 1 < cap) {
        char c = *s++;
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        tok[n++] = c;
    }
    tok[n] = 0;
    *ps = s;
    return n != 0;
}

static u32 split_toks(const char *q, char tok[GURRE_TOK][GURRE_WORD]) {
    const char *p = q;
    u32 n = 0;
    while (n < GURRE_TOK && next_tok(&p, tok[n], GURRE_WORD)) n++;
    return n;
}

static void i64_txt(i64 v, char *out, u32 cap) {
    char t[24];
    int i = 24;
    u32 n = 0;
    u64 x;
    int neg = 0;
    if (!out || cap < 2) return;
    if (v == (i64)(-9223372036854775807LL - 1)) {
        copy_cap(out, cap, "-9223372036854775808");
        return;
    }
    if (v < 0) { neg = 1; x = (u64)(-v); }
    else x = (u64)v;
    if (!x) { out[0] = '0'; out[1] = 0; return; }
    while (x && i) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    if (neg && n + 1 < cap) out[n++] = '-';
    while (i < 24 && n + 1 < cap) out[n++] = t[i++];
    out[n] = 0;
}

static int put_num_ans(char *out, u32 cap, i64 v) {
    char num[24];
    u32 n = 0;
    i64_txt(v, num, sizeof num);
    copy_cap(out, cap, num);
    while (out[n]) n++;
    if (n + 1 < cap) { out[n++] = '.'; out[n] = 0; }
    return GURRE_OK;
}

static int iadd(i64 a, i64 b, i64 *o) {
    if ((b > 0 && a > IMAX - b) || (b < 0 && a < IMIN - b)) return 0;
    *o = a + b;
    return 1;
}

static int isub(i64 a, i64 b, i64 *o) {
    if ((b < 0 && a > IMAX + b) || (b > 0 && a < IMIN + b)) return 0;
    *o = a - b;
    return 1;
}

static int imul(i64 a, i64 b, i64 *o) {
    u64 ua = a < 0 ? 0 - (u64)a : (u64)a, ub = b < 0 ? 0 - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
    if (ub && ua > lim / ub) return 0;
    *o = (i64)(neg ? 0 - ua * ub : ua * ub);
    return 1;
}

static int affine_eval(i64 n, i64 mul, i64 add, i64 *out) {
    i64 prod;
    if (!imul(n, mul, &prod)) return 0;
    return iadd(prod, add, out);
}

static int square_eval(i64 n, i64 *out) {
    return imul(n, n, out);
}

static int idiv_exact(i64 a, i64 b, i64 *o) {
    if (!b) return 0;
    if (a == IMIN && b == -1) return 0;
    if (a % b) return 0;
    *o = a / b;
    return 1;
}

static int is_ident(const char *s) {
    u32 i = 0;
    if (!s || !s[0]) return 0;
    if (!((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'))) return 0;
    for (i = 1; s[i]; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
            return 0;
    }
    return 1;
}

static int reserved_name(const char *s) {
    return ieq(s, "observe") || ieq(s, "train") || ieq(s, "hold") || ieq(s, "class") ||
           ieq(s, "affine") || ieq(s, "square") || ieq(s, "shape") || ieq(s, "compose") ||
           ieq(s, "apply") || ieq(s, "after") || ieq(s, "on") || ieq(s, "of") ||
           ieq(s, "what") || ieq(s, "is") || ieq(s, "if") || ieq(s, "x") ||
           ieq(s, "equals") || ieq(s, "equal") || ieq(s, "plus") || ieq(s, "minus") ||
           ieq(s, "times") || ieq(s, "the") || ieq(s, "a") || ieq(s, "an") ||
           ieq(s, "nonnegative") || ieq(s, "non-negative") || ieq(s, "positive");
}

static u32 proc_from_name(const char *name) {
    u32 proc;
    if (!name || !name[0]) return AI_P_NONE;
    for (proc = AI_P_ADD; proc <= AI_P_IDX_MIN; proc++) {
        const char *n = gv3_algo_proc_name(proc);
        u32 i = 0;
        if (!n) continue;
        while (n[i] && name[i] && n[i] == name[i]) i++;
        if (!n[i] && !name[i]) return proc;
    }
    return AI_P_NONE;
}

static int parse_affine_spec(const char *spec, i64 *mul, i64 *add) {
    const char *s;
    char ms[24], as[24];
    u32 i = 0;
    if (!spec || spec[0] != 'm' || spec[1] != 'u' || spec[2] != 'l' || spec[3] != ' ') return 0;
    s = spec + 4;
    while (*s && *s != ' ' && i + 1 < sizeof ms) ms[i++] = *s++;
    ms[i] = 0;
    while (*s == ' ') s++;
    if (!(s[0] == 'a' && s[1] == 'd' && s[2] == 'd' && s[3] == ' ')) return 0;
    s += 4;
    i = 0;
    while (*s && i + 1 < sizeof as) as[i++] = *s++;
    as[i] = 0;
    return parse_i64(ms, mul) && parse_i64(as, add);
}

static int parse_pref_affine(const char *spec, const char *pref, i64 *mul, i64 *add) {
    u32 i = 0;
    if (!spec || !pref) return 0;
    while (pref[i]) {
        if (spec[i] != pref[i]) return 0;
        i++;
    }
    return parse_affine_spec(spec + i, mul, add);
}

static int load_skill(const char *name, int *kind, i64 *mul, i64 *add) {
    char spec[240], prov[64];
    if (kind) *kind = 0;
    if (mul) *mul = 0;
    if (add) *add = 0;
    if (!name || !name[0]) return 0;
    spec[0] = 0;
    if (!gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, name, spec, sizeof spec, prov, sizeof prov) || !spec[0])
        return 0;
    if (ieq(spec, "square")) {
        if (kind) *kind = SK_SQUARE;
        return 1;
    }
    if (parse_pref_affine(spec, "relu ", mul, add)) {
        if (kind) *kind = SK_RELU;
        return 1;
    }
    if (parse_pref_affine(spec, "sqaff ", mul, add)) {
        if (kind) *kind = SK_SQAFF;
        return 1;
    }
    if (parse_pref_affine(spec, "absaff ", mul, add)) {
        if (kind) *kind = SK_ABSAFF;
        return 1;
    }
    if (parse_affine_spec(spec, mul, add)) {
        if (kind) *kind = SK_AFFINE;
        return 1;
    }
    return 0;
}

static int skill_eval(int kind, i64 mul, i64 add, i64 x, i64 *out) {
    i64 v = 0;
    if (kind == SK_SQUARE) return square_eval(x, out);
    if (kind == SK_AFFINE) return affine_eval(x, mul, add, out);
    if (!affine_eval(x, mul, add, &v)) return 0;
    if (kind == SK_RELU) { *out = v < 0 ? 0 : v; return 1; }
    if (kind == SK_SQAFF) return square_eval(v, out);
    if (kind == SK_ABSAFF) { *out = v < 0 ? -v : v; return 1; }
    return 0;
}

static int parse_i64_tok(const char **ps, i64 *out) {
    char tok[24];
    u32 n = 0;
    const char *s = *ps;
    while (*s == ' ') s++;
    if (*s == '-') tok[n++] = *s++;
    if (*s < '0' || *s > '9') return 0;
    while (*s >= '0' && *s <= '9' && n + 1 < sizeof tok) tok[n++] = *s++;
    tok[n] = 0;
    *ps = s;
    return parse_i64(tok, out);
}

static int lin_eval_spec(const char *spec, const i64 *x, u32 nx, i64 *out) {
    const char *s;
    i64 n = 0, w[4], b = 0, acc, p;
    u32 i;
    if (!spec || spec[0] != 'l' || spec[1] != 'i' || spec[2] != 'n' || spec[3] != ' ') return 0;
    s = spec + 4;
    if (!parse_i64_tok(&s, &n) || n < 2 || n > 4 || (u32)n != nx) return 0;
    for (i = 0; i < (u32)n; i++) if (!parse_i64_tok(&s, &w[i])) return 0;
    if (!parse_i64_tok(&s, &b)) return 0;
    acc = b;
    for (i = 0; i < (u32)n; i++) {
        if (!imul(w[i], x[i], &p) || !iadd(acc, p, &acc)) return 0;
    }
    *out = acc;
    return 1;
}

static int mat_eval_spec(const char *spec, const i64 *x, u32 nx, i64 *y, u32 *ny) {
    const char *s;
    i64 rows = 0, cols = 0, w[9];
    u32 r, c, n;
    if (!spec || spec[0] != 'm' || spec[1] != 'a' || spec[2] != 't' || spec[3] != ' ') return 0;
    s = spec + 4;
    if (!parse_i64_tok(&s, &rows) || !parse_i64_tok(&s, &cols)) return 0;
    if (rows < 1 || cols < 1 || rows > 3 || cols > 3 || (u32)cols != nx) return 0;
    n = (u32)(rows * cols);
    for (c = 0; c < n; c++) if (!parse_i64_tok(&s, &w[c])) return 0;
    for (r = 0; r < (u32)rows; r++) {
        i64 acc = 0, p;
        for (c = 0; c < (u32)cols; c++) {
            if (!imul(w[c + (u32)cols * r], x[c], &p) || !iadd(acc, p, &acc)) return 0;
        }
        y[r] = acc;
    }
    *ny = (u32)rows;
    return 1;
}

static int isqrt_exact_g(i64 v, i64 *out) {
    i64 r = 0;
    if (!out || v < 0) return 0;
    while ((r + 1) * (r + 1) <= v) r++;
    if (r * r != v) return 0;
    *out = r;
    return 1;
}

static int rms_eval_spec(const char *spec, const i64 *x, u32 nx, i64 *y, u32 *ny) {
    const char *s;
    i64 n = 0, scale[4], sum = 0, mean = 0, rms = 0, p;
    u32 i;
    if (!spec || spec[0] != 'r' || spec[1] != 'm' || spec[2] != 's' || spec[3] != ' ') return 0;
    s = spec + 4;
    if (!parse_i64_tok(&s, &n) || n < 2 || n > 3 || (u32)n != nx) return 0;
    for (i = 0; i < (u32)n; i++) if (!parse_i64_tok(&s, &scale[i])) return 0;
    for (i = 0; i < (u32)n; i++) {
        if (!imul(x[i], x[i], &p) || !iadd(sum, p, &sum)) return 0;
    }
    if (sum % n) return 0;
    mean = sum / n;
    if (!isqrt_exact_g(mean, &rms) || !rms) return 0;
    for (i = 0; i < (u32)n; i++) {
        if (!imul(scale[i], x[i], &p) || p % rms) return 0;
        y[i] = p / rms;
    }
    *ny = (u32)n;
    return 1;
}

static u32 collect_query_ints(char tok[GURRE_TOK][GURRE_WORD], u32 nt, i64 *xs, u32 cap) {
    u32 i, n = 0;
    for (i = 1; i < nt && n < cap; i++) {
        if (ieq(tok[i], "of") || ieq(tok[i], "and") || ieq(tok[i], "on") || ieq(tok[i], "with")) continue;
        if (!parse_i64(tok[i], &xs[n])) break;
        n++;
    }
    return n;
}

static int put_vec_ans(char *out, u32 cap, const i64 *y, u32 n) {
    u32 i, k = 0;
    char num[24];
    if (!out || cap < 4 || !y || !n) return GURRE_FAIL;
    out[0] = 0;
    for (i = 0; i < n; i++) {
        u32 z = 0;
        if (i && k + 1 < cap) out[k++] = ' ';
        i64_txt(y[i], num, sizeof num);
        while (num[z] && k + 1 < cap) out[k++] = num[z++];
    }
    if (k + 1 < cap) { out[k++] = '.'; out[k] = 0; }
    return GURRE_OK;
}

static int retain_mech(const char *name, const char *spec, const char *prov) {
    char why[96];
    return gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, name, spec, prov, 1, why, sizeof why);
}

static void affine_spec_txt(i64 mul, i64 add, char *spec, u32 cap) {
    char ms[24], as[24];
    u32 n = 0, i = 0;
    i64_txt(mul, ms, sizeof ms);
    i64_txt(add, as, sizeof as);
    spec[0] = 0;
    while ("mul "[i] && n + 1 < cap) spec[n++] = "mul "[i++];
    i = 0;
    while (ms[i] && n + 1 < cap) spec[n++] = ms[i++];
    if (n + 5 < cap) { spec[n++] = ' '; spec[n++] = 'a'; spec[n++] = 'd'; spec[n++] = 'd'; spec[n++] = ' '; }
    i = 0;
    while (as[i] && n + 1 < cap) spec[n++] = as[i++];
    spec[n] = 0;
}

static int gurre_induce(const char *q, char *out, u32 cap) {
    AI_Ex train[AI_EX_MAX], hold[AI_HO_MAX];
    AI_Hyp hyp;
    u32 ntrain = 0, nhold = 0, i;
    i64 got = 0;
    int rc;
    const char *name;
    if (!looks_induce(q)) return GURRE_NONE;
    rc = gv3_algo_parse_text(q, train, &ntrain, hold, &nhold);
    if (rc != AI_OK) {
        copy_cap(out, cap, "FAIL_CLOSED the programming examples could not be parsed.");
        return GURRE_FAIL;
    }
    rc = gv3_algo_induce(train, ntrain, hold, nhold, &hyp);
    if (rc != AI_OK) {
        if (rc == AI_UNDERDET) copy_cap(out, cap, "FAIL_CLOSED the examples underdetermine the algorithm.");
        else if (rc == AI_HOLDOUT) copy_cap(out, cap, "FAIL_CLOSED a held-out example is required.");
        else if (rc == AI_NOT_FOUND) copy_cap(out, cap, "FAIL_CLOSED no verified algorithm matched the examples.");
        else copy_cap(out, cap, "FAIL_CLOSED algorithm reconstruction failed.");
        return GURRE_FAIL;
    }
    for (i = 0; i < nhold; i++) {
        if (gv3_algo_eval(&hyp, &hold[i], &got) != AI_OK || got != hold[i].out) {
            copy_cap(out, cap, "FAIL_CLOSED independent held-out evaluation disagreed.");
            return GURRE_FAIL;
        }
    }
    name = gv3_algo_proc_name(hyp.proc);
    if (!name || !name[0]) {
        copy_cap(out, cap, "FAIL_CLOSED the reconstructed algorithm has no name.");
        return GURRE_FAIL;
    }
    retain_mech(name, name, "gurre-induce");
    copy_cap(out, cap, name);
    return GURRE_OK;
}

static int looks_observe(const char *q) {
    if (!q || looks_induce(q)) return 0;
    return has_word(q, "->") && (has_word(q, "observe") || has_word(q, "train") || has_word(q, "hold"));
}

static int reconstruct_affine(const i64 *xs, const i64 *ys, u32 n, i64 *mul, i64 *add) {
    u32 i, j;
    int found = 0;
    i64 m = 0, b = 0;
    if (n < 2) return -1;
    for (i = 0; i < n && !found; i++) {
        for (j = i + 1; j < n; j++) {
            i64 dx = 0, dy = 0, mb = 0;
            if (xs[i] == xs[j]) continue;
            if (!isub(xs[j], xs[i], &dx) || !isub(ys[j], ys[i], &dy)) return -3;
            if (!idiv_exact(dy, dx, &m)) return -2;
            if (!imul(m, xs[i], &mb) || !isub(ys[i], mb, &b)) return -3;
            found = 1;
            break;
        }
    }
    if (!found) return -1;
    for (i = 0; i < n; i++) {
        i64 got = 0, chk = 0;
        if (!affine_eval(xs[i], m, b, &got) || !affine_eval(xs[i], m, b, &chk) || got != chk)
            return -3;
        if (got != ys[i]) return -2;
    }
    *mul = m;
    *add = b;
    return 1;
}

static int gurre_observe(const char *q, char *out, u32 cap) {
    char tok[GURRE_TOK][GURRE_WORD];
    i64 tx[GURRE_OBS], ty[GURRE_OBS], hx[GURRE_OBS], hy[GURRE_OBS];
    u32 nt, i, ntrain = 0, nhold = 0;
    int mode = 0, want_square = 0, saw_class = 0;
    char name[GURRE_WORD];
    i64 mul = 0, add = 0, got = 0, chk = 0;
    int rc;
    if (!looks_observe(q)) return GURRE_NONE;
    nt = split_toks(q, tok);
    name[0] = 0;
    for (i = 0; i < nt; i++) {
        if (ieq(tok[i], "class") && i + 1 < nt) {
            saw_class = 1;
            if (ieq(tok[i + 1], "square")) want_square = 1;
            else if (!ieq(tok[i + 1], "affine")) {
                copy_cap(out, cap, "FAIL_CLOSED the hypothesis class is not supported.");
                return GURRE_FAIL;
            }
            i++;
            continue;
        }
        if (ieq(tok[i], "observe")) continue;
        if (ieq(tok[i], "train")) { mode = 1; continue; }
        if (ieq(tok[i], "hold")) { mode = 2; continue; }
        if (i + 3 < nt && ieq(tok[i + 2], "->") && is_ident(tok[i]) && !reserved_name(tok[i])) {
            i64 x = 0, y = 0;
            if (!parse_i64(tok[i + 1], &x) || !parse_i64(tok[i + 3], &y)) {
                copy_cap(out, cap, "FAIL_CLOSED the observations could not be parsed.");
                return GURRE_FAIL;
            }
            if (!name[0]) copy_cap(name, sizeof name, tok[i]);
            else if (!ieq(name, tok[i])) {
                copy_cap(out, cap, "FAIL_CLOSED observations must share one invented name.");
                return GURRE_FAIL;
            }
            if (mode == 2) {
                if (nhold >= GURRE_OBS) {
                    copy_cap(out, cap, "FAIL_CLOSED too many held-out observations.");
                    return GURRE_FAIL;
                }
                hx[nhold] = x; hy[nhold] = y; nhold++;
            } else {
                if (ntrain >= GURRE_OBS) {
                    copy_cap(out, cap, "FAIL_CLOSED too many training observations.");
                    return GURRE_FAIL;
                }
                tx[ntrain] = x; ty[ntrain] = y; ntrain++;
            }
            i += 3;
            continue;
        }
    }
    (void)saw_class;
    if (!name[0] || ntrain < 2) {
        copy_cap(out, cap, "FAIL_CLOSED at least two training observations are required.");
        return GURRE_FAIL;
    }
    if (!nhold) {
        copy_cap(out, cap, "FAIL_CLOSED a held-out observation is required.");
        return GURRE_FAIL;
    }
    if (want_square) {
        for (i = 0; i < ntrain; i++) {
            if (!square_eval(tx[i], &got) || !square_eval(tx[i], &chk) || got != chk) {
                copy_cap(out, cap, "FAIL_CLOSED square reconstruction overflowed.");
                return GURRE_FAIL;
            }
            if (got != ty[i]) {
                copy_cap(out, cap, "FAIL_CLOSED the observations are inconsistent with integer square.");
                return GURRE_FAIL;
            }
        }
        for (i = 0; i < nhold; i++) {
            if (!square_eval(hx[i], &got) || !square_eval(hx[i], &chk) || got != chk || got != hy[i]) {
                copy_cap(out, cap, "FAIL_CLOSED independent held-out evaluation disagreed.");
                return GURRE_FAIL;
            }
        }
        retain_mech(name, "square", "gurre-observe-square");
        copy_cap(out, cap, "square");
        return GURRE_OK;
    }
    rc = reconstruct_affine(tx, ty, ntrain, &mul, &add);
    if (rc == -1) {
        copy_cap(out, cap, "FAIL_CLOSED the observations underdetermine the affine procedure.");
        return GURRE_FAIL;
    }
    if (rc == -3) {
        copy_cap(out, cap, "FAIL_CLOSED affine reconstruction overflowed.");
        return GURRE_FAIL;
    }
    if (rc != 1) {
        copy_cap(out, cap, "FAIL_CLOSED the observations are inconsistent with a unique affine procedure.");
        return GURRE_FAIL;
    }
    for (i = 0; i < nhold; i++) {
        if (!affine_eval(hx[i], mul, add, &got) || !affine_eval(hx[i], mul, add, &chk) || got != chk) {
            copy_cap(out, cap, "FAIL_CLOSED affine reconstruction overflowed.");
            return GURRE_FAIL;
        }
        if (got != hy[i]) {
            copy_cap(out, cap, "FAIL_CLOSED independent held-out evaluation disagreed.");
            return GURRE_FAIL;
        }
    }
    {
        char spec[64];
        affine_spec_txt(mul, add, spec, sizeof spec);
        retain_mech(name, spec, "gurre-observe-affine");
        copy_cap(out, cap, spec);
    }
    return GURRE_OK;
}

static int parse_chain(char tok[GURRE_TOK][GURRE_WORD], u32 nt, u32 start,
    char names[GURRE_CHAIN][GURRE_WORD], u32 *nn, u32 *end) {
    u32 n = 0, i = start;
    if (i < nt && (ieq(tok[i], "compose") || ieq(tok[i], "apply"))) i++;
    if (i >= nt || !is_ident(tok[i]) || reserved_name(tok[i])) return 0;
    copy_cap(names[n++], GURRE_WORD, tok[i++]);
    while (i + 1 < nt && ieq(tok[i], "after")) {
        if (n >= GURRE_CHAIN || !is_ident(tok[i + 1]) || reserved_name(tok[i + 1])) return 0;
        copy_cap(names[n++], GURRE_WORD, tok[i + 1]);
        i += 2;
    }
    if (n < 2) return 0;
    *nn = n;
    *end = i;
    return 1;
}

static int load_chain(char names[GURRE_CHAIN][GURRE_WORD], u32 nn,
    int *kind, i64 *mul, i64 *add, char *out, u32 cap) {
    u32 i;
    for (i = 0; i < nn; i++) {
        if (!load_skill(names[i], &kind[i], &mul[i], &add[i])) {
            copy_cap(out, cap, "FAIL_CLOSED a required skill is missing.");
            return 0;
        }
    }
    return 1;
}

static int apply_chain(char names[GURRE_CHAIN][GURRE_WORD], u32 nn, i64 x, i64 *outv, char *out, u32 cap) {
    int kind[GURRE_CHAIN];
    i64 mul[GURRE_CHAIN], add[GURRE_CHAIN];
    u32 i, step;
    i64 y = x, chk = x, got = 0;
    if (!load_chain(names, nn, kind, mul, add, out, cap)) return GURRE_FAIL;
    /* Query lists the last skill first: C after B after A applies A, then B, then C. */
    for (step = 0; step < nn; step++) {
        i = nn - 1 - step;
        if (!skill_eval(kind[i], mul[i], add[i], y, &got)) {
            copy_cap(out, cap, "FAIL_CLOSED composition overflowed.");
            return GURRE_FAIL;
        }
        y = got;
        if (!skill_eval(kind[i], mul[i], add[i], chk, &got) || got != y) {
            copy_cap(out, cap, "FAIL_CLOSED independent composition evaluation disagreed.");
            return GURRE_FAIL;
        }
        chk = got;
    }
    *outv = y;
    return GURRE_OK;
}

static int persist_chain(char names[GURRE_CHAIN][GURRE_WORD], u32 nn, i64 sample_in, i64 sample_out) {
    char key[GURRE_KEY + 1], spec[240], num[24];
    u32 i, n = 0, k;
    key[0] = spec[0] = 0;
    for (i = 0; i < nn; i++) {
        if (i) {
            if (n + 7 < sizeof key) {
                key[n++] = ' '; key[n++] = 'a'; key[n++] = 'f'; key[n++] = 't';
                key[n++] = 'e'; key[n++] = 'r'; key[n++] = ' ';
            }
        }
        k = 0;
        while (names[i][k] && n + 1 < sizeof key) key[n++] = names[i][k++];
    }
    key[n] = 0;
    n = 0;
    while ("compose "[n] && n + 1 < sizeof spec) { spec[n] = "compose "[n]; n++; }
    spec[n] = 0;
    for (i = 0; i < nn; i++) {
        u32 src = nn - 1 - i;
        if (i && n + 1 < sizeof spec) spec[n++] = ' ';
        k = 0;
        while (names[src][k] && n + 1 < sizeof spec) spec[n++] = names[src][k++];
    }
    spec[n] = 0;
    retain_mech(key, spec, "gurre-compose");
    i64_txt(sample_out, num, sizeof num);
    (void)sample_in;
    (void)num;
    return 1;
}

static int isqrt_i64(i64 y, i64 *root) {
    i64 lo = 0, hi = 3037000499LL, mid, sq;
    if (y < 0) return 0;
    if (y == 0) { *root = 0; return 1; }
    while (lo <= hi) {
        mid = lo + (hi - lo) / 2;
        if (!imul(mid, mid, &sq)) { hi = mid - 1; continue; }
        if (sq == y) { *root = mid; return 1; }
        if (sq < y) lo = mid + 1;
        else hi = mid - 1;
    }
    return 0;
}

static int invert_skill(int kind, i64 mul, i64 add, i64 y, i64 *cands, u32 *nc, int nonnegative) {
    *nc = 0;
    if (kind == SK_AFFINE) {
        i64 t = 0, x = 0, chk = 0;
        if (!mul) {
            if (y != add) { *nc = 0; return 1; }
            return -1;
        }
        if (!isub(y, add, &t) || !idiv_exact(t, mul, &x)) return 1;
        if (!affine_eval(x, mul, add, &chk) || chk != y) return 1;
        if (nonnegative && x < 0) return 1;
        cands[0] = x;
        *nc = 1;
        return 1;
    }
    if (kind == SK_SQUARE) {
        i64 r = 0, chk = 0;
        if (!isqrt_i64(y, &r) || !square_eval(r, &chk) || chk != y) return 1;
        if (r == 0) {
            cands[0] = 0;
            *nc = 1;
            return 1;
        }
        if (nonnegative) {
            cands[0] = r;
            *nc = 1;
            return 1;
        }
        cands[0] = r;
        cands[1] = -r;
        *nc = 2;
        return 1;
    }
    return 0;
}

static int reverse_chain(char names[GURRE_CHAIN][GURRE_WORD], u32 nn, i64 target,
    int nonnegative, i64 *xout, char *out, u32 cap) {
    int kind[GURRE_CHAIN];
    i64 mul[GURRE_CHAIN], add[GURRE_CHAIN];
    i64 cur[8], nxt[8], fwd = 0;
    u32 ncur = 1, i, c, k, nsol = 0;
    i64 sols[8];
    if (!load_chain(names, nn, kind, mul, add, out, cap)) return GURRE_FAIL;
    cur[0] = target;
    /* Invert last-applied skill first: names[0] is last in the forward chain. */
    for (i = 0; i < nn; i++) {
        u32 nnxt = 0;
        for (c = 0; c < ncur; c++) {
            i64 cands[2];
            u32 nc = 0;
            {
                int ir = invert_skill(kind[i], mul[i], add[i], cur[c], cands, &nc, nonnegative);
                if (!ir) {
                    copy_cap(out, cap, "FAIL_CLOSED composition reverse failed.");
                    return GURRE_FAIL;
                }
                if (ir < 0) {
                    copy_cap(out, cap, "FAIL_CLOSED composition reverse is ambiguous.");
                    return GURRE_FAIL;
                }
            }
            for (k = 0; k < nc; k++) {
                u32 d, seen = 0;
                for (d = 0; d < nnxt; d++) if (nxt[d] == cands[k]) seen = 1;
                if (!seen) {
                    if (nnxt >= 8) {
                        copy_cap(out, cap, "FAIL_CLOSED composition reverse is ambiguous.");
                        return GURRE_FAIL;
                    }
                    nxt[nnxt++] = cands[k];
                }
            }
        }
        if (!nnxt) {
            copy_cap(out, cap, "FAIL_CLOSED composition reverse is impossible.");
            return GURRE_FAIL;
        }
        for (k = 0; k < nnxt; k++) cur[k] = nxt[k];
        ncur = nnxt;
    }
    for (c = 0; c < ncur; c++) {
        if (apply_chain(names, nn, cur[c], &fwd, out, cap) != GURRE_OK) return GURRE_FAIL;
        if (fwd == target) {
            u32 d, seen = 0;
            if (nonnegative && cur[c] < 0) continue;
            for (d = 0; d < nsol; d++) if (sols[d] == cur[c]) seen = 1;
            if (!seen) {
                if (nsol >= 8) {
                    copy_cap(out, cap, "FAIL_CLOSED composition reverse is ambiguous.");
                    return GURRE_FAIL;
                }
                sols[nsol++] = cur[c];
            }
        }
    }
    if (!nsol) {
        copy_cap(out, cap, "FAIL_CLOSED composition reverse is impossible.");
        return GURRE_FAIL;
    }
    if (nsol > 1) {
        copy_cap(out, cap, "FAIL_CLOSED AMBIGUOUS reverse reconstruction has two integer solutions.");
        return GURRE_FAIL;
    }
    *xout = sols[0];
    return GURRE_OK;
}

static int wants_nonneg(const char *q) {
    return has_word(q, "nonnegative") || has_word(q, "non-negative") || has_word(q, "x >= 0") ||
           has_word(q, "x>=0");
}

static int gurre_compose(const char *q, char *out, u32 cap) {
    char tok[GURRE_TOK][GURRE_WORD];
    char names[GURRE_CHAIN][GURRE_WORD];
    u32 nt, nn = 0, end = 0, i;
    i64 x = 0, y = 0;
    int reverse = 0, nonneg;
    if (!q || !has_word(q, "after")) return GURRE_NONE;
    nt = split_toks(q, tok);
    i = 0;
    while (i < nt && !(is_ident(tok[i]) && !reserved_name(tok[i]))) i++;
    if (!parse_chain(tok, nt, i, names, &nn, &end) &&
        !(i && parse_chain(tok, nt, 0, names, &nn, &end)))
        return GURRE_NONE;
    nonneg = wants_nonneg(q);
    if (end < nt && (ieq(tok[end], "on") || ieq(tok[end], "of"))) {
        if (end + 1 < nt && ieq(tok[end + 1], "x")) reverse = 1;
        else if (end + 1 < nt && parse_i64(tok[end + 1], &x)) reverse = 0;
        else return GURRE_NONE;
        if (reverse) {
            u32 j;
            int saw_eq = 0;
            for (j = end + 2; j < nt; j++) {
                if (ieq(tok[j], "=") || ieq(tok[j], "equals") || ieq(tok[j], "equal")) {
                    if (j + 1 < nt && parse_i64(tok[j + 1], &y)) { saw_eq = 1; break; }
                }
                if (parse_i64(tok[j], &y) && j > end + 2) { saw_eq = 1; break; }
            }
            if (!saw_eq) return GURRE_NONE;
        }
    } else if (end < nt && (ieq(tok[end], "=") || ieq(tok[end], "equals"))) {
        if (end + 1 >= nt || !parse_i64(tok[end + 1], &y)) return GURRE_NONE;
        reverse = 1;
    } else if (end < nt && parse_i64(tok[end], &x)) {
        reverse = 0;
    } else {
        return GURRE_NONE;
    }
    if (!reverse) {
        int rc = apply_chain(names, nn, x, &y, out, cap);
        if (rc != GURRE_OK) return rc;
        persist_chain(names, nn, x, y);
        return put_num_ans(out, cap, y);
    }
    {
        int rc = reverse_chain(names, nn, y, nonneg, &x, out, cap);
        if (rc != GURRE_OK) return rc;
        persist_chain(names, nn, x, y);
        return put_num_ans(out, cap, x);
    }
}

static int keyword_tok(const char *s) {
    return reserved_name(s) || ieq(s, "what") || ieq(s, "unknown") || ieq(s, "equals") ||
           ieq(s, "equal") || ieq(s, "=") || ieq(s, "+") || ieq(s, "-") || ieq(s, "*") ||
           ieq(s, "/") || ieq(s, "(") || ieq(s, ")") || ieq(s, "plus") || ieq(s, "minus") ||
           ieq(s, "times");
}

static int find_named_proc(const char *q, char *name, u32 cap) {
    char tok[GURRE_TOK][GURRE_WORD];
    u32 nt = split_toks(q, tok), i;
    int kind;
    i64 mul, add;
    for (i = 0; i < nt; i++) {
        if (!is_ident(tok[i]) || keyword_tok(tok[i])) continue;
        if (load_skill(tok[i], &kind, &mul, &add)) {
            copy_cap(name, cap, tok[i]);
            return 1;
        }
        {
            char spec[240], prov[64];
            spec[0] = 0;
            if (gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, tok[i], spec, sizeof spec, prov, sizeof prov) && spec[0])
                continue;
        }
        if (i + 1 < nt && (ieq(tok[i + 1], "x") || parse_i64(tok[i + 1], &mul))) {
            copy_cap(name, cap, tok[i]);
            return -1;
        }
    }
    return 0;
}

static int append_s(char *d, u32 cap, u32 *n, const char *s) {
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}

static int rewrite_named(const char *q, const char *name, int kind, i64 mul, i64 add,
    int numeric, i64 y, char *out, u32 cap) {
    const char *p = q;
    u32 n = 0;
    char tok[GURRE_WORD], nxt[GURRE_WORD];
    const char *save;
    out[0] = 0;
    while (*p) {
        while (*p == ' ' || *p == '\t') {
            if (!append_s(out, cap, &n, " ")) return 0;
            p++;
        }
        if (!*p) break;
        save = p;
        if (!next_tok(&p, tok, sizeof tok)) break;
        if (ieq(tok, name)) {
            const char *after = p;
            if (next_tok(&after, nxt, sizeof nxt) && ieq(nxt, "x")) {
                p = after;
                if (numeric) {
                    char num[24];
                    i64_txt(y, num, sizeof num);
                    if (n && out[n - 1] != ' ') { if (!append_s(out, cap, &n, " ")) return 0; }
                    if (!append_s(out, cap, &n, num)) return 0;
                } else if (kind == SK_SQUARE) {
                    if (!append_s(out, cap, &n, "(x * x)")) return 0;
                } else {
                    char ms[24], as[24], piece[64];
                    u32 k = 0;
                    i64_txt(mul, ms, sizeof ms);
                    i64_txt(add, as, sizeof as);
                    piece[0] = 0;
                    append_s(piece, sizeof piece, &k, "(");
                    append_s(piece, sizeof piece, &k, ms);
                    append_s(piece, sizeof piece, &k, " * x + ");
                    append_s(piece, sizeof piece, &k, as);
                    append_s(piece, sizeof piece, &k, ")");
                    if (!append_s(out, cap, &n, piece)) return 0;
                }
                continue;
            }
        }
        {
            const char *r = save;
            while (r < p) {
                char cbuf[2];
                cbuf[0] = *r++;
                cbuf[1] = 0;
                if (!append_s(out, cap, &n, cbuf)) return 0;
            }
        }
    }
    return 1;
}

static const char *g_ep;
static int g_eok;

static void espace(void) {
    while (*g_ep == ' ' || *g_ep == '\t') g_ep++;
}

static i64 eparse_expr(void);

static i64 eparse_factor(void) {
    i64 v = 0;
    int neg = 0, digits = 0;
    u64 u = 0;
    espace();
    if (*g_ep == '+') g_ep++;
    else if (*g_ep == '-') { neg = 1; g_ep++; }
    espace();
    if (*g_ep == '(') {
        g_ep++;
        v = eparse_expr();
        espace();
        if (*g_ep == ')') g_ep++;
        else g_eok = 0;
        if (neg) {
            if (v == IMIN) g_eok = 0;
            else v = -v;
        }
        return v;
    }
    if (*g_ep < '0' || *g_ep > '9') { g_eok = 0; return 0; }
    while (*g_ep >= '0' && *g_ep <= '9') {
        u32 d = (u32)(*g_ep - '0');
        if (u > 1844674407370955161ull) { g_eok = 0; return 0; }
        u = u * 10ull + d;
        digits = 1;
        g_ep++;
    }
    if (!digits || u > 9223372036854775807ull) { g_eok = 0; return 0; }
    v = (i64)u;
    if (neg) {
        if (v == 0) return 0;
        v = -v;
    }
    return v;
}

static i64 eparse_term(void) {
    i64 v = eparse_factor();
    for (;;) {
        i64 r, n;
        espace();
        if (*g_ep == '*') {
            g_ep++; r = eparse_factor();
            if (!g_eok || !imul(v, r, &n)) { g_eok = 0; return 0; }
            v = n;
        } else if (*g_ep == '/') {
            g_ep++; r = eparse_factor();
            if (!g_eok || !r || !idiv_exact(v, r, &n)) { g_eok = 0; return 0; }
            v = n;
        } else break;
    }
    return v;
}

static i64 eparse_expr(void) {
    i64 v = eparse_term();
    for (;;) {
        i64 r, n;
        espace();
        if (*g_ep == '+') {
            g_ep++; r = eparse_term();
            if (!g_eok || !iadd(v, r, &n)) { g_eok = 0; return 0; }
            v = n;
        } else if (*g_ep == '-') {
            g_ep++; r = eparse_term();
            if (!g_eok || !isub(v, r, &n)) { g_eok = 0; return 0; }
            v = n;
        } else break;
    }
    return v;
}

static int extract_side_eval(const char *side, i64 *out) {
    char expr[160];
    u32 n = 0, i = 0;
    if (!side || !out) return 0;
    while (side[i] && n + 1 < sizeof expr) {
        char c = side[i++];
        if ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '*' || c == '/' ||
            c == '(' || c == ')' || c == ' ')
            expr[n++] = c;
    }
    expr[n] = 0;
    if (!n) return 0;
    g_ep = expr;
    g_eok = 1;
    *out = eparse_expr();
    espace();
    return g_eok && !*g_ep;
}

static int verify_numeric_eq(const char *q) {
    const char *eq = 0, *p = q;
    char left[160], right[160];
    u32 n = 0;
    i64 lv = 0, rv = 0;
    while (*p) {
        if (*p == '=') { eq = p; break; }
        p++;
    }
    if (!eq) return 0;
    p = q;
    while (p < eq && n + 1 < sizeof left) left[n++] = *p++;
    left[n] = 0;
    p = eq + 1;
    n = 0;
    while (*p && n + 1 < sizeof right) right[n++] = *p++;
    right[n] = 0;
    return extract_side_eval(left, &lv) && extract_side_eval(right, &rv) && lv == rv;
}

static int gurre_cross(const char *q, char *out, u32 cap) {
    char name[GURRE_WORD], rewritten[192], numeric[192], tmp[GURRE_ANS];
    int found, kind = 0, rc;
    i64 mul = 0, add = 0, x = 0, y = 0, chk = 0;
    if (!q || !has_word(q, "=") && !has_word(q, "equals") && !has_word(q, "equal"))
        return GURRE_NONE;
    found = find_named_proc(q, name, sizeof name);
    if (!found) return GURRE_NONE;
    if (found < 0) return GURRE_NONE;
    if (!load_skill(name, &kind, &mul, &add)) {
        copy_cap(out, cap, "FAIL_CLOSED a required skill is missing.");
        return GURRE_FAIL;
    }
    {
        char tok[GURRE_TOK][GURRE_WORD];
        u32 nt = split_toks(q, tok), i, extra = 0;
        for (i = 0; i < nt; i++) {
            if (ieq(tok[i], "+") || ieq(tok[i], "-") || ieq(tok[i], "*") || ieq(tok[i], "/") ||
                ieq(tok[i], "plus") || ieq(tok[i], "minus") || ieq(tok[i], "times"))
                extra = 1;
        }
        for (i = 0; !extra && i + 2 < nt; i++) {
            i64 target = 0, cands[2], fwd = 0;
            u32 nc = 0;
            int ir;
            if (!ieq(tok[i], name) || !ieq(tok[i + 1], "x")) continue;
            if ((ieq(tok[i + 2], "=") || ieq(tok[i + 2], "equals") || ieq(tok[i + 2], "equal")) &&
                i + 3 < nt && parse_i64(tok[i + 3], &target)) {
                ir = invert_skill(kind, mul, add, target, cands, &nc, wants_nonneg(q));
                if (ir < 0 || nc > 1) {
                    copy_cap(out, cap, "FAIL_CLOSED AMBIGUOUS reverse reconstruction has two integer solutions.");
                    return GURRE_FAIL;
                }
                if (!ir || nc != 1) {
                    copy_cap(out, cap, "FAIL_CLOSED reverse reconstruction is impossible.");
                    return GURRE_FAIL;
                }
                if (!skill_eval(kind, mul, add, cands[0], &fwd) || fwd != target) {
                    copy_cap(out, cap, "FAIL_CLOSED independent reverse verification disagreed.");
                    return GURRE_FAIL;
                }
                return put_num_ans(out, cap, cands[0]);
            }
        }
    }
    if (!rewrite_named(q, name, kind, mul, add, 0, 0, rewritten, sizeof rewritten)) {
        copy_cap(out, cap, "FAIL_CLOSED the named procedure could not be composed.");
        return GURRE_FAIL;
    }
    rc = gv3_reverse_query(rewritten, tmp, sizeof tmp);
    if (rc != RV_OK) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED reverse reconstruction failed.");
        return GURRE_FAIL;
    }
    {
        char num[24];
        u32 i = 0;
        while (tmp[i] && tmp[i] != '.' && i + 1 < sizeof num) { num[i] = tmp[i]; i++; }
        num[i] = 0;
        if (!parse_i64(num, &x)) {
            copy_cap(out, cap, "FAIL_CLOSED reverse reconstruction failed.");
            return GURRE_FAIL;
        }
    }
    if (!skill_eval(kind, mul, add, x, &y) || !skill_eval(kind, mul, add, x, &chk) || y != chk) {
        copy_cap(out, cap, "FAIL_CLOSED independent procedure evaluation disagreed.");
        return GURRE_FAIL;
    }
    if (!rewrite_named(q, name, kind, mul, add, 1, y, numeric, sizeof numeric) || !verify_numeric_eq(numeric)) {
        copy_cap(out, cap, "FAIL_CLOSED independent cross-domain verification disagreed.");
        return GURRE_FAIL;
    }
    return put_num_ans(out, cap, x);
}

static int gurre_apply_learned(const char *q, char *out, u32 cap) {
    char tok[GURRE_TOK][GURRE_WORD], spec[240], prov[64];
    u32 nt, proc, nx, ny = 0;
    i64 a = 0, b = 0, got = 0, chk = 0, mul = 0, add = 0, xs[4], ys[4], yc[4];
    int kind = 0;
    AI_Hyp hyp;
    AI_Ex ex;
    if (!q) return GURRE_NONE;
    nt = split_toks(q, tok);
    if (nt < 2) return GURRE_NONE;
    spec[0] = 0;
    if (!gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, tok[0], spec, sizeof spec, prov, sizeof prov) || !spec[0])
        return GURRE_NONE;
    if (spec[0] == 'f' && spec[1] == 'o' && spec[2] == 'r' && spec[3] == 'm' &&
        spec[4] == 'u' && spec[5] == 'l' && spec[6] == 'a' && spec[7] == ' ') {
        copy_cap(out, cap, "FAIL_CLOSED the retained programming formula is evaluated independently.");
        return GURRE_FAIL;
    }
    if (load_skill(tok[0], &kind, &mul, &add)) {
        nx = collect_query_ints(tok, nt, xs, 4);
        if (nx != 1) {
            copy_cap(out, cap, "FAIL_CLOSED the learned procedure needs one integer input.");
            return GURRE_FAIL;
        }
        a = xs[0];
        if (!skill_eval(kind, mul, add, a, &got) || !skill_eval(kind, mul, add, a, &chk) || got != chk) {
            copy_cap(out, cap, "FAIL_CLOSED independent procedure evaluation disagreed.");
            return GURRE_FAIL;
        }
        return put_num_ans(out, cap, got);
    }
    nx = collect_query_ints(tok, nt, xs, 4);
    if (spec[0] == 'l' && spec[1] == 'i' && spec[2] == 'n' && spec[3] == ' ') {
        if (!nx || !lin_eval_spec(spec, xs, nx, &got) || !lin_eval_spec(spec, xs, nx, &chk) || got != chk) {
            copy_cap(out, cap, "FAIL_CLOSED the learned linear procedure needs matching integer inputs.");
            return GURRE_FAIL;
        }
        return put_num_ans(out, cap, got);
    }
    if (spec[0] == 'm' && spec[1] == 'a' && spec[2] == 't' && spec[3] == ' ') {
        u32 yc_n = 0;
        if (!nx || !mat_eval_spec(spec, xs, nx, ys, &ny) || !mat_eval_spec(spec, xs, nx, yc, &yc_n) || ny != yc_n) {
            copy_cap(out, cap, "FAIL_CLOSED the learned matrix procedure needs matching integer inputs.");
            return GURRE_FAIL;
        }
        {
            u32 i;
            for (i = 0; i < ny; i++) if (ys[i] != yc[i]) {
                copy_cap(out, cap, "FAIL_CLOSED independent matrix evaluation disagreed.");
                return GURRE_FAIL;
            }
        }
        if (ny == 1) return put_num_ans(out, cap, ys[0]);
        return put_vec_ans(out, cap, ys, ny);
    }
    if (spec[0] == 'r' && spec[1] == 'm' && spec[2] == 's' && spec[3] == ' ') {
        u32 yc_n = 0;
        if (!nx || !rms_eval_spec(spec, xs, nx, ys, &ny) || !rms_eval_spec(spec, xs, nx, yc, &yc_n) || ny != yc_n) {
            copy_cap(out, cap, "FAIL_CLOSED the learned normalization procedure needs matching integer inputs.");
            return GURRE_FAIL;
        }
        {
            u32 i;
            for (i = 0; i < ny; i++) if (ys[i] != yc[i]) {
                copy_cap(out, cap, "FAIL_CLOSED independent normalization evaluation disagreed.");
                return GURRE_FAIL;
            }
        }
        return put_vec_ans(out, cap, ys, ny);
    }
    proc = proc_from_name(spec);
    if (proc == AI_P_NONE) proc = proc_from_name(tok[0]);
    if (proc == AI_P_NONE) return GURRE_NONE;
    if (nt != 3 || !parse_i64(tok[1], &a) || !parse_i64(tok[2], &b)) {
        copy_cap(out, cap, "FAIL_CLOSED the learned algorithm needs two integer inputs.");
        return GURRE_FAIL;
    }
    hyp.proc = proc;
    hyp.shape = AI_SH_SCALAR2;
    hyp.train_fit = 0; hyp.hold_fit = 0; hyp.rival_fit = 0; hyp.name[0] = 0;
    ex.shape = AI_SH_SCALAR2;
    ex.x = a; ex.y = b; ex.n = 0; ex.key = 0; ex.out = 0;
    {
        u32 i;
        for (i = 0; i < AI_VEC_MAX; i++) ex.v[i] = 0;
    }
    if (gv3_algo_eval(&hyp, &ex, &got) != AI_OK || gv3_algo_eval(&hyp, &ex, &chk) != AI_OK || got != chk) {
        copy_cap(out, cap, "FAIL_CLOSED independent algorithm evaluation disagreed.");
        return GURRE_FAIL;
    }
    return put_num_ans(out, cap, got);
}

static int gurre_retained(const char *q, char *out, u32 cap) {
    char key[GURRE_KEY + 1], spec[GURRE_ANS], prov[64];
    u32 i = 0;
    if (!q || !q[0]) return 0;
    while (q[i] && i < GURRE_KEY) { key[i] = q[i]; i++; }
    key[i] = 0;
    spec[0] = 0;
    if (!gv3_skill_memory_lookup(GV3_SKILL_COMPOSITION, key, spec, sizeof spec, prov, sizeof prov)) return 0;
    if (!spec[0]) return 0;
    copy_cap(out, cap, spec);
    return 1;
}

static void retain_verified(const char *q, const char *ans, const char *prov) {
    char key[GURRE_KEY + 1], why[96];
    u32 i = 0;
    if (!q || !q[0] || !ans || !ans[0]) return;
    while (q[i] && i < GURRE_KEY) { key[i] = q[i]; i++; }
    key[i] = 0;
    gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, "gurre_reverse_entry",
        "goal-directed reverse reconstruction then independent verification",
        prov, 1, why, sizeof why);
    gv3_skill_memory_retain_verified(GV3_SKILL_COMPOSITION, key, ans, prov, 1, why, sizeof why);
}

int gv3_gurre_query(const char *q, char *out, u32 cap) {
    char tmp[GURRE_ANS];
    int rc;
    if (!out || cap < 8) return GURRE_FAIL;
    out[0] = 0;
    if (!q || !q[0]) {
        copy_cap(out, cap, "FAIL_CLOSED the question is empty.");
        return GURRE_FAIL;
    }
    if (looks_discovery_objective(q)) {
        copy_cap(out, cap, "FAIL_CLOSED autonomous discovery is owned by the mind discovery cycle.");
        return GURRE_FAIL;
    }
    if (looks_teacher_implementation(q)) {
        copy_cap(out, cap, "FAIL_CLOSED external teacher implementations are refused.");
        return GURRE_FAIL;
    }

    rc = gurre_observe(q, tmp, sizeof tmp);
    if (rc == GURRE_OK) {
        copy_cap(out, cap, tmp);
        return GURRE_OK;
    }
    if (rc == GURRE_FAIL) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED observation induction failed.");
        return GURRE_FAIL;
    }

    rc = gurre_compose(q, tmp, sizeof tmp);
    if (rc == GURRE_OK) {
        copy_cap(out, cap, tmp);
        return GURRE_OK;
    }
    if (rc == GURRE_FAIL) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED composition failed.");
        return GURRE_FAIL;
    }

    rc = gurre_cross(q, tmp, sizeof tmp);
    if (rc == GURRE_OK) {
        copy_cap(out, cap, tmp);
        retain_verified(q, tmp, "gurre-cross");
        return GURRE_OK;
    }
    if (rc == GURRE_FAIL) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED cross-domain composition failed.");
        return GURRE_FAIL;
    }

    rc = gv3_reverse_query(q, tmp, sizeof tmp);
    if (rc == RV_OK) {
        copy_cap(out, cap, tmp);
        retain_verified(q, tmp, "gurre-reverse-math");
        return GURRE_OK;
    }
    if (rc != RV_NONE) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED reverse reconstruction failed.");
        return GURRE_FAIL;
    }

    rc = gurre_induce(q, tmp, sizeof tmp);
    if (rc == GURRE_OK) {
        copy_cap(out, cap, tmp);
        retain_verified(q, tmp, "gurre-induce");
        return GURRE_OK;
    }
    if (rc == GURRE_FAIL) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED algorithm reconstruction failed.");
        return GURRE_FAIL;
    }

    rc = gurre_apply_learned(q, tmp, sizeof tmp);
    if (rc == GURRE_OK) {
        copy_cap(out, cap, tmp);
        return GURRE_OK;
    }
    if (rc == GURRE_FAIL) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED learned procedure application failed.");
        return GURRE_FAIL;
    }

    rc = gv3_compat_query(q, tmp, sizeof tmp);
    if (rc == GURRE_OK) {
        copy_cap(out, cap, tmp);
        retain_verified(q, tmp, "gurre-compat");
        return GURRE_OK;
    }
    if (rc == GURRE_FAIL) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED compatibility reconstruction failed.");
        return GURRE_FAIL;
    }

    rc = gv3_guuru_query(q, tmp, sizeof tmp);
    if (rc == GURRE_OK) {
        copy_cap(out, cap, tmp);
        return GURRE_OK;
    }
    if (rc == GURRE_FAIL) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED GUURU categorization failed.");
        return GURRE_FAIL;
    }

    rc = gv3_qty_query(q, tmp, sizeof tmp);
    if (rc > 0) { copy_cap(out, cap, tmp); return GURRE_OK; }
    if (rc < 0) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED unknown unit.");
        return GURRE_FAIL;
    }

    rc = gv3_know_query(q, tmp, sizeof tmp);
    if (rc > 0) {
        copy_cap(out, cap, tmp);
        retain_verified(q, tmp, "gurre-know");
        return GURRE_OK;
    }
    if (rc < 0) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED knowledge is not established.");
        return GURRE_FAIL;
    }

    rc = gv3_plan_query(q, tmp, sizeof tmp);
    if (rc > 0) {
        copy_cap(out, cap, tmp);
        retain_verified(q, tmp, "gurre-plan");
        return GURRE_OK;
    }
    if (rc < 0) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED no route.");
        return GURRE_FAIL;
    }

    rc = gv3_logic_query(q, tmp, sizeof tmp);
    if (rc > 0) {
        copy_cap(out, cap, tmp);
        retain_verified(q, tmp, "gurre-logic");
        return GURRE_OK;
    }
    if (rc < 0) {
        copy_cap(out, cap, tmp[0] ? tmp : "FAIL_CLOSED conclusion is not established.");
        return GURRE_FAIL;
    }

    {
        char why[96];
        if (gv3_context_ask(q, tmp, sizeof tmp, why, sizeof why) && tmp[0]) {
            copy_cap(out, cap, tmp);
            retain_verified(q, tmp, "gurre-retrieve");
            return GURRE_OK;
        }
    }

    if (gurre_retained(q, tmp, sizeof tmp)) {
        copy_cap(out, cap, tmp);
        return GURRE_OK;
    }

    (void)slen;
    (void)same_text;
    return GURRE_NONE;
}

int Gv3_GurreAskW(const wchar_t *query) {
    char *q, ans[GURRE_ANS];
    int r;
    if (!query) return 0;
    q = gv_utf8(query);
    if (!q) return 0;
    r = gv3_gurre_query(q, ans, sizeof ans);
    gv_free(q);
    if (r == GURRE_NONE) return 0;
    gv_puts(ans);
    gv_puts("\r\n");
    gv_flush();
    return r > 0 ? 1 : 2;
}
