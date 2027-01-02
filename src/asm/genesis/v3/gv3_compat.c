/* Discover, verify and retain compatibility among independent stores.
   intel.acq, skills.acq, know.fact and skill.ramf keep their native formats. */
#include "gv3_compat.h"
#include "gv3_intel.h"
#include "gv3_skill_memory.h"
#include "gv3_know.h"
#include "gv3_acquire.h"

#define CP_NONE 0
#define CP_OK 1
#define CP_FAIL -1
#define CP_NAME 48
#define CP_FORM 160
#define CP_SPEC 240
#define IMAX 9223372036854775807LL
#define IMIN (-IMAX - 1)

enum { SK_AFFINE = 1, SK_SQUARE = 2, SK_AFTER = 3, SK_AFTER_SQ = 4 };

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int ieq(const char *a, const char *b) {
    u32 i = 0;
    if (!a || !b) return 0;
    while (a[i] && b[i] && lowc(a[i]) == lowc(b[i])) i++;
    return !a[i] && !b[i];
}
static void copy_cap(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int is_id0(char c) {
    c = lowc(c);
    return (c >= 'a' && c <= 'z') || c == '_';
}
static int is_id(char c) {
    c = lowc(c);
    return is_id0(c) || (c >= '0' && c <= '9');
}
static int parse_i64(const char *s, i64 *out) {
    u64 v = 0, d;
    int neg = 0, digits = 0;
    if (!s || !out || !s[0]) return 0;
    if (s[0] == '-') { neg = 1; s++; if (!s[0]) return 0; }
    if (s[0] < '0' || s[0] > '9') return 0;
    while (*s >= '0' && *s <= '9') {
        d = (u64)(*s - '0');
        if (v > (9223372036854775807ull - d) / 10ull) return 0;
        v = v * 10ull + d;
        digits = 1;
        s++;
    }
    if (!digits || *s) return 0;
    if (neg) {
        if (v > 9223372036854775808ull) return 0;
        *out = (v == 9223372036854775808ull) ? IMIN : -(i64)v;
    } else {
        if (v > 9223372036854775807ull) return 0;
        *out = (i64)v;
    }
    return 1;
}
static int iadd(i64 a, i64 b, i64 *o) {
    if ((b > 0 && a > IMAX - b) || (b < 0 && a < IMIN - b)) return 0;
    *o = a + b; return 1;
}
static int isub(i64 a, i64 b, i64 *o) {
    if ((b < 0 && a > IMAX + b) || (b > 0 && a < IMIN + b)) return 0;
    *o = a - b; return 1;
}
static int imul(i64 a, i64 b, i64 *o) {
    u64 ua = a < 0 ? 0 - (u64)a : (u64)a, ub = b < 0 ? 0 - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
    if (ub && ua > lim / ub) return 0;
    *o = (i64)(neg ? 0 - ua * ub : ua * ub);
    return 1;
}
static int idiv_exact(i64 a, i64 b, i64 *o) {
    if (!b) return 0;
    if (a == IMIN && b == -1) return 0;
    if (a % b) return 0;
    *o = a / b; return 1;
}
static int affine_eval(i64 n, i64 mul, i64 add, i64 *out) {
    i64 prod;
    if (!imul(n, mul, &prod)) return 0;
    return iadd(prod, add, out);
}
static int square_eval(i64 n, i64 *out) { return imul(n, n, out); }
static void i64_txt(i64 v, char *out, u32 cap) {
    char t[24]; int i = 24; u32 n = 0; u64 x; int neg = 0;
    if (!out || cap < 2) return;
    if (v == IMIN) { copy_cap(out, cap, "-9223372036854775808"); return; }
    if (v < 0) { neg = 1; x = (u64)(-v); } else x = (u64)v;
    if (!x) { out[0] = '0'; out[1] = 0; return; }
    while (x && i) { t[--i] = (char)('0' + (x % 10ull)); x /= 10ull; }
    if (neg && n + 1 < cap) out[n++] = '-';
    while (i < 24 && n + 1 < cap) out[n++] = t[i++];
    out[n] = 0;
}
static int put_num(char *out, u32 cap, i64 v) {
    char num[24]; u32 n = 0;
    i64_txt(v, num, sizeof num);
    copy_cap(out, cap, num);
    while (out[n]) n++;
    if (n + 1 < cap) { out[n++] = '.'; out[n] = 0; }
    return CP_OK;
}
static int has_word(const char *q, const char *w) {
    u32 i, j, n;
    if (!q || !w) return 0;
    n = slen(w);
    for (i = 0; q[i]; i++) {
        if (i && is_id(q[i - 1])) continue;
        for (j = 0; j < n && q[i + j] && lowc(q[i + j]) == lowc(w[j]); j++) {}
        if (j == n && !is_id(q[i + n])) return 1;
    }
    return 0;
}

static int digest_formula(const char *name, char *formula, u32 cap) {
    u32 got = 0; char *text, *line, *c;
    if (formula && cap) formula[0] = 0;
    text = gv3_intel_load(&got);
    if (!text) return 0;
    c = text;
    while ((line = gv_line(&c)) != 0) {
        const char *p;
        u32 i = 0, k = 0;
        if (!(line[0] == 'r' && line[1] == 'u' && line[2] == 'l' && line[3] == 'e' && line[4] == ' ')) continue;
        p = line + 5;
        while (p[i] && p[i] != '(' && p[i] != '=' && p[i] != ' ' && k + 1 < CP_NAME) i++;
        if (!p[i]) continue;
        {
            char nm[CP_NAME];
            u32 z = 0;
            while (z < i && z + 1 < sizeof nm) { nm[z] = lowc(p[z]); z++; }
            nm[z] = 0;
            if (!ieq(nm, name)) continue;
        }
        while (*p && *p != '=') p++;
        if (*p != '=') continue;
        p++;
        while (*p == ' ') p++;
        while (*p && k + 1 < cap) formula[k++] = *p++;
        formula[k] = 0;
        gv_free(text);
        return formula[0] != 0;
    }
    gv_free(text);
    return 0;
}

static int native_eval(const char *name, i64 x, i64 *out, int *src) {
    char q[96], ans[96], why[96], num[24];
    u32 n = 0, i = 0, k;
    i64 a = 0, b = 0, c = 0;
    int saw = 0;
    if (src) *src = 0;
    if (!name || !out) return 0;
    i64_txt(x, num, sizeof num);
    while (name[i] && n + 1 < sizeof q) q[n++] = name[i++];
    q[n++] = ' '; q[n++] = 'o'; q[n++] = 'f'; q[n++] = ' ';
    i = 0; while (num[i] && n + 1 < sizeof q) q[n++] = num[i++];
    q[n] = 0;
    if (gv3_run(q, ans, sizeof ans, why, sizeof why)) {
        k = slen(ans);
        if (k && ans[k - 1] == '.') ans[k - 1] = 0;
        if (parse_i64(ans, &a)) { saw++; if (src) *src |= 1; }
    }
    n = 0; i = 0;
    while (name[i] && n + 1 < sizeof q) q[n++] = name[i++];
    q[n++] = ' ';
    i = 0; while (num[i] && n + 1 < sizeof q) q[n++] = num[i++];
    q[n] = 0;
    if (gv3_know_query(q, ans, sizeof ans) > 0) {
        k = slen(ans);
        if (k && ans[k - 1] == '.') ans[k - 1] = 0;
        if (parse_i64(ans, &b)) {
            if (saw && b != a) return -1;
            if (!saw) a = b;
            saw++;
            if (src) *src |= 2;
        }
    }
    if (gv3_acquire_ask(q, ans, sizeof ans, why, sizeof why) == ACQ_OK) {
        k = slen(ans);
        if (k && ans[k - 1] == '.') ans[k - 1] = 0;
        if (parse_i64(ans, &c)) {
            if (saw && c != a) return -1;
            if (!saw) a = c;
            saw++;
            if (src) *src |= 4;
        }
    }
    if (!saw) return 0;
    *out = a;
    return 1;
}

static int reconstruct_affine(const i64 *xs, const i64 *ys, u32 n, i64 *mul, i64 *add) {
    u32 i, j; int found = 0; i64 m = 0, b = 0;
    if (n < 2) return -1;
    for (i = 0; i < n && !found; i++) {
        for (j = i + 1; j < n; j++) {
            i64 dx = 0, dy = 0, mb = 0;
            if (xs[i] == xs[j]) continue;
            if (!isub(xs[j], xs[i], &dx) || !isub(ys[j], ys[i], &dy)) return -3;
            if (!idiv_exact(dy, dx, &m)) return -2;
            if (!imul(m, xs[i], &mb) || !isub(ys[i], mb, &b)) return -3;
            found = 1; break;
        }
    }
    if (!found) return -1;
    for (i = 0; i < n; i++) {
        i64 got = 0, chk = 0;
        if (!affine_eval(xs[i], m, b, &got) || !affine_eval(xs[i], m, b, &chk) || got != chk) return -3;
        if (got != ys[i]) return -2;
    }
    *mul = m; *add = b; return 1;
}

static int fits_square(const i64 *xs, const i64 *ys, u32 n) {
    u32 i;
    for (i = 0; i < n; i++) {
        i64 got = 0;
        if (!square_eval(xs[i], &got) || got != ys[i]) return 0;
    }
    return n != 0;
}

static int formula_dep(const char *formula, char *dep, u32 cap) {
    u32 i = 0, n = 0;
    if (dep && cap) dep[0] = 0;
    if (!formula) return 0;
    while (formula[i]) {
        if (is_id0(formula[i])) {
            char nm[CP_NAME]; u32 k = 0, j = i;
            while (is_id(formula[j]) && k + 1 < sizeof nm) nm[k++] = lowc(formula[j++]);
            nm[k] = 0;
            while (formula[j] == ' ') j++;
            if (formula[j] == '(') {
                if (!ieq(nm, "abs") && !ieq(nm, "min") && !ieq(nm, "max") &&
                    !ieq(nm, "add") && !ieq(nm, "sub") && !ieq(nm, "mul") &&
                    !ieq(nm, "div") && !ieq(nm, "mod")) {
                    if (n && !ieq(dep, nm)) return -1;
                    copy_cap(dep, cap, nm);
                    n++;
                }
            }
            i = j;
            continue;
        }
        i++;
    }
    return n ? 1 : 0;
}

static int parse_skill(const char *spec, int *kind, i64 *mul, i64 *add, char *inner, u32 icap) {
    const char *s;
    char ms[24], as[24];
    u32 i = 0;
    if (kind) *kind = 0;
    if (mul) *mul = 0;
    if (add) *add = 0;
    if (inner && icap) inner[0] = 0;
    if (!spec || !spec[0]) return 0;
    if (ieq(spec, "square")) { if (kind) *kind = SK_SQUARE; return 1; }
    if (spec[0] == 'm' && spec[1] == 'u' && spec[2] == 'l' && spec[3] == ' ') {
        s = spec + 4; i = 0;
        while (*s && *s != ' ' && i + 1 < sizeof ms) ms[i++] = *s++;
        ms[i] = 0;
        while (*s == ' ') s++;
        if (!(s[0] == 'a' && s[1] == 'd' && s[2] == 'd' && s[3] == ' ')) return 0;
        s += 4; i = 0;
        while (*s && i + 1 < sizeof as) as[i++] = *s++;
        as[i] = 0;
        if (!parse_i64(ms, mul) || !parse_i64(as, add)) return 0;
        if (kind) *kind = SK_AFFINE;
        return 1;
    }
    if (spec[0] == 'a' && spec[1] == 'f' && spec[2] == 't' && spec[3] == 'e' && spec[4] == 'r' && spec[5] == ' ') {
        s = spec + 6; i = 0;
        while (*s && *s != ' ' && inner && i + 1 < icap) inner[i++] = *s++;
        if (inner) inner[i] = 0;
        while (*s == ' ') s++;
        if (ieq(s, "square")) { if (kind) *kind = SK_AFTER_SQ; return inner && inner[0]; }
        if (s[0] == 'm' && s[1] == 'u' && s[2] == 'l' && s[3] == ' ') {
            s += 4; i = 0;
            while (*s && *s != ' ' && i + 1 < sizeof ms) ms[i++] = *s++;
            ms[i] = 0;
            while (*s == ' ') s++;
            if (!(s[0] == 'a' && s[1] == 'd' && s[2] == 'd' && s[3] == ' ')) return 0;
            s += 4; i = 0;
            while (*s && i + 1 < sizeof as) as[i++] = *s++;
            as[i] = 0;
            if (!parse_i64(ms, mul) || !parse_i64(as, add)) return 0;
            if (kind) *kind = SK_AFTER;
            return inner && inner[0];
        }
    }
    return 0;
}

static int retain_spec(const char *name, const char *spec) {
    char why[96];
    return gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, name, spec, "gurre-compat", 1, why, sizeof why);
}

static void affine_spec(i64 mul, i64 add, char *spec, u32 cap) {
    char ms[24], as[24]; u32 n = 0, i = 0;
    i64_txt(mul, ms, sizeof ms); i64_txt(add, as, sizeof as);
    spec[0] = 0;
    while ("mul "[n] && n + 1 < cap) { spec[n] = "mul "[n]; n++; }
    i = 0; while (ms[i] && n + 1 < cap) spec[n++] = ms[i++];
    if (n + 5 < cap) { spec[n++] = ' '; spec[n++] = 'a'; spec[n++] = 'd'; spec[n++] = 'd'; spec[n++] = ' '; }
    i = 0; while (as[i] && n + 1 < cap) spec[n++] = as[i++];
    spec[n] = 0;
}

static int skill_eval_name(const char *name, i64 x, i64 *out, u32 depth);

static int ensure_compat(const char *name, char *why, u32 wcap, u32 depth);

static int skill_eval_name(const char *name, i64 x, i64 *out, u32 depth) {
    char spec[CP_SPEC], prov[64], inner[CP_NAME];
    int kind = 0; i64 mul = 0, add = 0, mid = 0, got = 0, chk = 0;
    if (depth > 6) return 0;
    spec[0] = 0;
    if (!gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, name, spec, sizeof spec, prov, sizeof prov) || !spec[0])
        return 0;
    if (!parse_skill(spec, &kind, &mul, &add, inner, sizeof inner)) return 0;
    if (kind == SK_AFFINE) return affine_eval(x, mul, add, out) && affine_eval(x, mul, add, &chk) && chk == *out;
    if (kind == SK_SQUARE) return square_eval(x, out) && square_eval(x, &chk) && chk == *out;
    if (kind == SK_AFTER || kind == SK_AFTER_SQ) {
        if (!skill_eval_name(inner, x, &mid, depth + 1)) return 0;
        if (kind == SK_AFTER_SQ) {
            if (!square_eval(mid, &got) || !square_eval(mid, &chk) || got != chk) return 0;
        } else if (!affine_eval(mid, mul, add, &got) || !affine_eval(mid, mul, add, &chk) || got != chk) return 0;
        *out = got;
        return 1;
    }
    return 0;
}

static int observe_pair(const char *name, i64 x, i64 *y) {
    int rc = native_eval(name, x, y, 0);
    return rc == 1;
}

static int ensure_compat(const char *name, char *why, u32 wcap, u32 depth) {
    char formula[CP_FORM], dep[CP_NAME], spec[CP_SPEC], inner_spec[CP_SPEC], prov[64];
    i64 tx[2], ty[2], hx, hy, got = 0, chk = 0, mul = 0, add = 0;
    i64 ix[2], iy_hold_in = 0;
    int rc, sq, af, depn;
    if (why && wcap) why[0] = 0;
    if (!name || !name[0] || depth > 6) {
        copy_cap(why, wcap, "FAIL_CLOSED compatibility reconstruction exceeded its bound.");
        return CP_FAIL;
    }
    spec[0] = 0;
    if (gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, name, spec, sizeof spec, prov, sizeof prov) && spec[0]) {
        if (skill_eval_name(name, 2, &got, 0) && observe_pair(name, 2, &chk) && got != chk) {
            copy_cap(why, wcap, "FAIL_CLOSED retained skill disagrees with the native representation.");
            return CP_FAIL;
        }
        return CP_OK;
    }
    rc = native_eval(name, 2, &ty[0], 0);
    if (rc < 0) {
        copy_cap(why, wcap, "FAIL_CLOSED native representations disagree.");
        return CP_FAIL;
    }
    if (rc == 0) return CP_NONE;
    if (!observe_pair(name, 5, &ty[1]) || !observe_pair(name, 8, &hy)) {
        copy_cap(why, wcap, "FAIL_CLOSED a held-out native observation is required.");
        return CP_FAIL;
    }
    tx[0] = 2; tx[1] = 5; hx = 8;
    formula[0] = 0; dep[0] = 0;
    digest_formula(name, formula, sizeof formula);
    depn = formula[0] ? formula_dep(formula, dep, sizeof dep) : 0;
    if (depn < 0) {
        copy_cap(why, wcap, "FAIL_CLOSED the digested formula has unsupported multiple dependencies.");
        return CP_FAIL;
    }
    if (depn > 0) {
        if (ieq(dep, name)) {
            copy_cap(why, wcap, "FAIL_CLOSED a cyclic procedure dependency cannot be retained.");
            return CP_FAIL;
        }
        if (ensure_compat(dep, why, wcap, depth + 1) != CP_OK) {
            if (why && !why[0]) copy_cap(why, wcap, "FAIL_CLOSED a required dependency could not be reconstructed.");
            return CP_FAIL;
        }
        if (!skill_eval_name(dep, 2, &ix[0], 0) || !skill_eval_name(dep, 5, &ix[1], 0) ||
            !skill_eval_name(dep, 8, &iy_hold_in, 0)) {
            copy_cap(why, wcap, "FAIL_CLOSED the dependency skill could not be evaluated.");
            return CP_FAIL;
        }
        sq = fits_square(ix, ty, 2);
        af = reconstruct_affine(ix, ty, 2, &mul, &add);
        if (sq && af == 1) {
            copy_cap(why, wcap, "FAIL_CLOSED the observations underdetermine the compatibility transformation.");
            return CP_FAIL;
        }
        if (sq) {
            if (!square_eval(iy_hold_in, &got) || got != hy) {
                copy_cap(why, wcap, "FAIL_CLOSED independent held-out evaluation disagreed.");
                return CP_FAIL;
            }
            spec[0] = 0;
            copy_cap(spec, sizeof spec, "after ");
            {
                u32 n = slen(spec), i = 0;
                while (dep[i] && n + 1 < sizeof spec) spec[n++] = dep[i++];
                spec[n] = 0;
            }
            {
                u32 n = slen(spec);
                if (n + 8 < sizeof spec) {
                    spec[n++] = ' '; spec[n++] = 's'; spec[n++] = 'q'; spec[n++] = 'u';
                    spec[n++] = 'a'; spec[n++] = 'r'; spec[n++] = 'e'; spec[n] = 0;
                }
            }
        } else if (af == 1) {
            if (!affine_eval(iy_hold_in, mul, add, &got) || !affine_eval(iy_hold_in, mul, add, &chk) ||
                got != chk || got != hy) {
                copy_cap(why, wcap, "FAIL_CLOSED independent held-out evaluation disagreed.");
                return CP_FAIL;
            }
            affine_spec(mul, add, inner_spec, sizeof inner_spec);
            copy_cap(spec, sizeof spec, "after ");
            {
                u32 n = slen(spec), i = 0;
                while (dep[i] && n + 1 < sizeof spec) spec[n++] = dep[i++];
                if (n + 1 < sizeof spec) spec[n++] = ' ';
                i = 0; while (inner_spec[i] && n + 1 < sizeof spec) spec[n++] = inner_spec[i++];
                spec[n] = 0;
            }
        } else {
            copy_cap(why, wcap, "FAIL_CLOSED no unique compatibility transformation fits the observations.");
            return CP_FAIL;
        }
        /* Information-loss check: a collapsed affine over x is not retained when a
           named dependency is present in the native formula. */
        if (!retain_spec(name, spec)) {
            copy_cap(why, wcap, "FAIL_CLOSED the verified compatibility skill could not be retained.");
            return CP_FAIL;
        }
        if (!skill_eval_name(name, 8, &got, 0) || got != hy) {
            copy_cap(why, wcap, "FAIL_CLOSED retained compatibility disagreed with native hold-out.");
            return CP_FAIL;
        }
        return CP_OK;
    }
    sq = fits_square(tx, ty, 2);
    af = reconstruct_affine(tx, ty, 2, &mul, &add);
    if (sq) {
        i64 sg = 0;
        if (!square_eval(hx, &sg) || sg != hy) sq = 0;
    }
    if (sq && af == 1) {
        i64 ag = 0;
        if (affine_eval(hx, mul, add, &ag) && ag == hy) {
            copy_cap(why, wcap, "FAIL_CLOSED the observations underdetermine the compatibility transformation.");
            return CP_FAIL;
        }
    }
    if (sq) {
        if (!retain_spec(name, "square")) {
            copy_cap(why, wcap, "FAIL_CLOSED the verified compatibility skill could not be retained.");
            return CP_FAIL;
        }
        return CP_OK;
    }
    if (af == 1) {
        if (!affine_eval(hx, mul, add, &got) || !affine_eval(hx, mul, add, &chk) || got != chk || got != hy) {
            copy_cap(why, wcap, "FAIL_CLOSED independent held-out evaluation disagreed.");
            return CP_FAIL;
        }
        affine_spec(mul, add, spec, sizeof spec);
        if (!retain_spec(name, spec)) {
            copy_cap(why, wcap, "FAIL_CLOSED the verified compatibility skill could not be retained.");
            return CP_FAIL;
        }
        if (!skill_eval_name(name, 11, &got, 0) || !observe_pair(name, 11, &chk) || got != chk) {
            copy_cap(why, wcap, "FAIL_CLOSED retained compatibility disagreed with an unseen native input.");
            return CP_FAIL;
        }
        return CP_OK;
    }
    if (af == -3) {
        copy_cap(why, wcap, "FAIL_CLOSED compatibility reconstruction overflowed.");
        return CP_FAIL;
    }
    copy_cap(why, wcap, "FAIL_CLOSED no unique compatibility transformation fits the observations.");
    return CP_FAIL;
}

static int parse_apply(const char *q, char *name, u32 ncap, i64 *x) {
    const char *p = q;
    u32 n = 0;
    char tok[CP_NAME];
    if (!q || !name || !x) return 0;
    name[0] = 0;
    while (*p == ' ' || *p == '\t') p++;
    if (!is_id0(*p)) return 0;
    while (is_id(*p) && n + 1 < ncap) name[n++] = lowc(*p++);
    name[n] = 0;
    if (!name[0] || ieq(name, "compat") || ieq(name, "what") || ieq(name, "observe")) return 0;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '(') {
        p++;
        while (*p == ' ') p++;
        n = 0;
        if (*p == '-') tok[n++] = *p++;
        while (*p >= '0' && *p <= '9' && n + 1 < sizeof tok) tok[n++] = *p++;
        tok[n] = 0;
        while (*p == ' ') p++;
        if (*p != ')') return 0;
        p++;
        while (*p == ' ' || *p == '\t' || *p == '?' || *p == '.') p++;
        if (*p) return 0;
        return parse_i64(tok, x);
    }
    if ((lowc(p[0]) == 'o' && lowc(p[1]) == 'f' && (p[2] == ' ' || p[2] == '\t'))) {
        p += 2;
        while (*p == ' ' || *p == '\t') p++;
    }
    n = 0;
    if (*p == '-') tok[n++] = *p++;
    while (*p >= '0' && *p <= '9' && n + 1 < sizeof tok) tok[n++] = *p++;
    tok[n] = 0;
    while (*p == ' ' || *p == '\t' || *p == '?' || *p == '.') p++;
    if (*p) return 0;
    return tok[0] && parse_i64(tok, x);
}

static int parse_reverse(const char *q, char *name, u32 ncap, i64 *target) {
    const char *p = q;
    u32 n = 0;
    char tok[32];
    if (!q || !has_word(q, "x")) return 0;
    if (!has_word(q, "if") && !has_word(q, "=") && !has_word(q, "equals")) {
        /* still allow "wral(x)=80" */
    }
    while (*p) {
        while (*p && !is_id0(*p)) p++;
        if (!*p) break;
        n = 0;
        while (is_id(*p) && n + 1 < ncap) name[n++] = lowc(*p++);
        name[n] = 0;
        while (*p == ' ') p++;
        if (*p == '(') {
            p++;
            while (*p == ' ') p++;
            if (lowc(*p) != 'x') continue;
            p++;
            while (*p == ' ') p++;
            if (*p != ')') continue;
            p++;
        } else if (lowc(*p) == 'x' && !is_id(p[1])) {
            p++;
        } else continue;
        while (*p == ' ') p++;
        if (*p == '=') p++;
        else if (lowc(p[0]) == 'e' && lowc(p[1]) == 'q') {
            while (*p && *p != ' ' && *p != '=') p++;
            while (*p == ' ' || *p == '=') p++;
        } else continue;
        while (*p == ' ') p++;
        n = 0;
        if (*p == '-') tok[n++] = *p++;
        while (*p >= '0' && *p <= '9' && n + 1 < sizeof tok) tok[n++] = *p++;
        tok[n] = 0;
        if (name[0] && parse_i64(tok, target) && !ieq(name, "x")) return 1;
    }
    return 0;
}

static int invert_skill(const char *name, i64 y, i64 *x, char *why, u32 wcap, u32 depth) {
    char spec[CP_SPEC], prov[64], inner[CP_NAME];
    int kind = 0; i64 mul = 0, add = 0, t = 0, mid = 0, chk = 0;
    if (depth > 6) return 0;
    spec[0] = 0;
    if (!gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, name, spec, sizeof spec, prov, sizeof prov) ||
        !parse_skill(spec, &kind, &mul, &add, inner, sizeof inner)) {
        copy_cap(why, wcap, "FAIL_CLOSED a required compatibility skill is missing.");
        return 0;
    }
    if (kind == SK_SQUARE || kind == SK_AFTER_SQ) {
        copy_cap(why, wcap, "FAIL_CLOSED reverse reconstruction is ambiguous.");
        return -1;
    }
    if (kind == SK_AFFINE || kind == SK_AFTER) {
        if (!mul) {
            copy_cap(why, wcap, y == add ? "FAIL_CLOSED reverse reconstruction is ambiguous." :
                     "FAIL_CLOSED reverse reconstruction is impossible.");
            return y == add ? -1 : 0;
        }
        if (!isub(y, add, &t) || !idiv_exact(t, mul, &mid)) {
            copy_cap(why, wcap, "FAIL_CLOSED reverse reconstruction left a remainder.");
            return 0;
        }
        if (kind == SK_AFFINE) {
            if (!affine_eval(mid, mul, add, &chk) || chk != y) return 0;
            *x = mid; return 1;
        }
        if (!invert_skill(inner, mid, x, why, wcap, depth + 1)) return 0;
        if (!skill_eval_name(name, *x, &chk, 0) || chk != y) return 0;
        return 1;
    }
    return 0;
}

static int compat_status(char *out, u32 cap) {
    char spec[CP_SPEC], prov[64];
    u32 n = 0, missing = 0;
    copy_cap(out, cap, "compat independent stores preserved");
    n = slen(out);
    {
        u32 got = 0; char *text = gv3_intel_load(&got), *line, *c;
        if (text) {
            c = text;
            while ((line = gv_line(&c)) != 0) {
                char nm[CP_NAME]; u32 k = 0; const char *p;
                if (!(line[0] == 'r' && line[1] == 'u' && line[2] == 'l' && line[3] == 'e' && line[4] == ' ')) continue;
                p = line + 5;
                while (p[k] && p[k] != '(' && p[k] != '=' && p[k] != ' ' && k + 1 < sizeof nm) {
                    nm[k] = lowc(p[k]); k++;
                }
                nm[k] = 0;
                if (!nm[0]) continue;
                spec[0] = 0;
                if (!gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, nm, spec, sizeof spec, prov, sizeof prov) || !spec[0])
                    missing++;
            }
            gv_free(text);
        }
    }
    if (n + 24 < cap) {
        const char *s = missing ? "; incompatible names present" : "; no pending incompatibility";
        u32 k = 0;
        while (s[k] && n + 1 < cap) out[n++] = s[k++];
        out[n] = 0;
    }
    return CP_OK;
}

static int compat_learn_all(char *out, u32 cap) {
    u32 got = 0, learned = 0; char *text = gv3_intel_load(&got), *line, *c, why[128];
    if (!text) {
        copy_cap(out, cap, "FAIL_CLOSED no digested representation is available.");
        return CP_FAIL;
    }
    c = text;
    while ((line = gv_line(&c)) != 0) {
        char nm[CP_NAME]; u32 k = 0; const char *p; int rc;
        if (!(line[0] == 'r' && line[1] == 'u' && line[2] == 'l' && line[3] == 'e' && line[4] == ' ')) continue;
        p = line + 5;
        while (p[k] && p[k] != '(' && p[k] != '=' && p[k] != ' ' && k + 1 < sizeof nm) {
            nm[k] = lowc(p[k]); k++;
        }
        nm[k] = 0;
        if (!nm[0]) continue;
        rc = ensure_compat(nm, why, sizeof why, 0);
        if (rc == CP_FAIL) { gv_free(text); copy_cap(out, cap, why); return CP_FAIL; }
        if (rc == CP_OK) learned++;
    }
    gv_free(text);
    if (!learned) {
        copy_cap(out, cap, "FAIL_CLOSED no compatible procedure could be reconstructed.");
        return CP_FAIL;
    }
    copy_cap(out, cap, "compat learned");
    return CP_OK;
}

int gv3_compat_query(const char *q, char *out, u32 cap) {
    char name[CP_NAME], why[128];
    i64 x = 0, y = 0, chk = 0, target = 0;
    int rc;
    if (!out || cap < 8) return CP_FAIL;
    out[0] = 0;
    if (!q || !q[0]) return CP_NONE;
    if (ieq(q, "compat") || ieq(q, "compat status")) return compat_status(out, cap);
    if (ieq(q, "compat learn") || ieq(q, "compat discover")) return compat_learn_all(out, cap);
    if (parse_reverse(q, name, sizeof name, &target)) {
        rc = ensure_compat(name, why, sizeof why, 0);
        if (rc == CP_NONE) return CP_NONE;
        if (rc == CP_FAIL) { copy_cap(out, cap, why); return CP_FAIL; }
        rc = invert_skill(name, target, &x, why, sizeof why, 0);
        if (rc < 0) { copy_cap(out, cap, why[0] ? why : "FAIL_CLOSED reverse reconstruction is ambiguous."); return CP_FAIL; }
        if (!rc) { copy_cap(out, cap, why[0] ? why : "FAIL_CLOSED reverse reconstruction failed."); return CP_FAIL; }
        return put_num(out, cap, x);
    }
    if (!parse_apply(q, name, sizeof name, &x)) return CP_NONE;
    rc = ensure_compat(name, why, sizeof why, 0);
    if (rc == CP_NONE) return CP_NONE;
    if (rc == CP_FAIL) { copy_cap(out, cap, why[0] ? why : "FAIL_CLOSED compatibility reconstruction failed."); return CP_FAIL; }
    if (!skill_eval_name(name, x, &y, 0) || !skill_eval_name(name, x, &chk, 0) || y != chk) {
        copy_cap(out, cap, "FAIL_CLOSED independent compatibility evaluation disagreed.");
        return CP_FAIL;
    }
    return put_num(out, cap, y);
}
