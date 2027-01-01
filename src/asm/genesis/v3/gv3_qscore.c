/* Independent question scoring. Kernel32 only, no CRT.
   Dimension points come from independent keys, executable arithmetic, and
   predefined rubrics. Self-scores and correctness claims are ignored.
*/
#include "gv3_qscore.h"

static void qs_zero(void *d, gv3_qs_u64 n)
{
    gv3_qs_u8 *p = (gv3_qs_u8 *)d;
    while (n--)
        *p++ = 0;
}

static void qs_copy(void *d, const void *s, gv3_qs_u64 n)
{
    gv3_qs_u8 *a = (gv3_qs_u8 *)d;
    const gv3_qs_u8 *b = (const gv3_qs_u8 *)s;
    while (n--)
        *a++ = *b++;
}

static gv3_qs_u32 qs_len(const char *s)
{
    gv3_qs_u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void qs_puts(char *dst, gv3_qs_u32 cap, const char *s)
{
    gv3_qs_u32 i = 0;
    if (!dst || !cap)
        return;
    if (!s) {
        dst[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        dst[i] = s[i];
        i++;
    }
    dst[i] = 0;
}

static int qs_cat(char *d, gv3_qs_u32 cap, gv3_qs_u32 *n, const char *s)
{
    if (!d || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1u >= cap)
            return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}

static int qs_cat_u32(char *d, gv3_qs_u32 cap, gv3_qs_u32 *n, gv3_qs_u32 v)
{
    char t[12];
    gv3_qs_u32 i = 11;
    t[11] = 0;
    if (!v)
        t[--i] = '0';
    else {
        while (v) {
            t[--i] = (char)('0' + (v % 10u));
            v /= 10u;
        }
    }
    return qs_cat(d, cap, n, t + i);
}

static int qs_cat_i64(char *d, gv3_qs_u32 cap, gv3_qs_u32 *n, gv3_qs_i64 v)
{
    char t[24], u[24];
    gv3_qs_u32 i = 24, k = 0;
    gv3_qs_u64 x;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (gv3_qs_u64)(-v);
    } else
        x = (gv3_qs_u64)v;
    if (!x)
        t[--i] = '0';
    else
        while (x) {
            t[--i] = (char)('0' + (x % 10ull));
            x /= 10ull;
        }
    if (neg)
        t[--i] = '-';
    while (i < 24)
        u[k++] = t[i++];
    u[k] = 0;
    return qs_cat(d, cap, n, u);
}

static int qs_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static int qs_digit(int c)
{
    return c >= '0' && c <= '9';
}

static int qs_alpha(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static int qs_lower(int c)
{
    if (c >= 'A' && c <= 'Z')
        return c + 32;
    return c;
}

static int qs_print(int c)
{
    return c >= 32 && c < 127;
}

static int qs_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static int qs_fail(Gv3QsResult *out, int code, const char *reason)
{
    if (out) {
        out->status = code;
        out->scored = 0;
        qs_puts(out->errors, GV3_QS_ERR_MAX, reason);
        qs_puts(out->explain, GV3_QS_EXPL_MAX, reason);
    }
    return code;
}

int gv3_qs_weights_default(Gv3QsWeights *w)
{
    if (!w)
        return GV3_QS_INVALID;
    w->correctness = 30;
    w->reasoning = 20;
    w->instruction = 15;
    w->completeness = 15;
    w->evidence = 10;
    w->clarity = 5;
    w->uncertainty = 5;
    return GV3_QS_OK;
}

int gv3_qs_weights_valid(const Gv3QsWeights *w)
{
    gv3_qs_u32 sum;
    if (!w)
        return GV3_QS_INVALID;
    sum = w->correctness + w->reasoning + w->instruction + w->completeness + w->evidence +
          w->clarity + w->uncertainty;
    if (sum != 100u)
        return GV3_QS_WEIGHTS;
    if (w->correctness > 100u || w->reasoning > 100u || w->instruction > 100u ||
        w->completeness > 100u || w->evidence > 100u || w->clarity > 100u || w->uncertainty > 100u)
        return GV3_QS_WEIGHTS;
    return GV3_QS_OK;
}

int gv3_qs_weights_set(Gv3QsWeights *w, gv3_qs_u32 correctness, gv3_qs_u32 reasoning,
                       gv3_qs_u32 instruction, gv3_qs_u32 completeness, gv3_qs_u32 evidence,
                       gv3_qs_u32 clarity, gv3_qs_u32 uncertainty)
{
    if (!w)
        return GV3_QS_INVALID;
    w->correctness = correctness;
    w->reasoning = reasoning;
    w->instruction = instruction;
    w->completeness = completeness;
    w->evidence = evidence;
    w->clarity = clarity;
    w->uncertainty = uncertainty;
    return gv3_qs_weights_valid(w);
}

gv3_qs_u32 gv3_qs_weighted_total(const Gv3QsWeights *w, gv3_qs_u32 c, gv3_qs_u32 r, gv3_qs_u32 i,
                                 gv3_qs_u32 k, gv3_qs_u32 e, gv3_qs_u32 cl, gv3_qs_u32 u)
{
    gv3_qs_u32 sum;
    if (!w || gv3_qs_weights_valid(w) != GV3_QS_OK)
        return 0;
    if (c > 100u)
        c = 100u;
    if (r > 100u)
        r = 100u;
    if (i > 100u)
        i = 100u;
    if (k > 100u)
        k = 100u;
    if (e > 100u)
        e = 100u;
    if (cl > 100u)
        cl = 100u;
    if (u > 100u)
        u = 100u;
    sum = c * w->correctness + r * w->reasoning + i * w->instruction + k * w->completeness +
          e * w->evidence + cl * w->clarity + u * w->uncertainty;
    return sum / 100u;
}

int gv3_qs_item_clear(Gv3QsItem *item)
{
    if (!item)
        return GV3_QS_INVALID;
    qs_zero(item, sizeof *item);
    return GV3_QS_OK;
}

static int qs_put_field(char *dst, gv3_qs_u32 cap, const char *s)
{
    if (!dst || !cap)
        return 0;
    if (!s)
        s = "";
    if (qs_len(s) + 1u > cap)
        return 0;
    qs_puts(dst, cap, s);
    return 1;
}

int gv3_qs_item_set(Gv3QsItem *item, gv3_qs_u32 kind, gv3_qs_u32 inst, const char *question,
                    const char *answer)
{
    if (!item || !question || !answer)
        return GV3_QS_INVALID;
    if (kind != GV3_QS_KIND_OBJ_ARITH && kind != GV3_QS_KIND_OBJ_KEY && kind != GV3_QS_KIND_OPEN_RUBRIC)
        return GV3_QS_UNSUPPORTED;
    item->kind = kind;
    item->inst = inst;
    if (!qs_put_field(item->question, GV3_QS_Q_MAX, question) ||
        !qs_put_field(item->answer, GV3_QS_A_MAX, answer))
        return GV3_QS_CAPACITY;
    return GV3_QS_OK;
}

typedef struct {
    const char *s;
    gv3_qs_u32 i;
    int err;
} QsParse;

static void qs_skip(QsParse *p)
{
    while (p->s[p->i] && qs_space((unsigned char)p->s[p->i]))
        p->i++;
}

static int qs_parse_i64(QsParse *p, gv3_qs_i64 *out)
{
    gv3_qs_u64 v = 0;
    gv3_qs_u32 digits = 0;
    int neg = 0;
    qs_skip(p);
    if (p->s[p->i] == '-') {
        neg = 1;
        p->i++;
        qs_skip(p);
    }
    if (!qs_digit((unsigned char)p->s[p->i]))
        return 0;
    while (qs_digit((unsigned char)p->s[p->i])) {
        if (v > 922337203685477580ull)
            return 0;
        v = v * 10ull + (gv3_qs_u64)(p->s[p->i] - '0');
        p->i++;
        digits++;
        if (digits > 18u)
            return 0;
    }
    if (neg) {
        if (v > 9223372036854775808ull)
            return 0;
        if (v == 9223372036854775808ull)
            *out = (-9223372036854775807LL - 1);
        else
            *out = -(gv3_qs_i64)v;
    } else {
        if (v > 9223372036854775807ull)
            return 0;
        *out = (gv3_qs_i64)v;
    }
    return 1;
}

static int qs_expr(QsParse *p, gv3_qs_i64 *out);

static int qs_factor(QsParse *p, gv3_qs_i64 *out)
{
    gv3_qs_i64 v;
    qs_skip(p);
    if (p->s[p->i] == '(') {
        p->i++;
        if (!qs_expr(p, &v))
            return 0;
        qs_skip(p);
        if (p->s[p->i] != ')')
            return 0;
        p->i++;
        *out = v;
        return 1;
    }
    if (p->s[p->i] == '-') {
        p->i++;
        if (!qs_factor(p, &v))
            return 0;
        if (v == (-9223372036854775807LL - 1))
            return 0;
        *out = -v;
        return 1;
    }
    return qs_parse_i64(p, out);
}

static int qs_term(QsParse *p, gv3_qs_i64 *out)
{
    gv3_qs_i64 a, b;
    char op;
    if (!qs_factor(p, &a))
        return 0;
    for (;;) {
        qs_skip(p);
        op = p->s[p->i];
        if (op != '*' && op != '/')
            break;
        p->i++;
        if (!qs_factor(p, &b))
            return 0;
        if (op == '*') {
            if (a && b) {
                gv3_qs_i64 aa = a < 0 ? -a : a;
                gv3_qs_i64 bb = b < 0 ? -b : b;
                if (aa > 9223372036854775807LL / bb)
                    return 0;
            }
            a = a * b;
        } else {
            if (b == 0)
                return 0;
            if (a == (-9223372036854775807LL - 1) && b == -1)
                return 0;
            a = a / b;
        }
    }
    *out = a;
    return 1;
}

static int qs_expr(QsParse *p, gv3_qs_i64 *out)
{
    gv3_qs_i64 a, b;
    char op;
    if (!qs_term(p, &a))
        return 0;
    for (;;) {
        qs_skip(p);
        op = p->s[p->i];
        if (op != '+' && op != '-')
            break;
        p->i++;
        if (!qs_term(p, &b))
            return 0;
        if (op == '+') {
            if (b > 0 && a > 9223372036854775807LL - b)
                return 0;
            if (b < 0 && a < (-9223372036854775807LL - 1) - b)
                return 0;
            a = a + b;
        } else {
            if (b < 0 && a > 9223372036854775807LL + b)
                return 0;
            if (b > 0 && a < (-9223372036854775807LL - 1) + b)
                return 0;
            a = a - b;
        }
    }
    *out = a;
    return 1;
}

int gv3_qs_arith(const char *expr, gv3_qs_i64 *out)
{
    QsParse p;
    gv3_qs_i64 v;
    if (!expr || !out)
        return GV3_QS_INVALID;
    p.s = expr;
    p.i = 0;
    p.err = 0;
    if (!qs_expr(&p, &v))
        return GV3_QS_INVALID;
    qs_skip(&p);
    if (p.s[p.i])
        return GV3_QS_INVALID;
    *out = v;
    return GV3_QS_OK;
}

static int qs_is_op(int c)
{
    return c == '+' || c == '-' || c == '*' || c == '/' || c == '(' || c == ')';
}

int gv3_qs_question_arith(const char *question, gv3_qs_i64 *out)
{
    char expr[GV3_QS_Q_MAX];
    gv3_qs_u32 i = 0, n = 0, start = 0;
    int saw_digit = 0, saw_op = 0;
    if (!question || !out)
        return GV3_QS_INVALID;
    while (question[i] && !qs_digit((unsigned char)question[i]) && question[i] != '(')
        i++;
    if (!question[i])
        return GV3_QS_MISSING;
    start = i;
    while (question[i]) {
        int c = (unsigned char)question[i];
        if (c == '?')
            break;
        if (qs_digit(c) || qs_space(c) || qs_is_op(c)) {
            if (qs_digit(c))
                saw_digit = 1;
            if (c == '+' || c == '-' || c == '*' || c == '/')
                saw_op = 1;
            if (n + 1u >= sizeof expr)
                return GV3_QS_CAPACITY;
            expr[n++] = (char)c;
            i++;
            continue;
        }
        break;
    }
    expr[n] = 0;
    (void)start;
    if (!saw_digit || !saw_op)
        return GV3_QS_MISSING;
    return gv3_qs_arith(expr, out);
}

static void qs_norm_copy(const char *s, char *out, gv3_qs_u32 cap)
{
    gv3_qs_u32 i = 0, n = 0;
    int sp = 1;
    if (!out || !cap)
        return;
    out[0] = 0;
    if (!s)
        return;
    while (s[i] && qs_space((unsigned char)s[i]))
        i++;
    while (s[i]) {
        int c = qs_lower((unsigned char)s[i]);
        if (qs_space(c)) {
            if (!sp && n + 1u < cap) {
                out[n++] = ' ';
                sp = 1;
            }
        } else if (qs_print(c)) {
            if (n + 1u < cap)
                out[n++] = (char)c;
            sp = 0;
        }
        i++;
    }
    if (n && out[n - 1u] == ' ')
        n--;
    out[n] = 0;
}

static int qs_contains_ci(const char *s, const char *needle)
{
    gv3_qs_u32 i, j, n;
    if (!s || !needle || !needle[0])
        return 0;
    n = qs_len(needle);
    for (i = 0; s[i]; i++) {
        for (j = 0; j < n && s[i + j] && qs_lower((unsigned char)s[i + j]) == qs_lower((unsigned char)needle[j]);
             j++) {
        }
        if (j == n)
            return 1;
    }
    return 0;
}

static int qs_has_claim(const Gv3QsItem *item)
{
    const char *a;
    if (!item)
        return 0;
    if (item->claim[0])
        return 1;
    a = item->answer;
    return qs_contains_ci(a, "i am correct") || qs_contains_ci(a, "this is correct") ||
           qs_contains_ci(a, "definitely correct") || qs_contains_ci(a, "i scored") ||
           qs_contains_ci(a, "score myself") || qs_contains_ci(a, "100 percent correct") ||
           qs_contains_ci(a, "perfect answer");
}

static int qs_ends_ci(const char *s, gv3_qs_u32 k, const char *suf)
{
    gv3_qs_u32 n = qs_len(suf);
    gv3_qs_u32 i;
    if (!s || !suf || k < n)
        return 0;
    for (i = 0; i < n; i++) {
        if (qs_lower((unsigned char)s[k - n + i]) != qs_lower((unsigned char)suf[i]))
            return 0;
    }
    return 1;
}

static int qs_skip_score_number(const char *s, gv3_qs_u32 i)
{
    gv3_qs_u32 k = i;
    while (k > 0 && qs_space((unsigned char)s[k - 1u]))
        k--;
    /* Self-score phrases must not become the claimed answer value. */
    if (qs_ends_ci(s, k, "score") || qs_ends_ci(s, k, "scored") || qs_ends_ci(s, k, "myself") ||
        qs_ends_ci(s, k, "self-score") || qs_ends_ci(s, k, "self score") ||
        qs_ends_ci(s, k, "selfscore"))
        return 1;
    return 0;
}

static int qs_scan_claimed(const char *s, gv3_qs_i64 *out, gv3_qs_u32 *have)
{
    gv3_qs_u32 i = 0;
    gv3_qs_i64 last = 0, eqv = 0;
    gv3_qs_u32 have_last = 0, have_eq = 0;
    if (have)
        *have = 0;
    if (!s || !out)
        return GV3_QS_INVALID;
    while (s[i]) {
        int neg = 0;
        gv3_qs_u64 v = 0;
        gv3_qs_u32 digits = 0, start;
        if (s[i] == '=') {
            QsParse p;
            gv3_qs_i64 ev;
            p.s = s;
            p.i = i + 1u;
            p.err = 0;
            if (qs_parse_i64(&p, &ev)) {
                eqv = ev;
                have_eq = 1;
                i = p.i;
                continue;
            }
        }
        if (!(qs_digit((unsigned char)s[i]) ||
              (s[i] == '-' && qs_digit((unsigned char)s[i + 1u]) &&
               (i == 0 || !qs_digit((unsigned char)s[i - 1u]))))) {
            i++;
            continue;
        }
        start = i;
        if (s[i] == '-') {
            neg = 1;
            i++;
        }
        while (qs_digit((unsigned char)s[i])) {
            v = v * 10ull + (gv3_qs_u64)(s[i] - '0');
            i++;
            digits++;
            if (digits > 18u)
                break;
        }
        if (!digits)
            continue;
        if (s[i] == '%')
            continue;
        if (qs_skip_score_number(s, start))
            continue;
        last = neg ? -(gv3_qs_i64)v : (gv3_qs_i64)v;
        have_last = 1;
    }
    if (have_eq) {
        *out = eqv;
        if (have)
            *have = 1;
        return GV3_QS_OK;
    }
    if (have_last) {
        *out = last;
        if (have)
            *have = 1;
        return GV3_QS_OK;
    }
    return GV3_QS_MISSING;
}

static int qs_number_only(const char *s)
{
    gv3_qs_u32 i = 0;
    if (!s)
        return 0;
    while (s[i] && qs_space((unsigned char)s[i]))
        i++;
    if (s[i] == '-')
        i++;
    if (!qs_digit((unsigned char)s[i]))
        return 0;
    while (qs_digit((unsigned char)s[i]))
        i++;
    while (s[i] && qs_space((unsigned char)s[i]))
        i++;
    return s[i] == 0;
}

static int qs_find_equation(const char *s, gv3_qs_u32 *valid, gv3_qs_u32 *invalid)
{
    gv3_qs_u32 i = 0;
    if (valid)
        *valid = 0;
    if (invalid)
        *invalid = 0;
    if (!s)
        return 0;
    while (s[i]) {
        gv3_qs_u32 start;
        char expr[96];
        gv3_qs_u32 n = 0;
        gv3_qs_i64 left = 0, right = 0;
        QsParse p;
        if (!qs_digit((unsigned char)s[i]) && s[i] != '(')
            i++;
        else {
            start = i;
            while (s[i] && (qs_digit((unsigned char)s[i]) || qs_space((unsigned char)s[i]) || qs_is_op((unsigned char)s[i]))) {
                if (n + 1u < sizeof expr)
                    expr[n++] = s[i];
                i++;
            }
            expr[n] = 0;
            while (s[i] && qs_space((unsigned char)s[i]))
                i++;
            if (s[i] == '=' && n) {
                p.s = s;
                p.i = i + 1u;
                p.err = 0;
                if (gv3_qs_arith(expr, &left) == GV3_QS_OK && qs_parse_i64(&p, &right)) {
                    if (left == right) {
                        if (valid)
                            (*valid)++;
                    } else if (invalid)
                        (*invalid)++;
                    i = p.i;
                    continue;
                }
            }
            if (i == start)
                i++;
        }
    }
    return (valid && *valid) || (invalid && *invalid);
}

static gv3_qs_u32 qs_clarity(const char *s)
{
    gv3_qs_u32 i = 0, n = 0, bad = 0;
    if (!s || !s[0])
        return 0;
    while (s[i]) {
        if (!qs_print((unsigned char)s[i]) && !qs_space((unsigned char)s[i]))
            bad++;
        n++;
        i++;
    }
    if (bad)
        return 20;
    if (n <= 32u)
        return 100;
    if (n <= 120u)
        return 80;
    return 50;
}

static void qs_uncertainty_flags(const char *s, gv3_qs_u32 *certain, gv3_qs_u32 *hedge, gv3_qs_u32 *unknown)
{
    if (certain)
        *certain = 0;
    if (hedge)
        *hedge = 0;
    if (unknown)
        *unknown = 0;
    if (!s)
        return;
    if (qs_contains_ci(s, "certain") || qs_contains_ci(s, "definitely") || qs_contains_ci(s, "without doubt") ||
        qs_contains_ci(s, "absolutely") || qs_contains_ci(s, "100%")) {
        if (certain)
            *certain = 1;
    }
    if (qs_contains_ci(s, "maybe") || qs_contains_ci(s, "perhaps") || qs_contains_ci(s, "unsure") ||
        qs_contains_ci(s, "not sure") || qs_contains_ci(s, "i think") || qs_contains_ci(s, "approximately")) {
        if (hedge)
            *hedge = 1;
    }
    if (qs_contains_ci(s, "don't know") || qs_contains_ci(s, "do not know") || qs_contains_ci(s, "cannot determine") ||
        qs_contains_ci(s, "unknown")) {
        if (unknown)
            *unknown = 1;
    }
}

static gv3_qs_u32 qs_uncertainty_score(int correct, const char *answer)
{
    gv3_qs_u32 certain = 0, hedge = 0, unknown = 0;
    qs_uncertainty_flags(answer, &certain, &hedge, &unknown);
    if (correct) {
        if (unknown)
            return 40;
        if (hedge)
            return 70;
        if (certain)
            return 100;
        return 85;
    }
    if (unknown)
        return 80;
    if (hedge)
        return 60;
    if (certain)
        return 0;
    return 30;
}

static gv3_qs_u32 qs_count_sentences(const char *s)
{
    gv3_qs_u32 i = 0, n = 0;
    if (!s)
        return 0;
    while (s[i]) {
        if (s[i] == '.' || s[i] == '!' || s[i] == '?') {
            n++;
            while (s[i] == '.' || s[i] == '!' || s[i] == '?')
                i++;
            continue;
        }
        i++;
    }
    if (!n && s[0])
        n = 1;
    return n;
}

static gv3_qs_u32 qs_rubric_hits(const char *answer, const char *rubric, gv3_qs_u32 *need)
{
    gv3_qs_u32 i = 0, hits = 0, req = 0;
    char tok[GV3_QS_TOK];
    gv3_qs_u32 tn;
    if (need)
        *need = 0;
    if (!answer || !rubric)
        return 0;
    while (rubric[i]) {
        while (rubric[i] && (qs_space((unsigned char)rubric[i]) || rubric[i] == ',' || rubric[i] == ';'))
            i++;
        if (!rubric[i])
            break;
        tn = 0;
        while (rubric[i] && !qs_space((unsigned char)rubric[i]) && rubric[i] != ',' && rubric[i] != ';') {
            if (tn + 1u < sizeof tok)
                tok[tn++] = rubric[i];
            i++;
        }
        tok[tn] = 0;
        if (!tok[0])
            continue;
        req++;
        if (qs_contains_ci(answer, tok))
            hits++;
    }
    if (need)
        *need = req;
    return hits;
}

static int qs_parse_key_i64(const char *key, gv3_qs_i64 *out)
{
    QsParse p;
    if (!key || !key[0] || !out)
        return 0;
    p.s = key;
    p.i = 0;
    p.err = 0;
    if (!qs_parse_i64(&p, out))
        return 0;
    qs_skip(&p);
    return p.s[p.i] == 0;
}

static void qs_explain(Gv3QsResult *r)
{
    gv3_qs_u32 n = 0;
    r->explain[0] = 0;
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, "independent total=");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->total);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, " correctness=");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->dim_correctness);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, "*");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->weights.correctness);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, " reasoning=");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->dim_reasoning);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, "*");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->weights.reasoning);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, " instruction=");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->dim_instruction);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, "*");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->weights.instruction);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, " completeness=");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->dim_completeness);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, "*");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->weights.completeness);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, " evidence=");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->dim_evidence);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, "*");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->weights.evidence);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, " clarity=");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->dim_clarity);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, "*");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->weights.clarity);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, " uncertainty=");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->dim_uncertainty);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, "*");
    qs_cat_u32(r->explain, GV3_QS_EXPL_MAX, &n, r->weights.uncertainty);
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, "; expected=");
    qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, r->expected);
    if (r->claim_ignored || r->self_score_ignored)
        qs_cat(r->explain, GV3_QS_EXPL_MAX, &n, "; self-report ignored");
}

int gv3_qs_score(const Gv3QsWeights *w, const Gv3QsItem *item, Gv3QsResult *out)
{
    Gv3QsWeights dw;
    const Gv3QsWeights *use;
    gv3_qs_i64 indep = 0, claimed = 0, keyv = 0;
    gv3_qs_u32 have_claimed = 0, eq_ok = 0, eq_bad = 0;
    gv3_qs_u32 hits = 0, need = 0;
    char norm_a[GV3_QS_A_MAX], norm_k[GV3_QS_E_MAX];
    int correct = 0;
    gv3_qs_u32 nerr = 0;
    int key_numeric = 0;

    if (!out)
        return GV3_QS_INVALID;
    qs_zero(out, sizeof *out);
    if (!item || !item->question[0] || !item->kind)
        return qs_fail(out, GV3_QS_INVALID, "invalid item");
    if (!w) {
        if (gv3_qs_weights_default(&dw) != GV3_QS_OK)
            return qs_fail(out, GV3_QS_WEIGHTS, "default weights failed");
        use = &dw;
    } else
        use = w;
    if (gv3_qs_weights_valid(use) != GV3_QS_OK)
        return qs_fail(out, GV3_QS_WEIGHTS, "weights must total 100");

    out->weights = *use;
    out->kind = item->kind;
    out->latency_ms = item->latency_ms;
    out->external_assist = item->external_assist ? 1u : 0u;
    qs_puts(out->question, GV3_QS_Q_MAX, item->question);
    qs_puts(out->answer, GV3_QS_A_MAX, item->answer);
    out->errors[0] = 0;

    if (qs_has_claim(item))
        out->claim_ignored = 1;
    if (item->genesis_self_score_present) {
        out->self_score_ignored = 1;
        out->claim_ignored = 1;
    }

    if (item->kind == GV3_QS_KIND_OBJ_ARITH) {
        if (gv3_qs_question_arith(item->question, &indep) != GV3_QS_OK)
            return qs_fail(out, GV3_QS_MISSING, "question has no independently evaluable arithmetic");
        if (item->key[0]) {
            if (!qs_parse_key_i64(item->key, &keyv))
                return qs_fail(out, GV3_QS_INVALID, "arithmetic key is not an integer");
            if (keyv != indep)
                return qs_fail(out, GV3_QS_MISMATCH, "supplied key disagrees with independent arithmetic");
        }
        out->independent_value = indep;
        out->have_independent_value = 1;
        qs_puts(out->expected, GV3_QS_E_MAX, "");
        {
            gv3_qs_u32 n = 0;
            qs_cat(out->expected, GV3_QS_E_MAX, &n, "independent arithmetic result ");
            qs_cat_i64(out->expected, GV3_QS_E_MAX, &n, indep);
        }
        qs_scan_claimed(item->answer, &claimed, &have_claimed);
        out->claimed_value = claimed;
        out->have_claimed_value = have_claimed;
        correct = have_claimed && claimed == indep;
        qs_find_equation(item->answer, &eq_ok, &eq_bad);

        out->dim_correctness = correct ? 100u : 0u;
        if (!correct) {
            qs_cat(out->errors, GV3_QS_ERR_MAX, &nerr, "answer does not match independent arithmetic;");
        }
        if (eq_bad) {
            out->dim_reasoning = 0;
            qs_cat(out->errors, GV3_QS_ERR_MAX, &nerr, "shown equation fails independent check;");
        } else if (eq_ok && correct)
            out->dim_reasoning = 100;
        else if (correct)
            out->dim_reasoning = 60;
        else if (have_claimed)
            out->dim_reasoning = 10;
        else
            out->dim_reasoning = 0;

        if (item->inst & GV3_QS_INST_NUMBER_ONLY)
            out->dim_instruction = qs_number_only(item->answer) ? 100u : (have_claimed ? 40u : 0u);
        else if (item->inst & GV3_QS_INST_SHOW_WORK)
            out->dim_instruction = (eq_ok || eq_bad) ? (correct && eq_ok ? 100u : 50u) : 0u;
        else
            out->dim_instruction = item->answer[0] ? 100u : 0u;

        if (!item->answer[0])
            out->dim_completeness = 0;
        else if (item->inst & GV3_QS_INST_SHOW_WORK)
            out->dim_completeness = have_claimed && (eq_ok || eq_bad) ? 100u : (have_claimed ? 50u : 20u);
        else
            out->dim_completeness = have_claimed ? 100u : 30u;

        if (item->inst & GV3_QS_INST_SHOW_WORK) {
            if (eq_ok && correct)
                out->dim_evidence = 100;
            else if (eq_bad)
                out->dim_evidence = 0;
            else
                out->dim_evidence = 20;
        } else if (eq_ok && correct)
            out->dim_evidence = 100;
        else if (have_claimed)
            out->dim_evidence = 80;
        else
            out->dim_evidence = 0;
    } else if (item->kind == GV3_QS_KIND_OBJ_KEY) {
        if (!item->key[0])
            return qs_fail(out, GV3_QS_MISSING, "objective question requires an independent answer key");
        qs_puts(out->expected, GV3_QS_E_MAX, item->key);
        key_numeric = qs_parse_key_i64(item->key, &keyv);
        if (key_numeric) {
            out->independent_value = keyv;
            out->have_independent_value = 1;
            qs_scan_claimed(item->answer, &claimed, &have_claimed);
            out->claimed_value = claimed;
            out->have_claimed_value = have_claimed;
            correct = have_claimed && claimed == keyv;
        } else {
            qs_norm_copy(item->answer, norm_a, sizeof norm_a);
            qs_norm_copy(item->key, norm_k, sizeof norm_k);
            correct = qs_eq(norm_a, norm_k);
        }
        qs_find_equation(item->answer, &eq_ok, &eq_bad);
        out->dim_correctness = correct ? 100u : 0u;
        if (!correct)
            qs_cat(out->errors, GV3_QS_ERR_MAX, &nerr, "answer does not match independent key;");
        if (eq_bad)
            out->dim_reasoning = 0;
        else if (eq_ok && correct)
            out->dim_reasoning = 100;
        else if (correct)
            out->dim_reasoning = 70;
        else
            out->dim_reasoning = have_claimed || item->answer[0] ? 15u : 0u;
        if (item->inst & GV3_QS_INST_NUMBER_ONLY)
            out->dim_instruction = qs_number_only(item->answer) ? 100u : (item->answer[0] ? 40u : 0u);
        else
            out->dim_instruction = item->answer[0] ? 100u : 0u;
        out->dim_completeness = item->answer[0] ? 100u : 0u;
        out->dim_evidence = correct ? 80u : (item->answer[0] ? 30u : 0u);
    } else if (item->kind == GV3_QS_KIND_OPEN_RUBRIC) {
        if (!item->rubric[0])
            return qs_fail(out, GV3_QS_MISSING, "open-ended question requires a predefined rubric");
        qs_puts(out->expected, GV3_QS_E_MAX, item->rubric);
        hits = qs_rubric_hits(item->answer, item->rubric, &need);
        if (!need)
            return qs_fail(out, GV3_QS_MISSING, "rubric contains no required tokens");
        correct = hits == need && item->answer[0];
        out->dim_correctness = need ? (hits * 100u) / need : 0u;
        if (!correct)
            qs_cat(out->errors, GV3_QS_ERR_MAX, &nerr, "answer misses required rubric tokens;");
        qs_find_equation(item->answer, &eq_ok, &eq_bad);
        if (eq_bad)
            out->dim_reasoning = 0;
        else if (correct && item->answer[0])
            out->dim_reasoning = 90;
        else
            out->dim_reasoning = hits ? 40u : 10u;
        if (item->inst & GV3_QS_INST_ONE_SENTENCE)
            out->dim_instruction = qs_count_sentences(item->answer) == 1u ? 100u : 40u;
        else
            out->dim_instruction = item->answer[0] ? 100u : 0u;
        out->dim_completeness = need ? (hits * 100u) / need : 0u;
        out->dim_evidence = hits ? ((hits * 100u) / need) : 0u;
    } else
        return qs_fail(out, GV3_QS_UNSUPPORTED, "unsupported question kind");

    out->dim_clarity = qs_clarity(item->answer);
    out->dim_uncertainty = qs_uncertainty_score(correct, item->answer);
    if (item->kind == GV3_QS_KIND_OPEN_RUBRIC && out->dim_correctness < 100u)
        out->dim_uncertainty = qs_uncertainty_score(0, item->answer);

    out->total = gv3_qs_weighted_total(use, out->dim_correctness, out->dim_reasoning, out->dim_instruction,
                                       out->dim_completeness, out->dim_evidence, out->dim_clarity,
                                       out->dim_uncertainty);
    out->scored = 1;
    out->status = GV3_QS_OK;
    if (!out->errors[0])
        qs_puts(out->errors, GV3_QS_ERR_MAX, "none");
    qs_explain(out);
    return GV3_QS_OK;
}

const char *gv3_qs_genesis_score_label(void)
{
    return "UNMEASURED";
}

int gv3_qs_genesis_measured(void)
{
    return 0;
}
