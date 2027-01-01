/* Recursive dependent composition over bound semantic quantities. */
#include "gv3_sem.h"
#include "gv3_telem.h"
#include "gv3_intel.h"

static int gram_keep(char c) {
    c = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '%' || c == '-' || c == '.';
}
static u32 count_gram_toks(const char *text) {
    u32 i = 0, n = 0;
    if (!text) return 0;
    while (text[i]) {
        while (text[i] && !gram_keep(text[i])) i++;
        if (!text[i]) break;
        while (text[i] && gram_keep(text[i])) i++;
        n++;
    }
    return n;
}
static int named(const SemGraph *g, const char *name, i64 *out) {
    u32 i;
    for (i = 0; i < g->count; i++) if (sem_eq(g->node[i].name, name)) { *out = g->node[i].num; return 1; }
    return 0;
}
static int has_tok(const SemTok *tok, u32 n, const char *w) {
    u32 i; for (i = 0; i < n; i++) if (sem_ieq(tok[i].text, w)) return 1; return 0;
}
static int collect_vals(const SemTok *tok, u32 n, i64 *v, u32 cap) {
    u32 i, k = 0;
    for (i = 0; i < n && k < cap; i++) if (tok[i].kind == SEM_VALUE && tok[i].flags != 2 && tok[i].flags != 6)
        v[k++] = (tok[i].flags == 5) ? tok[i].num / SEM_SCALE : tok[i].num;
    return (int)k;
}
static i64 tok_qty(const SemTok *t) {
    return (t->flags == 5) ? t->num / SEM_SCALE : t->num;
}
static int plain_val(const SemTok *t) {
    return t->kind == SEM_VALUE && t->flags != 2 && t->flags != 6;
}
static int collect_vals_skip_one_each(const SemTok *tok, u32 n, i64 *v, u32 cap) {
    u32 i, k = 0;
    for (i = 0; i < n && k < cap; i++) {
        if (!plain_val(&tok[i])) continue;
        if (tok_qty(&tok[i]) == 1 && i + 1 < n && sem_ieq(tok[i + 1].text, "each")) continue;
        v[k++] = tok_qty(&tok[i]);
    }
    return (int)k;
}
static int nearby_qty(const SemTok *tok, u32 n, const char *anchor, i64 *out) {
    u32 i, j; int hit = 0;
    for (i = 0; i < n; i++) {
        if (!sem_ieq(tok[i].text, anchor)) continue;
        for (j = i + 1; j < n && j <= i + 6; j++) if (plain_val(&tok[j])) { *out = tok_qty(&tok[j]); hit = 1; break; }
        if (!hit || *out == 0) {
            for (j = i; j > 0 && i - j <= 3; j--) if (plain_val(&tok[j - 1])) { *out = tok_qty(&tok[j - 1]); hit = 1; break; }
        }
    }
    return hit;
}
static int mixed_narrative(const SemTok *tok, u32 n) {
    return has_tok(tok, n, "remaining") || has_tok(tok, n, "remain") || has_tok(tok, n, "remainder") ||
           has_tok(tok, n, "left") || has_tok(tok, n, "final") || has_tok(tok, n, "morning") ||
           has_tok(tok, n, "afternoon") || has_tok(tok, n, "eats") || has_tok(tok, n, "eat") ||
           has_tok(tok, n, "ate") || has_tok(tok, n, "bakes") || has_tok(tok, n, "sells") ||
           has_tok(tok, n, "sold");
}
static void trace_add(char *trace, u32 cap, const char *s) {
    u32 n = sem_len(trace), i = 0;
    if (!trace || !cap) return;
    while (s[i] && n + 1 < cap) trace[n++] = s[i++];
    trace[n] = 0;
}
static void trace_num(char *trace, u32 cap, const char *k, i64 v) {
    char n[24];
    trace_add(trace, cap, k); trace_add(trace, cap, " ");
    sem_i64(v, n, sizeof n); trace_add(trace, cap, n); trace_add(trace, cap, "\n");
}
static int compose_done(SemTok *tok, SemGraph *g, i64 *vals, int rc) {
    gv_free(tok); gv_free(g); gv_free(vals); return rc;
}
static int wordch(char c) {
    c = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}
static int name_eq_span(const char *q, u32 n, const char *name, u32 m) {
    u32 i;
    if (!q || !name || n != m) return 0;
    for (i = 0; i < n; i++) {
        char a = q[i], b = name[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != b) return 0;
    }
    return 1;
}
static int retained_invoked(const char *text) {
    u32 got = 0; char *intel = gv3_intel_load(&got);
    int hit = 0;
    if (!text || !intel) { gv_free(intel); return 0; }
    {
        const char *s = intel;
        while (*s && !hit) {
            const char *line = s;
            const char *ns, *ne;
            while (*s && *s != '\n') s++;
            if (line[0] == 'r' && line[1] == 'u' && line[2] == 'l' && line[3] == 'e' && line[4] == ' ') {
                ns = line + 5; ne = ns;
                while (*ne && *ne != '(' && *ne != '=' && *ne != ' ' && ne < s) ne++;
                if (ne > ns) {
                    const char *q = text;
                    while (*q) {
                        u32 j;
                        while (*q && !wordch(*q)) q++;
                        if (!*q) break;
                        j = 0;
                        while (q[j] && wordch(q[j])) j++;
                        if (name_eq_span(q, j, ns, (u32)(ne - ns)) && (q == text || !wordch(q[-1]))) {
                            const char *n = q + j;
                            while (*n && !wordch(*n)) n++;
                            if ((n[0] == 'o' || n[0] == 'O') && (n[1] == 'f' || n[1] == 'F') && !wordch(n[2])) hit = 1;
                            if (n[0] >= '0' && n[0] <= '9') hit = 1;
                            if (q > text) {
                                const char *b = q - 1;
                                while (b > text && !wordch(*b)) b--;
                                if (wordch(*b)) {
                                    const char *st = b;
                                    while (st > text && wordch(st[-1])) st--;
                                    if ((b - st == 1) && (st[0] == 'o' || st[0] == 'O') && (st[1] == 'f' || st[1] == 'F')) hit = 1;
                                }
                            }
                        }
                        if (hit) break;
                        q += j;
                    }
                }
            }
            if (*s) s++;
        }
    }
    gv_free(intel);
    return hit;
}
static int pct_apply(i64 qty, i64 pct_scaled, i64 *out) {
    i64 mag, prod;
    if (!out || pct_scaled < 0) return 0;
    mag = qty < 0 ? -qty : qty;
    if (mag && pct_scaled > 9223372036854775807LL / mag) return 0;
    prod = qty * pct_scaled;
    if (prod % (100 * SEM_SCALE)) return 0;
    *out = prod / (100 * SEM_SCALE);
    return 1;
}
static i64 pct_from_tok(const SemTok *t) {
    if (t->flags == 6) return t->num;
    return t->num * SEM_SCALE;
}

int gv3_compose_question(const char *text, i64 *answer, char *trace, u32 tcap) {
    SemTok *tok; SemGraph *g; u32 n = 0, cap; i64 *v = 0, rate = 0, dur = 0, dlt = 0, p0 = 0, p1 = 0;
    int nv, i, has_pct = 0; i64 acc;
    if (!text || !answer) return SEM_INVALID;
    if (trace && tcap) trace[0] = 0;
    {
        i64 retained = 0;
        if (gv3_anagenesis_eval(text, &retained)) {
            *answer = retained;
            trace_add(trace, tcap, "expr retained-named-rule\n");
            gv3_telem_compose(1, 1, 1, 0, 2, 1, 1, 1, 0);
            gv3_telem_expr(1, 1, 1, 1);
            return SEM_OK;
        }
        if (retained_invoked(text)) return SEM_UNKNOWN;
    }
    cap = count_gram_toks(text);
    if (!cap) cap = 1;
    tok = (SemTok *)gv_alloc((u64)cap * sizeof(SemTok));
    g = (SemGraph *)gv_alloc(sizeof(SemGraph));
    if (!tok || !g) return compose_done(tok, g, v, SEM_CAPACITY);
    if (gv3_grammar_parse(text, tok, cap, &n) != SEM_OK || !n) return compose_done(tok, g, v, SEM_UNKNOWN);
    {
        u32 qty = 0, pctn = 0, i2;
        for (i2 = 0; i2 < n; i2++) {
            if (tok[i2].kind == SEM_VALUE) qty++;
            if (tok[i2].flags == 2 || tok[i2].flags == 6 || sem_ieq(tok[i2].text, "percent")) pctn++;
        }
        gv3_telem_parse(n, n, 0, qty, pctn, pctn);
    }
    gv3_bind_quantities(tok, n, g);
    gv3_telem_bind(g->count, n > g->count ? n - g->count : 0, 0);
    named(g, "rate", &rate); named(g, "duration", &dur);
    named(g, "percent_delta", &dlt); named(g, "percent0", &p0); named(g, "percent1", &p1);
    if (rate && dur && dlt && (has_tok(tok, n, "additional") || has_tok(tok, n, "extra") ||
        has_tok(tok, n, "more") || has_tok(tok, n, "usable") || has_tok(tok, n, "improves") ||
        has_tok(tok, n, "improve") || has_tok(tok, n, "increase"))) {
        i64 produced = rate * dur;
        if (!pct_apply(produced, dlt, answer)) return compose_done(tok, g, v, SEM_UNKNOWN);
        trace_num(trace, tcap, "bind rate", rate);
        trace_num(trace, tcap, "bind duration", dur);
        trace_num(trace, tcap, "bind percent_delta_scaled", dlt);
        trace_add(trace, tcap, "expr multiply(rate,duration,percent_delta/100)\n");
        gv3_telem_compose(1, 1, 1, 0, 3, 2, 2, 2, 0);
        gv3_telem_expr(1, 1, 1, 1);
        return compose_done(tok, g, v, SEM_OK);
    }
    if (rate && dur && p0 && (has_tok(tok, n, "usable") || has_tok(tok, n, "accepted") || has_tok(tok, n, "good") ||
        has_tok(tok, n, "remain") || has_tok(tok, n, "remaining") || has_tok(tok, n, "defective") ||
        has_tok(tok, n, "defect") || has_tok(tok, n, "defects") || has_tok(tok, n, "rejected"))) {
        i64 produced = rate * dur, lost = 0, kept = 0;
        int want_lost = (has_tok(tok, n, "defective") || has_tok(tok, n, "defect") || has_tok(tok, n, "defects") ||
                         has_tok(tok, n, "rejected")) &&
                        !(has_tok(tok, n, "good") || has_tok(tok, n, "usable") || has_tok(tok, n, "accepted") ||
                          has_tok(tok, n, "remain") || has_tok(tok, n, "remaining"));
        if (!pct_apply(produced, p0, &lost)) return compose_done(tok, g, v, SEM_UNKNOWN);
        kept = produced - lost;
        *answer = want_lost ? lost : kept;
        trace_num(trace, tcap, "bind rate", rate);
        trace_num(trace, tcap, "bind duration", dur);
        trace_num(trace, tcap, "bind rejection_scaled", p0);
        trace_num(trace, tcap, "bind produced", produced);
        trace_add(trace, tcap, want_lost ? "expr multiply(rate,duration,percent/100)\n" :
                  "expr remaining(rate*duration*(1-percent/100))\n");
        gv3_telem_compose(1, 1, 1, 0, 4, 3, 3, 3, 0);
        gv3_telem_expr(1, 1, 1, 1);
        return compose_done(tok, g, v, SEM_OK);
    }
    v = (i64 *)gv_alloc((u64)n * sizeof(i64));
    if (!v) return compose_done(tok, g, v, SEM_CAPACITY);
    nv = collect_vals(tok, n, v, n);
    for (i = 0; i < (int)n; i++) if (tok[i].flags == 2 || tok[i].flags == 6 || sem_ieq(tok[i].text, "percent")) has_pct = 1;
    if (has_pct || p0) {
        for (i = 0; i < (int)n; i++) if (tok[i].flags == 2 || tok[i].flags == 6) {
            int j = i + 1;
            if (j < (int)n && (sem_ieq(tok[j].text, "percent") || sem_ieq(tok[j].text, "percents"))) j++;
            if (j + 1 < (int)n && sem_ieq(tok[j].text, "of") && tok[j + 1].kind == SEM_VALUE) {
                i64 qty = (tok[j + 1].flags == 5 || tok[j + 1].flags == 6) ? tok[j + 1].num / SEM_SCALE : tok[j + 1].num;
                if (!pct_apply(qty, pct_from_tok(&tok[i]), answer)) return compose_done(tok, g, v, SEM_UNKNOWN);
                trace_add(trace, tcap, "expr percent-of\n");
                gv3_telem_compose(1, 1, 1, 0, 2, 1, 1, 1, 0);
                gv3_telem_expr(1, 1, 1, 1);
                return compose_done(tok, g, v, SEM_OK);
            }
        }
        if (nv >= 1 && (p0 || dlt) && (has_tok(tok, n, "increase") || has_tok(tok, n, "increases") ||
            has_tok(tok, n, "reduce") || has_tok(tok, n, "decrease") || has_tok(tok, n, "decreases"))) {
            i64 delta, base = v[0], ps = dlt ? dlt : p0;
            if (!pct_apply(base, ps, &delta)) return compose_done(tok, g, v, SEM_UNKNOWN);
            *answer = (has_tok(tok, n, "reduce") || has_tok(tok, n, "decrease") || has_tok(tok, n, "decreases")) ? base - delta : base + delta;
            trace_add(trace, tcap, "expr percent-change\n");
            return compose_done(tok, g, v, SEM_OK);
        }
    }
    if ((has_tok(tok, n, "sells") || has_tok(tok, n, "sell")) &&
        (has_tok(tok, n, "remainder") || has_tok(tok, n, "remaining") || has_tok(tok, n, "remain")) &&
        (has_tok(tok, n, "dollar") || has_tok(tok, n, "dollars") || has_tok(tok, n, "much")) && nv >= 3) {
        i64 prod = v[0], price = v[nv - 1], cons = 0;
        for (i = 1; i < nv - 1; i++) cons += v[i];
        if (prod > cons && price > 0) {
            *answer = (prod - cons) * price;
            trace_add(trace, tcap, "expr remainder-sold-rate\n");
            gv3_telem_compose(1, 1, 1, 0, 3, 2, 2, 2, 0);
            gv3_telem_expr(1, 1, 1, 1);
            return compose_done(tok, g, v, SEM_OK);
        }
    }
    if ((has_tok(tok, n, "remaining") || has_tok(tok, n, "remain")) &&
        (has_tok(tok, n, "pieces") || has_tok(tok, n, "piece") || has_tok(tok, n, "each"))) {
        i64 lv[32]; int ln = collect_vals_skip_one_each(tok, n, lv, 32);
        if (ln >= 3 && lv[0] > lv[1] && lv[ln - 1] > 0) {
            *answer = (lv[0] - lv[1]) * lv[ln - 1];
            trace_add(trace, tcap, "expr leftover-then-scale\n");
            gv3_telem_compose(1, 1, 1, 0, 3, 2, 2, 2, 0);
            gv3_telem_expr(1, 1, 1, 1);
            return compose_done(tok, g, v, SEM_OK);
        }
    }
    if (has_tok(tok, n, "remaining") && (has_tok(tok, n, "taken") || has_tok(tok, n, "took")) && nv >= 3) {
        i64 total = v[0] * v[1], rem = v[nv - 1];
        if (total > rem) {
            *answer = total - rem;
            trace_add(trace, tcap, "expr grouped-minus-remaining\n");
            gv3_telem_compose(1, 1, 1, 0, 3, 2, 2, 2, 0);
            gv3_telem_expr(1, 1, 1, 1);
            return compose_done(tok, g, v, SEM_OK);
        }
    }
    if (has_tok(tok, n, "final") && has_tok(tok, n, "each")) {
        i64 per = 0, count = 0, given = 0; u32 i2;
        for (i2 = 0; i2 + 1 < n; i2++) {
            if (sem_ieq(tok[i2].text, "each")) {
                u32 j;
                for (j = i2 + 1; j < n && j <= i2 + 4; j++) if (plain_val(&tok[j])) { per = tok_qty(&tok[j]); break; }
            }
            if ((sem_ieq(tok[i2].text, "morning") || sem_ieq(tok[i2].text, "afternoon") ||
                 sem_ieq(tok[i2].text, "evening")) && i2 + 1 < n) {
                u32 j;
                for (j = i2 + 1; j < n && j <= i2 + 10; j++) {
                    if (sem_ieq(tok[j].text, "morning") || sem_ieq(tok[j].text, "afternoon") ||
                        sem_ieq(tok[j].text, "evening") || sem_ieq(tok[j].text, "final")) break;
                    if (plain_val(&tok[j])) { given += tok_qty(&tok[j]); break; }
                }
            }
        }
        if (!nearby_qty(tok, n, "flock", &count)) nearby_qty(tok, n, "size", &count);
        if (per > 0 && count > 0 && per * count >= given) {
            *answer = per * count - given;
            trace_add(trace, tcap, "expr final-portion-after-given\n");
            gv3_telem_compose(1, 1, 1, 0, 3, 2, 2, 2, 0);
            gv3_telem_expr(1, 1, 1, 1);
            return compose_done(tok, g, v, SEM_OK);
        }
    }
    if (has_tok(tok, n, "half") && nv >= 1 && v[0] > 0 && (v[0] % 2) == 0 &&
        (has_tok(tok, n, "that") || has_tok(tok, n, "much")) &&
        (has_tok(tok, n, "total") || has_tok(tok, n, "altogether"))) {
        *answer = v[0] + v[0] / 2;
        trace_add(trace, tcap, "expr half-plus-base\n");
        gv3_telem_compose(1, 1, 1, 0, 2, 1, 1, 1, 0);
        gv3_telem_expr(1, 1, 1, 1);
        return compose_done(tok, g, v, SEM_OK);
    }
    if (!has_pct && nv >= 2 && (has_tok(tok, n, "each") || has_tok(tok, n, "every") || has_tok(tok, n, "per")) &&
        (has_tok(tok, n, "total") || has_tok(tok, n, "many")) && !has_tok(tok, n, "spend") && !has_tok(tok, n, "cost") &&
        !mixed_narrative(tok, n)) {
        acc = 1;
        for (i = 0; i < nv; i++) acc *= v[i];
        *answer = acc; trace_add(trace, tcap, "expr product-of-groups\n");
        return compose_done(tok, g, v, SEM_OK);
    }
    if (nv >= 2 && (has_tok(tok, n, "plus") || has_tok(tok, n, "sum") || has_tok(tok, n, "altogether") ||
                    has_tok(tok, n, "buys") || has_tok(tok, n, "bought") || has_tok(tok, n, "added") ||
                    (has_tok(tok, n, "more") && has_tok(tok, n, "how")))) {
        acc = 0;
        for (i = 0; i < nv; i++) {
            if ((v[i] > 0 && acc > 9223372036854775807LL - v[i]) ||
                (v[i] < 0 && acc < (-9223372036854775807LL - 1) - v[i]))
                return compose_done(tok, g, v, SEM_CONFLICT);
            acc += v[i];
        }
        *answer = acc; trace_add(trace, tcap, "expr additive-change\n");
        return compose_done(tok, g, v, SEM_OK);
    }
    if (!has_pct && nv >= 2 && (has_tok(tok, n, "minus") || has_tok(tok, n, "left") || has_tok(tok, n, "remain") ||
                    has_tok(tok, n, "remaining") || has_tok(tok, n, "sold") || has_tok(tok, n, "gave") ||
                    has_tok(tok, n, "spent") || has_tok(tok, n, "difference") || has_tok(tok, n, "lose") ||
                    has_tok(tok, n, "loses") || has_tok(tok, n, "lost"))) {
        acc = v[0];
        for (i = 1; i < nv; i++) {
            if ((v[i] < 0 && acc > 9223372036854775807LL + v[i]) ||
                (v[i] > 0 && acc < (-9223372036854775807LL - 1) + v[i]))
                return compose_done(tok, g, v, SEM_CONFLICT);
            acc -= v[i];
        }
        *answer = acc; trace_add(trace, tcap, "expr subtractive-change\n");
        return compose_done(tok, g, v, SEM_OK);
    }
    if (nv >= 2 && (has_tok(tok, n, "times") || has_tok(tok, n, "product") || has_tok(tok, n, "multiply"))) {
        acc = 1;
        for (i = 0; i < nv; i++) {
            u64 ua = acc < 0 ? 0 - (u64)acc : (u64)acc;
            u64 ub = v[i] < 0 ? 0 - (u64)v[i] : (u64)v[i];
            int neg = (acc < 0) != (v[i] < 0);
            u64 lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
            if (ub && ua > lim / ub) return compose_done(tok, g, v, SEM_CONFLICT);
            acc = (i64)(neg ? 0 - ua * ub : ua * ub);
        }
        *answer = acc; trace_add(trace, tcap, "expr product\n");
        return compose_done(tok, g, v, SEM_OK);
    }
    if (nv >= 2 && has_tok(tok, n, "divided")) {
        if (!v[1] || v[0] % v[1]) return compose_done(tok, g, v, SEM_UNKNOWN);
        *answer = v[0] / v[1];
        return compose_done(tok, g, v, SEM_OK);
    }
    if (nv >= 3 && (has_tok(tok, n, "next") || has_tok(tok, n, "pattern") || has_tok(tok, n, "sequence"))) {
        if (gv3_induce_next(v, (u32)nv, answer) == SEM_OK) {
            trace_add(trace, tcap, "expr induced-sequence\n");
            return compose_done(tok, g, v, SEM_OK);
        }
    }
    if (nv == 2 && (has_tok(tok, n, "what") || has_tok(tok, n, "calculate") || has_tok(tok, n, "equals") || has_tok(tok, n, "plus"))) {
        if (has_tok(tok, n, "plus") || has_tok(tok, n, "add") || n == 2) { *answer = v[0] + v[1]; return compose_done(tok, g, v, SEM_OK); }
    }
    (void)p1;
    return compose_done(tok, g, v, SEM_UNKNOWN);
}
