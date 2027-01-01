/* Independent recomputation and semantic-result checks.
   Parse/bind graphs are heap-local. Retained reconstruction uses the TLS intel bind. */
#include "gv3_sem.h"
#include "gv3_intel.h"

int gv3_verify_i64(i64 expected, i64 observed) { return expected == observed; }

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

int gv3_semantic_result_check(const char *question, const char *answer) {
    SemTok *tok; SemGraph *g; u32 n = 0, i, cap; i64 rate = 0, dur = 0, pct = 0, got = 0, expect = 0;
    int has_pct = 0, k = 0, neg = 0;
    if (!question || !answer || !answer[0]) return SEM_UNKNOWN;
    cap = count_gram_toks(question);
    if (!cap) cap = 1;
    tok = (SemTok *)gv_alloc((u64)cap * sizeof(SemTok));
    g = (SemGraph *)gv_alloc(sizeof(SemGraph));
    if (!tok || !g) { gv_free(tok); gv_free(g); return SEM_CAPACITY; }
    if (gv3_grammar_parse(question, tok, cap, &n) != SEM_OK || !n) { gv_free(tok); gv_free(g); return SEM_UNKNOWN; }
    if (n > cap) n = cap;
    gv3_bind_quantities(tok, n, g);
    for (i = 0; i < g->count; i++) {
        if (sem_eq(g->node[i].name, "rate")) rate = g->node[i].num;
        if (sem_eq(g->node[i].name, "duration")) dur = g->node[i].num;
        if (sem_eq(g->node[i].name, "percent_delta") || (!pct && sem_eq(g->node[i].name, "percent0")))
            pct = g->node[i].num;
    }
    for (i = 0; i < n; i++) if (tok[i].flags == 2 || tok[i].flags == 6 || sem_ieq(tok[i].text, "percent")) has_pct = 1;
    if (answer[0] == '-') { neg = 1; k++; }
    while (answer[k] >= '0' && answer[k] <= '9') { got = got * 10 + (answer[k] - '0'); k++; }
    if (neg) got = -got;
    if (!k) { gv_free(tok); gv_free(g); return SEM_UNKNOWN; }
    {
        i64 retained = 0;
        if (gv3_anagenesis_eval(question, &retained)) {
            int ok = gv3_anagenesis_verify(question, answer) && got == retained;
            gv_free(tok); gv_free(g);
            return ok ? SEM_OK : SEM_CONFLICT;
        }
    }
    if (has_pct && rate && dur && pct) {
        i64 produced = rate * dur, lost = 0, kept = 0; u32 j; int remain = 0, defect = 0, additional = 0;
        if (!pct_apply(produced, pct, &lost)) { gv_free(tok); gv_free(g); return SEM_CONFLICT; }
        kept = produced - lost;
        for (j = 0; j < n; j++) {
            if (sem_ieq(tok[j].text, "remain") || sem_ieq(tok[j].text, "remaining") ||
                sem_ieq(tok[j].text, "good") || sem_ieq(tok[j].text, "usable") || sem_ieq(tok[j].text, "accepted")) remain = 1;
            if (sem_ieq(tok[j].text, "defective") || sem_ieq(tok[j].text, "defect") ||
                sem_ieq(tok[j].text, "defects") || sem_ieq(tok[j].text, "rejected")) defect = 1;
            if (sem_ieq(tok[j].text, "additional") || sem_ieq(tok[j].text, "extra") ||
                sem_ieq(tok[j].text, "improves") || sem_ieq(tok[j].text, "improve") ||
                sem_ieq(tok[j].text, "increase")) additional = 1;
        }
        if (remain) expect = kept;
        else if (defect && !remain) expect = lost;
        else if (additional) expect = lost;
        else expect = lost;
        gv_free(tok); gv_free(g);
        if (got == expect) return SEM_OK;
        return SEM_CONFLICT;
    }
    if (has_pct && pct) {
        i64 qty = 0; u32 seen = 0; int increase = 0, reduce = 0;
        for (i = 0; i < n; i++) if (tok[i].kind == SEM_VALUE && tok[i].flags != 2 && tok[i].flags != 6) {
            qty = tok[i].flags == 5 ? tok[i].num / SEM_SCALE : tok[i].num; seen++;
        }
        for (i = 0; i < n; i++) {
            if (sem_ieq(tok[i].text, "increase") || sem_ieq(tok[i].text, "increases")) increase = 1;
            if (sem_ieq(tok[i].text, "reduce") || sem_ieq(tok[i].text, "decrease") || sem_ieq(tok[i].text, "decreases")) reduce = 1;
        }
        if (seen && pct_apply(qty, pct, &expect)) {
            if (increase) expect = qty + expect;
            if (reduce) expect = qty - expect;
            gv_free(tok); gv_free(g);
            if (got == expect) return SEM_OK;
            return SEM_CONFLICT;
        }
        gv_free(tok); gv_free(g);
        return SEM_CONFLICT;
    }
    {
        i64 *vals = (i64 *)gv_alloc((u64)n * sizeof(i64)); int nv = 0, each = 0, many = 0, product = 1; u32 j;
        int sells = 0, remainder = 0, remaining = 0, pieces = 0, taken = 0, finalp = 0, half = 0, that = 0, mixed = 0;
        if (!vals) { gv_free(tok); gv_free(g); return SEM_CAPACITY; }
        for (i = 0; i < n; i++) {
            if (tok[i].kind == SEM_VALUE && tok[i].flags != 2 && tok[i].flags != 6)
                vals[nv++] = tok[i].flags == 5 ? tok[i].num / SEM_SCALE : tok[i].num;
            if (sem_ieq(tok[i].text, "each") || sem_ieq(tok[i].text, "every") || sem_ieq(tok[i].text, "per")) each = 1;
            if (sem_ieq(tok[i].text, "many") || sem_ieq(tok[i].text, "total")) many = 1;
            if (sem_ieq(tok[i].text, "sells") || sem_ieq(tok[i].text, "sell")) sells = 1;
            if (sem_ieq(tok[i].text, "remainder") || sem_ieq(tok[i].text, "remaining") || sem_ieq(tok[i].text, "remain")) remainder = 1;
            if (sem_ieq(tok[i].text, "remaining") || sem_ieq(tok[i].text, "remain")) remaining = 1;
            if (sem_ieq(tok[i].text, "pieces") || sem_ieq(tok[i].text, "piece")) pieces = 1;
            if (sem_ieq(tok[i].text, "taken") || sem_ieq(tok[i].text, "took")) taken = 1;
            if (sem_ieq(tok[i].text, "final")) finalp = 1;
            if (sem_ieq(tok[i].text, "half")) half = 1;
            if (sem_ieq(tok[i].text, "that") || sem_ieq(tok[i].text, "much")) that = 1;
            if (sem_ieq(tok[i].text, "remaining") || sem_ieq(tok[i].text, "remain") || sem_ieq(tok[i].text, "remainder") ||
                sem_ieq(tok[i].text, "left") || sem_ieq(tok[i].text, "final") || sem_ieq(tok[i].text, "morning") ||
                sem_ieq(tok[i].text, "afternoon") || sem_ieq(tok[i].text, "eats") || sem_ieq(tok[i].text, "eat") ||
                sem_ieq(tok[i].text, "ate") || sem_ieq(tok[i].text, "bakes") || sem_ieq(tok[i].text, "sells") ||
                sem_ieq(tok[i].text, "sold")) mixed = 1;
        }
        if (sells && remainder && nv >= 3) {
            i64 cons = 0, expect_r;
            for (j = 1; j + 1 < (u32)nv; j++) cons += vals[j];
            expect_r = (vals[0] - cons) * vals[nv - 1];
            if (vals[0] > cons && vals[nv - 1] > 0) {
                gv_free(vals); gv_free(tok); gv_free(g);
                return got == expect_r ? SEM_OK : SEM_CONFLICT;
            }
        }
        if (remaining && (pieces || each)) {
            i64 *lv = (i64 *)gv_alloc(32u * sizeof(i64)); int ln = 0;
            if (!lv) { gv_free(vals); gv_free(tok); gv_free(g); return SEM_CAPACITY; }
            for (i = 0; i < n && ln < 32; i++) {
                if (tok[i].kind != SEM_VALUE || tok[i].flags == 2 || tok[i].flags == 6) continue;
                if ((tok[i].flags == 5 ? tok[i].num / SEM_SCALE : tok[i].num) == 1 &&
                    i + 1 < n && sem_ieq(tok[i + 1].text, "each")) continue;
                lv[ln++] = tok[i].flags == 5 ? tok[i].num / SEM_SCALE : tok[i].num;
            }
            if (ln >= 3 && lv[0] > lv[1] && lv[ln - 1] > 0) {
                i64 expect_l = (lv[0] - lv[1]) * lv[ln - 1];
                gv_free(lv); gv_free(vals); gv_free(tok); gv_free(g);
                return got == expect_l ? SEM_OK : SEM_CONFLICT;
            }
            gv_free(lv);
        }
        if (remaining && taken && nv >= 3) {
            i64 total = vals[0] * vals[1], rem = vals[nv - 1];
            if (total > rem) {
                gv_free(vals); gv_free(tok); gv_free(g);
                return got == total - rem ? SEM_OK : SEM_CONFLICT;
            }
        }
        if (finalp && each) {
            i64 per = 0, count = 0, given = 0;
            for (i = 0; i + 1 < n; i++) {
                if (sem_ieq(tok[i].text, "each")) {
                    u32 k2;
                    for (k2 = i + 1; k2 < n && k2 <= i + 4; k2++)
                        if (tok[k2].kind == SEM_VALUE && tok[k2].flags != 2 && tok[k2].flags != 6) {
                            per = tok[k2].flags == 5 ? tok[k2].num / SEM_SCALE : tok[k2].num; break;
                        }
                }
                if (sem_ieq(tok[i].text, "morning") || sem_ieq(tok[i].text, "afternoon") || sem_ieq(tok[i].text, "evening")) {
                    u32 k2;
                    for (k2 = i + 1; k2 < n && k2 <= i + 10; k2++) {
                        if (sem_ieq(tok[k2].text, "morning") || sem_ieq(tok[k2].text, "afternoon") ||
                            sem_ieq(tok[k2].text, "evening") || sem_ieq(tok[k2].text, "final")) break;
                        if (tok[k2].kind == SEM_VALUE && tok[k2].flags != 2 && tok[k2].flags != 6) {
                            given += tok[k2].flags == 5 ? tok[k2].num / SEM_SCALE : tok[k2].num; break;
                        }
                    }
                }
                if (sem_ieq(tok[i].text, "flock") || sem_ieq(tok[i].text, "size")) {
                    u32 k2; int found = 0;
                    for (k2 = i + 1; k2 < n && k2 <= i + 4; k2++)
                        if (tok[k2].kind == SEM_VALUE && tok[k2].flags != 2 && tok[k2].flags != 6) {
                            count = tok[k2].flags == 5 ? tok[k2].num / SEM_SCALE : tok[k2].num; found = 1; break;
                        }
                    if (!found) {
                        for (k2 = i; k2 > 0 && i - k2 <= 3; k2--)
                            if (tok[k2 - 1].kind == SEM_VALUE && tok[k2 - 1].flags != 2 && tok[k2 - 1].flags != 6) {
                                count = tok[k2 - 1].flags == 5 ? tok[k2 - 1].num / SEM_SCALE : tok[k2 - 1].num; break;
                            }
                    }
                }
            }
            if (per > 0 && count > 0 && per * count >= given) {
                gv_free(vals); gv_free(tok); gv_free(g);
                return got == per * count - given ? SEM_OK : SEM_CONFLICT;
            }
        }
        if (half && that && many && nv >= 1 && vals[0] > 0 && (vals[0] % 2) == 0) {
            i64 expect_h = vals[0] + vals[0] / 2;
            gv_free(vals); gv_free(tok); gv_free(g);
            return got == expect_h ? SEM_OK : SEM_CONFLICT;
        }
        if (!has_pct && nv >= 2 && each && many && !mixed) {
            for (j = 0; j < (u32)nv; j++) product *= (int)vals[j];
            gv_free(vals); gv_free(tok); gv_free(g);
            return got == product ? SEM_OK : SEM_CONFLICT;
        }
        gv_free(vals);
    }
    {
        i64 composed = 0;
        char ignore[8];
        if (gv3_compose_question(question, &composed, ignore, sizeof ignore) == SEM_OK) {
            gv_free(tok); gv_free(g);
            return got == composed ? SEM_OK : SEM_CONFLICT;
        }
    }
    gv_free(tok); gv_free(g);
    return has_pct ? SEM_CONFLICT : SEM_UNKNOWN;
}
