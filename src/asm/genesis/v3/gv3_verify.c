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
        if (!vals) { gv_free(tok); gv_free(g); return SEM_CAPACITY; }
        for (i = 0; i < n; i++) {
            if (tok[i].kind == SEM_VALUE && tok[i].flags != 2 && tok[i].flags != 6)
                vals[nv++] = tok[i].flags == 5 ? tok[i].num / SEM_SCALE : tok[i].num;
            if (sem_ieq(tok[i].text, "each") || sem_ieq(tok[i].text, "every") || sem_ieq(tok[i].text, "per")) each = 1;
            if (sem_ieq(tok[i].text, "many") || sem_ieq(tok[i].text, "total")) many = 1;
        }
        if (!has_pct && nv >= 2 && each && many) {
            for (j = 0; j < (u32)nv; j++) product *= (int)vals[j];
            gv_free(vals); gv_free(tok); gv_free(g);
            return got == product ? SEM_OK : SEM_CONFLICT;
        }
        gv_free(vals);
    }
    gv_free(tok); gv_free(g);
    return has_pct ? SEM_CONFLICT : SEM_UNKNOWN;
}
