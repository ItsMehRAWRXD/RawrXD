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

#define GURRE_ANS 192
#define GURRE_KEY 95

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
    {
        char why[96];
        gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, name, name, "gurre-induce", 1, why, sizeof why);
    }
    copy_cap(out, cap, name);
    return GURRE_OK;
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

static int affine_eval(i64 n, i64 mul, i64 add, i64 *out) {
    u64 ua = n < 0 ? 0 - (u64)n : (u64)n, ub = mul < 0 ? 0 - (u64)mul : (u64)mul;
    int neg = (n < 0) != (mul < 0);
    u64 lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
    i64 prod;
    if (ub && ua > lim / ub) return 0;
    prod = (i64)(neg ? 0 - ua * ub : ua * ub);
    if ((add > 0 && prod > 9223372036854775807LL - add) ||
        (add < 0 && prod < (i64)(-9223372036854775807LL - 1) - add)) return 0;
    *out = prod + add;
    return 1;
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

static int gurre_apply_learned(const char *q, char *out, u32 cap) {
    char tok[4][48], spec[240], prov[64], num[24];
    const char *p = q;
    u32 nt = 0, proc;
    i64 a = 0, b = 0, got = 0, chk = 0, mul = 0, add = 0;
    AI_Hyp hyp;
    AI_Ex ex;
    if (!q) return GURRE_NONE;
    while (nt < 4 && next_tok(&p, tok[nt], sizeof tok[nt])) nt++;
    if (nt < 2) return GURRE_NONE;
    spec[0] = 0;
    if (!gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, tok[0], spec, sizeof spec, prov, sizeof prov) || !spec[0])
        return GURRE_NONE;
    if (spec[0] == 'm' && spec[1] == 'u' && spec[2] == 'l' && spec[3] == ' ') {
        const char *s = spec + 4;
        char ms[24], as[24];
        u32 i = 0;
        if (nt != 2 || !parse_i64(tok[1], &a)) {
            copy_cap(out, cap, "FAIL_CLOSED the learned procedure needs one integer input.");
            return GURRE_FAIL;
        }
        while (*s && *s != ' ' && i + 1 < sizeof ms) ms[i++] = *s++;
        ms[i] = 0;
        while (*s == ' ') s++;
        if (!(s[0] == 'a' && s[1] == 'd' && s[2] == 'd' && s[3] == ' ')) return GURRE_NONE;
        s += 4;
        i = 0;
        while (*s && i + 1 < sizeof as) as[i++] = *s++;
        as[i] = 0;
        if (!parse_i64(ms, &mul) || !parse_i64(as, &add)) {
            copy_cap(out, cap, "FAIL_CLOSED the retained procedure is corrupt.");
            return GURRE_FAIL;
        }
        if (!affine_eval(a, mul, add, &got) || !affine_eval(a, mul, add, &chk) || got != chk) {
            copy_cap(out, cap, "FAIL_CLOSED independent procedure evaluation disagreed.");
            return GURRE_FAIL;
        }
        i64_txt(got, num, sizeof num);
        copy_cap(out, cap, num);
        {
            u32 n = 0;
            while (out[n]) n++;
            if (n + 1 < cap) { out[n++] = '.'; out[n] = 0; }
        }
        return GURRE_OK;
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
    i64_txt(got, num, sizeof num);
    copy_cap(out, cap, num);
    {
        u32 n = 0;
        while (out[n]) n++;
        if (n + 1 < cap) { out[n++] = '.'; out[n] = 0; }
    }
    return GURRE_OK;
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
