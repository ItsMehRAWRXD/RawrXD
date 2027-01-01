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
    copy_cap(out, cap, name);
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
