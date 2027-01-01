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
