/* Adaptive strategy switching over the bounded reasoning modules.
   First attempt uses a naive strategy. A failed case may be retried only
   after the strategy changes, and the change is recorded. No prompt-keyed
   answers are stored. Kernel32 only. No CRT.
*/
#include "gv3_reason_adapt.h"
#include "gv3_sem_understand.h"
#include "gv3_recur_reason.h"
#include "gv3_causal.h"
#include "gv3_cx_solve.h"
#include "gv3_xfer_apply.h"

static u32 s_attempt;
static u32 s_strategy;
static u32 s_prev;
static u32 s_changes;
static u32 s_last_failed;
static char s_change[GV3_RA_NOTE];
static char s_last_task_fp[16];

static void ra_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 ra_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void ra_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1 < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int ra_has(const char *s, const char *needle)
{
    u32 i, j, n, m;
    if (!s || !needle)
        return 0;
    n = ra_len(s);
    m = ra_len(needle);
    if (!m || m > n)
        return 0;
    for (i = 0; i + m <= n; i++) {
        for (j = 0; j < m; j++) {
            char ca = s[i + j], cb = needle[j];
            if (ca >= 'A' && ca <= 'Z')
                ca = (char)(ca + 32);
            if (cb >= 'A' && cb <= 'Z')
                cb = (char)(cb + 32);
            if (ca != cb)
                break;
        }
        if (j == m)
            return 1;
    }
    return 0;
}

static void ra_fp(const char *task)
{
    u32 i, h = 2166136261u;
    ra_zero(s_last_task_fp, sizeof s_last_task_fp);
    if (!task)
        return;
    for (i = 0; task[i] && i < 64; i++) {
        h ^= (u8)task[i];
        h *= 16777619u;
    }
    s_last_task_fp[0] = (char)('A' + (h & 15u));
    s_last_task_fp[1] = (char)('A' + ((h >> 4) & 15u));
    s_last_task_fp[2] = 0;
}

const char *gv3_reason_adapt_strategy_name(u32 strategy)
{
    if (strategy == GV3_RA_STRAT_FLAT)
        return "flat";
    if (strategy == GV3_RA_STRAT_NESTED)
        return "nested";
    if (strategy == GV3_RA_STRAT_ANALOGY)
        return "analogy";
    if (strategy == GV3_RA_STRAT_CAUSAL)
        return "causal";
    if (strategy == GV3_RA_STRAT_CONSTRAINT)
        return "constraint";
    if (strategy == GV3_RA_STRAT_ABSTAIN)
        return "abstain";
    return "none";
}

void gv3_reason_adapt_clear(void)
{
    s_attempt = 0;
    s_strategy = GV3_RA_STRAT_FLAT;
    s_prev = GV3_RA_STRAT_NONE;
    s_changes = 0;
    s_last_failed = 0;
    s_change[0] = 0;
    s_last_task_fp[0] = 0;
}

u32 gv3_reason_adapt_attempts(void)
{
    return s_attempt;
}

u32 gv3_reason_adapt_last_strategy(void)
{
    return s_strategy;
}

u32 gv3_reason_adapt_change_count(void)
{
    return s_changes;
}

int gv3_reason_adapt_last_change(char *out, u32 cap)
{
    if (!out || cap < 2)
        return GV3_RA_INVALID;
    ra_copy(out, cap, s_change);
    return s_change[0] ? GV3_RA_OK : GV3_RA_UNKNOWN;
}

static void ra_note_change(u32 from, u32 to)
{
    u32 n = 0;
    const char *a = gv3_reason_adapt_strategy_name(from);
    const char *b = gv3_reason_adapt_strategy_name(to);
    s_change[0] = 0;
    while (*a && n + 1 < GV3_RA_NOTE)
        s_change[n++] = *a++;
    if (n + 4 < GV3_RA_NOTE) {
        s_change[n++] = '-';
        s_change[n++] = '>';
    }
    while (*b && n + 1 < GV3_RA_NOTE)
        s_change[n++] = *b++;
    s_change[n] = 0;
    s_changes++;
}

static int ra_looks_nested(const char *task)
{
    return ra_has(task, " of ") &&
           (ra_has(task, "sum") || ra_has(task, "product") || ra_has(task, "difference") ||
            ra_has(task, "quotient"));
}

static int ra_looks_analogy(const char *task)
{
    return ra_has(task, " is to ") && ra_has(task, " as ");
}

static int ra_looks_causal(const char *task)
{
    return ra_has(task, "causes") || ra_has(task, "had not") || ra_has(task, "counterfactual");
}

static int ra_looks_ambig(const char *task)
{
    return ra_has(task, " or ");
}

static int ra_looks_constraint(const char *task)
{
    return ra_has(task, " from ") && ra_has(task, " to ");
}

static u32 ra_next_strategy(u32 cur, const char *task)
{
    if (cur == GV3_RA_STRAT_FLAT) {
        if (ra_looks_nested(task))
            return GV3_RA_STRAT_NESTED;
        if (ra_looks_analogy(task))
            return GV3_RA_STRAT_ANALOGY;
        if (ra_looks_causal(task))
            return GV3_RA_STRAT_CAUSAL;
        if (ra_looks_constraint(task))
            return GV3_RA_STRAT_CONSTRAINT;
        return GV3_RA_STRAT_ABSTAIN;
    }
    if (cur == GV3_RA_STRAT_NESTED)
        return GV3_RA_STRAT_ABSTAIN;
    if (cur == GV3_RA_STRAT_ANALOGY)
        return GV3_RA_STRAT_ABSTAIN;
    if (cur == GV3_RA_STRAT_CAUSAL)
        return GV3_RA_STRAT_ABSTAIN;
    if (cur == GV3_RA_STRAT_CONSTRAINT)
        return GV3_RA_STRAT_ABSTAIN;
    return GV3_RA_STRAT_ABSTAIN;
}

static int ra_run(u32 strat, const char *task, Gv3RaResult *out)
{
    ra_zero(out, sizeof *out);
    out->strategy = strat;
    out->attempt = s_attempt;
    out->prev_strategy = s_prev;
    ra_copy(out->note, GV3_RA_NOTE, gv3_reason_adapt_strategy_name(strat));

    if (ra_looks_ambig(task)) {
        Gv3SuParse p;
        int rc = gv3_sem_understand_parse_calibrated(task, &p);
        out->kind = GV3_RA_KIND_ABSTAIN;
        out->conf = p.conf;
        if (rc == GV3_SU_AMBIGUOUS || rc == GV3_SU_CONFLICT || p.ambig) {
            out->rc = GV3_RA_ABSTAIN;
            ra_copy(out->note, GV3_RA_NOTE, "ambiguous readings; abstain");
            return GV3_RA_ABSTAIN;
        }
        /* Unique parse of an or-query is still treated as uncertain unless
           both sides collapse to the same reading. */
        if (rc == GV3_SU_OK && p.conf >= 1000 && !p.ambig) {
            out->kind = GV3_RA_KIND_INTENT;
            out->value = (i64)p.intent;
            out->conf = p.conf;
            out->rc = GV3_RA_OK;
            return GV3_RA_OK;
        }
        out->rc = GV3_RA_ABSTAIN;
        out->conf = 0;
        return GV3_RA_ABSTAIN;
    }

    if (strat == GV3_RA_STRAT_FLAT) {
        Gv3SuParse p;
        int rc;
        if (ra_looks_nested(task) || ra_looks_analogy(task) || ra_looks_causal(task) ||
            ra_looks_constraint(task)) {
            out->rc = GV3_RA_FAIL;
            out->conf = 0;
            ra_copy(out->note, GV3_RA_NOTE, "flat strategy cannot discharge this structure");
            return GV3_RA_FAIL;
        }
        rc = gv3_sem_understand_parse_calibrated(task, &p);
        if (rc == GV3_SU_OK && p.conf >= 800 && !p.uncertain) {
            out->kind = GV3_RA_KIND_INTENT;
            out->value = (i64)p.intent;
            out->conf = p.conf;
            out->rc = GV3_RA_OK;
            return GV3_RA_OK;
        }
        out->conf = 0;
        out->rc = (rc == GV3_SU_AMBIGUOUS || rc == GV3_SU_CONFLICT) ? GV3_RA_ABSTAIN : GV3_RA_FAIL;
        return out->rc;
    }

    if (strat == GV3_RA_STRAT_NESTED) {
        RR_Val v;
        int rc = gv3_recur_compose_nl(task, &v);
        if (rc == RR_OK && v.ty == RR_TY_I64) {
            out->kind = GV3_RA_KIND_I64;
            out->value = v.num;
            out->conf = 1000;
            out->rc = GV3_RA_OK;
            return GV3_RA_OK;
        }
        out->rc = GV3_RA_FAIL;
        out->conf = 0;
        return GV3_RA_FAIL;
    }

    if (strat == GV3_RA_STRAT_ANALOGY) {
        i64 ans = 0;
        u32 kind = 0, conf = 0;
        int rc = gv3_xfer_analogy_nl(task, &ans, &kind, &conf);
        if (rc == XF_OK) {
            out->kind = GV3_RA_KIND_I64;
            out->value = ans;
            out->conf = conf;
            out->rc = GV3_RA_OK;
            return GV3_RA_OK;
        }
        if (rc == XF_CONFLICT) {
            out->kind = GV3_RA_KIND_ABSTAIN;
            out->rc = GV3_RA_ABSTAIN;
            out->conf = 0;
            ra_copy(out->note, GV3_RA_NOTE, "analogy map not unique");
            return GV3_RA_ABSTAIN;
        }
        out->rc = GV3_RA_FAIL;
        return GV3_RA_FAIL;
    }

    if (strat == GV3_RA_STRAT_CAUSAL) {
        int val = 0;
        u32 conf = 0;
        int rc = gv3_causal_query_nl(task, &val, &conf);
        if (rc == GV3_CAUSAL_OK) {
            out->kind = GV3_RA_KIND_BOOL;
            out->value = val;
            out->conf = conf;
            out->rc = GV3_RA_OK;
            return GV3_RA_OK;
        }
        if (rc == GV3_CAUSAL_UNDERDET) {
            out->kind = GV3_RA_KIND_ABSTAIN;
            out->rc = GV3_RA_ABSTAIN;
            out->conf = 0;
            ra_copy(out->note, GV3_RA_NOTE, "causal query underdetermined");
            return GV3_RA_ABSTAIN;
        }
        out->rc = GV3_RA_FAIL;
        return GV3_RA_FAIL;
    }

    if (strat == GV3_RA_STRAT_CONSTRAINT) {
        Gv3CxProb p;
        Gv3CxSol s;
        u32 conf = 0, nsol = 0;
        int rc = gv3_cx_parse_nl(task, &p);
        if (rc != CX_OK) {
            out->rc = GV3_RA_FAIL;
            return GV3_RA_FAIL;
        }
        rc = gv3_cx_solve_calibrated(&p, &s, &conf, &nsol);
        if (rc == CX_OK && s.nvar) {
            out->kind = GV3_RA_KIND_I64;
            out->value = s.val[0];
            out->conf = conf;
            out->rc = GV3_RA_OK;
            return GV3_RA_OK;
        }
        if (rc == CX_UNDERDET) {
            out->kind = GV3_RA_KIND_ABSTAIN;
            out->rc = GV3_RA_ABSTAIN;
            out->conf = 0;
            return GV3_RA_ABSTAIN;
        }
        out->rc = GV3_RA_FAIL;
        return GV3_RA_FAIL;
    }

    out->kind = GV3_RA_KIND_ABSTAIN;
    out->conf = 0;
    out->rc = GV3_RA_ABSTAIN;
    ra_copy(out->note, GV3_RA_NOTE, "no remaining strategy; abstain");
    return GV3_RA_ABSTAIN;
}

int gv3_reason_adapt_try(const char *task, Gv3RaResult *out)
{
    int rc;
    if (!task || !task[0] || !out)
        return GV3_RA_INVALID;
    if (!s_strategy)
        s_strategy = GV3_RA_STRAT_FLAT;
    s_attempt++;
    ra_fp(task);
    rc = ra_run(s_strategy, task, out);
    out->changed = 0;
    out->change[0] = 0;
    if (rc != GV3_RA_OK)
        s_last_failed = 1;
    else
        s_last_failed = 0;
    return rc;
}

int gv3_reason_adapt_retry(const char *task, Gv3RaResult *out)
{
    u32 next;
    int rc;
    if (!task || !task[0] || !out)
        return GV3_RA_INVALID;
    if (!s_last_failed && s_attempt)
        return GV3_RA_INVALID;
    next = ra_next_strategy(s_strategy, task);
    if (next == s_strategy)
        next = GV3_RA_STRAT_ABSTAIN;
    s_prev = s_strategy;
    s_strategy = next;
    ra_note_change(s_prev, s_strategy);
    s_attempt++;
    rc = ra_run(s_strategy, task, out);
    out->changed = 1;
    out->prev_strategy = s_prev;
    ra_copy(out->change, GV3_RA_NOTE, s_change);
    if (rc != GV3_RA_OK)
        s_last_failed = 1;
    else
        s_last_failed = 0;
    return rc;
}
