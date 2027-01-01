/* Isolated six-primitive dispatcher. Binds existing Genesis functions.
   Does not invent answers, retain unverified results, or call teachers
   during inference. Kernel32 only, no CRT.
*/
#include "gv3_bdg_core.h"

static u32 s_ready;
static u32 s_retain_n;
static u32 s_teachers_disabled;
static u32 s_teacher_calls;
static u32 s_teacher_infer_calls;
static u32 s_inferring;

static BdgUnderstandFn s_understand;
static BdgObtainFn s_obtain;
static BdgKnowFn s_know;
static BdgCreateFn s_create;
static BdgVerifyFn s_verify;
static BdgRetainFn s_retain;
static BdgRelayFn s_relay;
static BdgGsrLookupFn s_gsr;
static BdgTeacherFn s_teacher;

static void bdg_zero(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 bdg_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int bdg_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return 0;
    if (!s) {
        d[0] = 0;
        return 1;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
    return s[i] == 0;
}

static int bdg_append(char *d, u32 cap, u32 *n, const char *s)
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

static int bdg_stage(BdgTrace *tr, const char *name, int rc)
{
    u32 n;
    char t[12];
    u32 i = 11;
    int v = rc;
    u32 u;
    if (!tr || !name)
        return 0;
    n = bdg_len(tr->stages);
    if (n && !bdg_append(tr->stages, BDG_TRACE, &n, ">"))
        return 0;
    if (!bdg_append(tr->stages, BDG_TRACE, &n, name) ||
        !bdg_append(tr->stages, BDG_TRACE, &n, "="))
        return 0;
    t[11] = 0;
    if (v < 0) {
        if (!bdg_append(tr->stages, BDG_TRACE, &n, "-"))
            return 0;
        v = -v;
    }
    u = (u32)v;
    if (!u)
        t[--i] = '0';
    while (u) {
        t[--i] = (char)('0' + (u % 10u));
        u /= 10u;
    }
    return bdg_append(tr->stages, BDG_TRACE, &n, t + i);
}

static int bdg_fail(BdgTrace *tr, char *answer, u32 cap, int rc, const char *why)
{
    if (tr) {
        tr->accepted = 0;
        tr->retained = 0;
        tr->answer[0] = 0;
        tr->respond_rc = rc;
        bdg_copy(tr->why, BDG_WHY, why ? why : "abstain");
        bdg_stage(tr, "RESPOND", rc);
    }
    if (answer && cap)
        answer[0] = 0;
    return rc;
}

static int bdg_has_op(const char *req, char op)
{
    u32 i;
    if (!req)
        return 0;
    for (i = 0; req[i]; i++) {
        if (req[i] == op)
            return 1;
    }
    return 0;
}

static int bdg_gsr_ops(const char *req)
{
    if (!s_gsr)
        return BDG_OK;
    if (bdg_has_op(req, '+') && s_gsr("add") != BDG_OK)
        return BDG_MISSING;
    if (bdg_has_op(req, '-') && s_gsr("sub") != BDG_OK)
        return BDG_MISSING;
    if (bdg_has_op(req, '*') && s_gsr("mul") != BDG_OK)
        return BDG_MISSING;
    if (bdg_has_op(req, '/') && s_gsr("div") != BDG_OK)
        return BDG_MISSING;
    return BDG_OK;
}

static int bdg_try_obtain(const char *req, BdgTrace *tr, char *cand, u32 cap)
{
    int rc;
    if (s_obtain) {
        rc = s_obtain(req, cand, cap);
        tr->obtain_rc = rc;
        bdg_stage(tr, "OBTAIN", rc);
        if (rc == BDG_OK && cand[0]) {
            bdg_copy(tr->obtained, BDG_ANS, cand);
            tr->intent = BDG_INT_FACT;
            return BDG_OK;
        }
        cand[0] = 0;
    } else {
        tr->obtain_rc = BDG_NOT_WIRED;
        bdg_stage(tr, "OBTAIN", BDG_NOT_WIRED);
    }
    if (s_know) {
        rc = s_know(req, cand, cap);
        tr->know_rc = rc;
        bdg_stage(tr, "KNOW", rc);
        if (rc == BDG_OK && cand[0]) {
            bdg_copy(tr->obtained, BDG_ANS, cand);
            tr->intent = BDG_INT_FACT;
            return BDG_OK;
        }
        cand[0] = 0;
    } else {
        tr->know_rc = BDG_NOT_WIRED;
        bdg_stage(tr, "KNOW", BDG_NOT_WIRED);
    }
    return BDG_ABSTAIN;
}

int gv3_bdg_core_init(void)
{
    s_ready = 1;
    s_retain_n = 0;
    s_teachers_disabled = 1;
    s_teacher_calls = 0;
    s_teacher_infer_calls = 0;
    s_inferring = 0;
    return BDG_OK;
}

int gv3_bdg_core_reset(void)
{
    s_retain_n = 0;
    s_teacher_calls = 0;
    s_teacher_infer_calls = 0;
    s_inferring = 0;
    s_teachers_disabled = 1;
    return BDG_OK;
}

int gv3_bdg_core_unbind(void)
{
    s_understand = 0;
    s_obtain = 0;
    s_know = 0;
    s_create = 0;
    s_verify = 0;
    s_retain = 0;
    s_relay = 0;
    s_gsr = 0;
    s_teacher = 0;
    s_teachers_disabled = 1;
    return BDG_OK;
}

int gv3_bdg_core_bind_understand(BdgUnderstandFn fn)
{
    s_understand = fn;
    return BDG_OK;
}

int gv3_bdg_core_bind_obtain(BdgObtainFn fn)
{
    s_obtain = fn;
    return BDG_OK;
}

int gv3_bdg_core_bind_know(BdgKnowFn fn)
{
    s_know = fn;
    return BDG_OK;
}

int gv3_bdg_core_bind_create(BdgCreateFn fn)
{
    s_create = fn;
    return BDG_OK;
}

int gv3_bdg_core_bind_verify(BdgVerifyFn fn)
{
    s_verify = fn;
    return BDG_OK;
}

int gv3_bdg_core_bind_retain(BdgRetainFn fn)
{
    s_retain = fn;
    return BDG_OK;
}

int gv3_bdg_core_bind_relay(BdgRelayFn fn)
{
    s_relay = fn;
    return BDG_OK;
}

int gv3_bdg_core_bind_gsr(BdgGsrLookupFn fn)
{
    s_gsr = fn;
    return BDG_OK;
}

int gv3_bdg_core_bind_teacher(BdgTeacherFn fn)
{
    s_teacher = fn;
    return BDG_OK;
}

int gv3_bdg_core_teachers_disable(void)
{
    s_teachers_disabled = 1;
    return BDG_OK;
}

int gv3_bdg_core_teachers_available(void)
{
    return (!s_teachers_disabled && s_teacher) ? 1 : 0;
}

u32 gv3_bdg_core_teacher_calls(void)
{
    return s_teacher_calls;
}

u32 gv3_bdg_core_teacher_calls_during_inference(void)
{
    return s_teacher_infer_calls;
}

int gv3_bdg_core_verify(const char *req, const char *answer, u32 intent)
{
    if (!req || !req[0] || !answer || !answer[0])
        return BDG_INVALID;
    if (!s_verify)
        return BDG_NOT_WIRED;
    return s_verify(req, answer, intent);
}

int gv3_bdg_core_run(const char *req, BdgTrace *tr)
{
    BdgUnderstand und;
    char cand[BDG_ANS];
    int rc;
    u32 intent;

    if (!tr)
        return BDG_INVALID;
    bdg_zero(tr, (u32)sizeof(*tr));
    if (!s_ready)
        gv3_bdg_core_init();
    if (!req || !req[0])
        return bdg_fail(tr, 0, 0, BDG_INVALID, "empty request");
    if (bdg_len(req) >= BDG_REQ)
        return bdg_fail(tr, 0, 0, BDG_CAPACITY, "request capacity");

    s_inferring = 1;
    bdg_zero(&und, (u32)sizeof(und));
    cand[0] = 0;

    /* UNDERSTAND: bound parser only. Failed parse is not a guessed intent. */
    if (!s_understand) {
        tr->understand_rc = BDG_NOT_WIRED;
        bdg_stage(tr, "UNDERSTAND", BDG_NOT_WIRED);
        s_inferring = 0;
        return bdg_fail(tr, 0, 0, BDG_NOT_WIRED, "understand unbound");
    }
    rc = s_understand(req, &und);
    tr->understand_rc = rc;
    tr->intent = und.intent;
    bdg_copy(tr->understand, BDG_CANON, und.canon);
    bdg_stage(tr, "UNDERSTAND", rc);

    intent = und.intent;
    if (rc == BDG_OK && (intent == BDG_INT_CHATTER || intent == BDG_INT_PROG ||
                         intent == BDG_INT_VISUAL)) {
        tr->activate_rc = BDG_ABSTAIN;
        tr->activated = BDG_ACT_ABSTAIN;
        bdg_stage(tr, "ACTIVATE", BDG_ABSTAIN);
        s_inferring = 0;
        return bdg_fail(tr, 0, 0, BDG_ABSTAIN, "unsupported capability abstains");
    }

    /* ACTIVATE */
    if (rc == BDG_OK && intent == BDG_INT_ARITH) {
        if (bdg_gsr_ops(req) != BDG_OK) {
            tr->activate_rc = BDG_MISSING;
            tr->activated = BDG_ACT_ABSTAIN;
            bdg_stage(tr, "ACTIVATE", BDG_MISSING);
            s_inferring = 0;
            return bdg_fail(tr, 0, 0, BDG_MISSING, "gsr operator unbound or missing");
        }
        tr->activate_rc = BDG_OK;
        tr->activated = BDG_ACT_CREATE;
        bdg_stage(tr, "ACTIVATE", BDG_OK);
        tr->obtain_rc = BDG_ABSTAIN;
        tr->know_rc = BDG_ABSTAIN;
        if (!s_create) {
            tr->create_rc = BDG_NOT_WIRED;
            bdg_stage(tr, "CREATE", BDG_NOT_WIRED);
            s_inferring = 0;
            return bdg_fail(tr, 0, 0, BDG_NOT_WIRED, "create unbound");
        }
        rc = s_create(req, &und, cand, BDG_ANS);
        tr->create_rc = rc;
        bdg_stage(tr, "CREATE", rc);
        if (rc != BDG_OK || !cand[0]) {
            s_inferring = 0;
            return bdg_fail(tr, 0, 0, rc == BDG_OK ? BDG_ABSTAIN : rc, "create abstained");
        }
        bdg_copy(tr->created, BDG_ANS, cand);
    } else {
        tr->activate_rc = BDG_OK;
        tr->activated = BDG_ACT_OBTAIN;
        bdg_stage(tr, "ACTIVATE", BDG_OK);
        tr->create_rc = BDG_ABSTAIN;
        rc = bdg_try_obtain(req, tr, cand, BDG_ANS);
        if (rc != BDG_OK) {
            s_inferring = 0;
            return bdg_fail(tr, 0, 0, BDG_ABSTAIN, "unknown request abstains");
        }
        intent = BDG_INT_FACT;
        tr->intent = intent;
    }

    /* VERIFY. Failure never retains. */
    if (!s_verify) {
        tr->verify_rc = BDG_NOT_WIRED;
        bdg_stage(tr, "VERIFY", BDG_NOT_WIRED);
        s_inferring = 0;
        return bdg_fail(tr, 0, 0, BDG_NOT_WIRED, "verify unbound");
    }
    rc = s_verify(req, cand, intent);
    tr->verify_rc = rc;
    bdg_stage(tr, "VERIFY", rc);
    if (rc != BDG_OK) {
        tr->relay_rc = BDG_NOT_WIRED;
        if (s_relay)
            tr->relay_rc = s_relay(req, "verify failed");
        bdg_stage(tr, "RELAY", tr->relay_rc);
        tr->retain_rc = BDG_ABSTAIN;
        bdg_stage(tr, "RETAIN", BDG_ABSTAIN);
        s_inferring = 0;
        return bdg_fail(tr, 0, 0, BDG_UNVERIFIED, "failed verification not retained");
    }
    tr->relay_rc = BDG_ABSTAIN;
    bdg_stage(tr, "RELAY", BDG_ABSTAIN);

    /* RETAIN only after independent verification. */
    if (s_retain) {
        rc = s_retain(req, cand, intent);
        tr->retain_rc = rc;
        bdg_stage(tr, "RETAIN", rc);
        if (rc == BDG_OK) {
            tr->retained = 1;
            s_retain_n++;
        } else {
            tr->retained = 0;
        }
    } else {
        tr->retain_rc = BDG_NOT_WIRED;
        tr->retained = 0;
        bdg_stage(tr, "RETAIN", BDG_NOT_WIRED);
    }

    if (!bdg_copy(tr->answer, BDG_ANS, cand)) {
        s_inferring = 0;
        return bdg_fail(tr, 0, 0, BDG_CAPACITY, "answer capacity");
    }
    tr->accepted = 1;
    tr->respond_rc = BDG_OK;
    bdg_copy(tr->why, BDG_WHY, "verified");
    bdg_stage(tr, "RESPOND", BDG_OK);
    s_inferring = 0;
    return BDG_OK;
}

int gv3_bdg_core_ask(const char *req, char *answer, u32 cap)
{
    BdgTrace tr;
    int rc;
    if (!answer || cap < 2)
        return BDG_INVALID;
    answer[0] = 0;
    rc = gv3_bdg_core_run(req, &tr);
    if (rc != BDG_OK || !tr.accepted || tr.verify_rc != BDG_OK) {
        answer[0] = 0;
        return rc == BDG_OK ? BDG_UNVERIFIED : rc;
    }
    if (!bdg_copy(answer, cap, tr.answer)) {
        answer[0] = 0;
        return BDG_CAPACITY;
    }
    return BDG_OK;
}

u32 gv3_bdg_core_retain_count(void)
{
    return s_retain_n;
}

int gv3_bdg_core_language_intelligence_claimed(void)
{
    return 0;
}

int gv3_bdg_core_ollama_used(void)
{
    return 0;
}

int gv3_bdg_core_cloud_used(void)
{
    return 0;
}

int gv3_bdg_core_mind_wired(void)
{
    return 0;
}

u32 gv3_bdg_core_bind_report(char *out, u32 cap)
{
    u32 n = 0;
    if (!out || cap < 16)
        return 0;
    out[0] = 0;
    if (!bdg_append(out, cap, &n, s_understand ? "UNDERSTAND=BOUND" : "UNDERSTAND=UNBOUND"))
        return 0;
    if (!bdg_append(out, cap, &n, s_obtain ? "\nOBTAIN=BOUND" : "\nOBTAIN=UNBOUND"))
        return 0;
    if (!bdg_append(out, cap, &n, s_know ? "\nKNOW=BOUND" : "\nKNOW=UNBOUND"))
        return 0;
    if (!bdg_append(out, cap, &n, s_create ? "\nCREATE=BOUND" : "\nCREATE=UNBOUND"))
        return 0;
    if (!bdg_append(out, cap, &n, s_verify ? "\nVERIFY=BOUND" : "\nVERIFY=UNBOUND"))
        return 0;
    if (!bdg_append(out, cap, &n, s_retain ? "\nRETAIN=BOUND" : "\nRETAIN=UNBOUND"))
        return 0;
    if (!bdg_append(out, cap, &n, s_relay ? "\nRELAY=BOUND" : "\nRELAY=UNBOUND"))
        return 0;
    if (!bdg_append(out, cap, &n, s_gsr ? "\nGSR=BOUND" : "\nGSR=UNBOUND"))
        return 0;
    if (!bdg_append(out, cap, &n, "\nGMG=UNBOUND\nGNUT=UNBOUND\nRAMF=UNBOUND\nFABRIC=UNBOUND"))
        return 0;
    if (!bdg_append(out, cap, &n, "\nHEXMAG_ORCH=UNBOUND\nBD_MIND=UNBOUND"))
        return 0;
    if (!bdg_append(out, cap, &n, s_teachers_disabled ? "\nTEACHERS_DISABLED=1" : "\nTEACHERS_DISABLED=0"))
        return 0;
    if (!bdg_append(out, cap, &n, "\nLANGUAGE_INTELLIGENCE_CLAIMED=0"))
        return 0;
    if (!bdg_append(out, cap, &n, "\nOLLAMA_USED=0 CLOUD_USED=0 MIND_WIRED=0"))
        return 0;
    if (!bdg_append(out, cap, &n, "\nCMAKE_MIND_WIRING=NOT_RUN"))
        return 0;
    return n;
}
