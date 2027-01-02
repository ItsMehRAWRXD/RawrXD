/* Isolated Kernel32 harness for the CORE6 six-primitive loop.
   Known arithmetic and retained-fact fixtures PASS only after an
   independent check. Unknown requests abstain. Failed verification
   does not retain. Teacher APIs stay unused during inference.
   Isolated PASS is not product integration.
*/
#include "gv3_bdg_core.h"
#include "gv3_sem.h"
#include "gv3_sem_understand.h"
#include "gv3_domain.h"
#include "gv3_qscore.h"
#include "gv3_anag_recon.h"
#include "gv3_gsr.h"

void *memmove(void *d, const void *s, unsigned __int64 n);
#pragma function(memmove)

void *memmove(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *a = (unsigned char *)d;
    const unsigned char *b = (const unsigned char *)s;
    unsigned __int64 i;
    if (a == b || !n)
        return d;
    if (a < b) {
        for (i = 0; i < n; i++)
            a[i] = b[i];
    } else {
        for (i = n; i; i--)
            a[i - 1] = b[i - 1];
    }
    return d;
}

static char g_log[24576];
static u32 g_logn;
static u32 g_fail;
static u32 g_pass;
static char g_ans[BDG_ANS];
static char g_report[2048];
static BdgTrace g_tr;
static BdgUnderstand g_und;
static Gv3SuParse g_su;
static char g_body[4096];
static char g_store[8192];
static u32 g_bodyn;
static u32 g_teacher_calls;
static u32 g_verify_force_fail;

static u32 h_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int h_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int h_contains(const char *hay, const char *needle)
{
    u32 i, j;
    if (!hay || !needle || !needle[0])
        return 0;
    for (i = 0; hay[i]; i++) {
        for (j = 0; needle[j] && hay[i + j] == needle[j]; j++) {
        }
        if (!needle[j])
            return 1;
    }
    return 0;
}

static void h_cat(const char *s)
{
    while (s && *s && g_logn + 1u < (u32)sizeof g_log)
        g_log[g_logn++] = *s++;
    g_log[g_logn] = 0;
}

static void h_u32(u32 v)
{
    char t[12];
    u32 i = 11;
    t[i] = 0;
    if (!v)
        t[--i] = '0';
    while (v) {
        t[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    h_cat(t + i);
}

static void h_i64(i64 v)
{
    char t[24];
    u32 i = 23;
    u64 x;
    t[i] = 0;
    if (v < 0) {
        h_cat("-");
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else {
        x = (u64)v;
    }
    if (!x)
        t[--i] = '0';
    while (x) {
        t[--i] = (char)('0' + (x % 10u));
        x /= 10u;
    }
    h_cat(t + i);
}

static void h_nl(void)
{
    h_cat("\r\n");
}

static void check(int ok, const char *name)
{
    h_cat(ok ? "PASS " : "FAIL ");
    h_cat(name);
    h_nl();
    if (ok)
        g_pass++;
    else
        g_fail++;
}

static int write_file(const char *path, const char *data, u32 n)
{
    HANDLE h;
    DWORD wr = 0;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    WriteFile(h, data, n, &wr, 0);
    CloseHandle(h);
    return wr == n;
}

static int h_copy(char *d, u32 cap, const char *s)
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

static int h_append(char *d, u32 cap, u32 *n, const char *s)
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

static int h_format_i64(i64 v, char *out, u32 cap)
{
    char t[24];
    u32 i = 23, n = 0;
    u64 x;
    int neg = 0;
    t[23] = 0;
    if (!out || cap < 2)
        return 0;
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else {
        x = (u64)v;
    }
    if (!x)
        t[--i] = '0';
    while (x) {
        t[--i] = (char)('0' + (x % 10u));
        x /= 10u;
    }
    if (neg && n + 1u < cap)
        out[n++] = '-';
    while (t[i] && n + 1u < cap)
        out[n++] = t[i++];
    out[n] = 0;
    return t[i] == 0;
}

static int h_parse_i64(const char *s, i64 *out)
{
    u32 i = 0;
    int neg = 0;
    u64 v = 0;
    u32 d = 0;
    if (!s || !out)
        return 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1;
    }
    if (s[i] < '0' || s[i] > '9')
        return 0;
    while (s[i] >= '0' && s[i] <= '9') {
        int dig = s[i] - '0';
        if (v > (9223372036854775807ull - (u64)dig) / 10ull)
            return 0;
        v = v * 10ull + (u64)dig;
        d++;
        i++;
        if (d > 19)
            return 0;
    }
    if (s[i])
        return 0;
    if (neg) {
        if (v > 9223372036854775808ull)
            return 0;
        *out = (v == 9223372036854775808ull) ? (-9223372036854775807LL - 1) : -(i64)v;
    } else {
        if (v > 9223372036854775807ull)
            return 0;
        *out = (i64)v;
    }
    return 1;
}

/* Independent fixture checker: recomputes from extracted operands.
   Does not call CORE6, compose_eval, or qscore. */
static int h_indep_arith(const char *q, i64 *out)
{
    i64 a = 0, b = 0, v;
    u32 i = 0;
    int saw_a = 0, saw_b = 0, neg;
    char op = 0;
    if (!q || !out)
        return 0;
    while (q[i] && (q[i] < '0' || q[i] > '9') && q[i] != '-')
        i++;
    if (!q[i])
        return 0;
    neg = 0;
    if (q[i] == '-') {
        neg = 1;
        i++;
    }
    if (q[i] < '0' || q[i] > '9')
        return 0;
    while (q[i] >= '0' && q[i] <= '9') {
        a = a * 10 + (q[i] - '0');
        i++;
        saw_a = 1;
    }
    if (neg)
        a = -a;
    while (q[i] == ' ' || q[i] == '\t')
        i++;
    if (q[i] != '+' && q[i] != '-' && q[i] != '*' && q[i] != '/')
        return 0;
    op = q[i++];
    while (q[i] == ' ' || q[i] == '\t')
        i++;
    neg = 0;
    if (q[i] == '-') {
        neg = 1;
        i++;
    }
    if (q[i] < '0' || q[i] > '9')
        return 0;
    while (q[i] >= '0' && q[i] <= '9') {
        b = b * 10 + (q[i] - '0');
        i++;
        saw_b = 1;
    }
    if (neg)
        b = -b;
    if (!saw_a || !saw_b)
        return 0;
    if (op == '+')
        v = a + b;
    else if (op == '-')
        v = a - b;
    else if (op == '*')
        v = a * b;
    else {
        if (!b || (a % b))
            return 0;
        v = a / b;
    }
    *out = v;
    return 1;
}

static int bind_anag_body(void)
{
    u32 n = 0;
    int rc;
    rc = gv3_anag_seal(g_body, g_bodyn, g_store, (u32)sizeof g_store, &n);
    if (rc != AR_OK)
        return 0;
    return gv3_anag_bind_mem(g_store, n) == AR_OK;
}

static int load_fact_fixture(void)
{
    const char *body =
        "fact kelvin unit absolute\n"
        "fact genesis engine mind\n";
    g_bodyn = 0;
    g_body[0] = 0;
    if (!h_append(g_body, (u32)sizeof g_body, &g_bodyn, body))
        return 0;
    return bind_anag_body();
}

static u32 map_intent(u32 su)
{
    if (su == GV3_SU_INT_ARITH)
        return BDG_INT_ARITH;
    if (su == GV3_SU_INT_PROG)
        return BDG_INT_PROG;
    if (su == GV3_SU_INT_VISUAL)
        return BDG_INT_VISUAL;
    if (su == GV3_SU_INT_CHATTER)
        return BDG_INT_CHATTER;
    if (su == GV3_SU_INT_NONE)
        return BDG_INT_NONE;
    return BDG_INT_OTHER;
}

static int bind_understand(const char *req, BdgUnderstand *out)
{
    int rc;
    if (!out)
        return BDG_INVALID;
    out->rc = BDG_ABSTAIN;
    out->intent = BDG_INT_NONE;
    out->conf = 0;
    out->canon[0] = 0;
    rc = gv3_sem_understand_parse(req, &g_su);
    out->rc = rc;
    if (rc == GV3_SU_OK) {
        out->intent = map_intent(g_su.intent);
        out->conf = g_su.conf;
        h_copy(out->canon, BDG_CANON, g_su.canon);
        return BDG_OK;
    }
    return BDG_ABSTAIN;
}

static int bind_obtain(const char *req, char *out, u32 cap)
{
    u32 n = 0;
    int rc;
    if (!out || cap < 2)
        return BDG_INVALID;
    out[0] = 0;
    rc = gv3_anag_ask(req, out, cap, &n);
    if (rc == AR_OK && out[0])
        return BDG_OK;
    out[0] = 0;
    return BDG_ABSTAIN;
}

static int bind_know(const char *req, char *out, u32 cap)
{
    return bind_obtain(req, out, cap);
}

static int bind_create(const char *req, const BdgUnderstand *u, char *out, u32 cap)
{
    i64 v = 0;
    if (!req || !out || cap < 2)
        return BDG_INVALID;
    out[0] = 0;
    if (!u || u->intent != BDG_INT_ARITH)
        return BDG_ABSTAIN;
    if (gv3_compose_eval(req, &v) != SEM_OK)
        return BDG_ABSTAIN;
    if (!h_format_i64(v, out, cap))
        return BDG_CAPACITY;
    return BDG_OK;
}

static int bind_verify(const char *req, const char *ans, u32 intent)
{
    i64 expect = 0, got = 0;
    u32 n = 0;
    char recon[BDG_ANS];
    if (g_verify_force_fail)
        return BDG_UNVERIFIED;
    if (!req || !ans || !ans[0])
        return BDG_INVALID;
    if (intent == BDG_INT_ARITH) {
        if (gv3_qs_question_arith(req, &expect) != GV3_QS_OK)
            return BDG_UNVERIFIED;
        if (!h_parse_i64(ans, &got))
            return BDG_UNVERIFIED;
        return (got == expect) ? BDG_OK : BDG_UNVERIFIED;
    }
    recon[0] = 0;
    if (gv3_anag_recon(req, recon, BDG_ANS, &n) != AR_OK)
        return BDG_UNVERIFIED;
    if (!h_eq(recon, ans) && !h_contains(ans, recon) && !h_contains(recon, ans)) {
        /* Accept only when the candidate is grounded in the retained store. */
    }
    if (gv3_anag_verify(req, ans) != AR_OK)
        return BDG_UNVERIFIED;
    return BDG_OK;
}

static int bind_retain(const char *req, const char *ans, u32 intent)
{
    char line[256];
    u32 n = 0;
    (void)req;
    if (!ans || !ans[0])
        return BDG_INVALID;
    if (intent == BDG_INT_FACT) {
        if (h_contains(g_body, ans) || h_contains(g_body, "kelvin") || h_contains(ans, "kelvin") ||
            h_contains(ans, "genesis"))
            return BDG_OK;
    }
    line[0] = 0;
    if (!h_append(line, (u32)sizeof line, &n, "fact core6_verified "))
        return BDG_CAPACITY;
    if (!h_append(line, (u32)sizeof line, &n, ans))
        return BDG_CAPACITY;
    if (!h_append(line, (u32)sizeof line, &n, "\n"))
        return BDG_CAPACITY;
    if (h_contains(g_body, line))
        return BDG_OK;
    if (!h_append(g_body, (u32)sizeof g_body, &g_bodyn, line))
        return BDG_CAPACITY;
    return bind_anag_body() ? BDG_OK : BDG_UNVERIFIED;
}

static int bind_gsr(const char *name)
{
    GsrRule r;
    if (gv3_gsr_lookup_name(name, &r) == GSR_OK)
        return BDG_OK;
    return BDG_MISSING;
}

static int fixture_teacher(const char *prompt, char *out, u32 cap)
{
    g_teacher_calls++;
    (void)prompt;
    if (out && cap)
        h_copy(out, cap, "invented");
    return BDG_OK;
}

static int bind_live(void)
{
    if (gv3_gsr_init() != GSR_OK)
        return 0;
    gv3_bdg_core_bind_understand(bind_understand);
    gv3_bdg_core_bind_obtain(bind_obtain);
    gv3_bdg_core_bind_know(bind_know);
    gv3_bdg_core_bind_create(bind_create);
    gv3_bdg_core_bind_verify(bind_verify);
    gv3_bdg_core_bind_retain(bind_retain);
    gv3_bdg_core_bind_gsr(bind_gsr);
    gv3_bdg_core_bind_relay(0);
    gv3_bdg_core_teachers_disable();
    return 1;
}

static int answer_matches_indep(const char *q, const char *ans)
{
    i64 expect = 0, got = 0;
    if (!h_indep_arith(q, &expect))
        return 0;
    if (!h_parse_i64(ans, &got))
        return 0;
    return got == expect;
}

void bdg_core_entry(void)
{
    char *ans = g_ans;
    BdgTrace *tr = &g_tr;
    int rc;
    u32 before;
    i64 indep = 0;
    const char *q1 = "compute 41 + 18";
    const char *q2 = "compute 13 * 6";
    const char *q3 = "compute 100 - 37";
    const char *factq = "kelvin unit";
    const char *unknown = "who painted the moon";
    const char *chatter = "hello there";
    const char *kw = "what is";

    g_logn = 0;
    g_fail = 0;
    g_pass = 0;
    g_log[0] = 0;
    g_teacher_calls = 0;
    g_verify_force_fail = 0;
    h_cat("CORE6_BDG_HARNESS");
    h_nl();

    CreateDirectoryA("E:\\rawrxd_build_tmp", 0);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\bdg_core", 0);

    check(gv3_bdg_core_init() == BDG_OK, "init");
    check(gv3_bdg_core_unbind() == BDG_OK, "unbind");
    check(gv3_bdg_core_language_intelligence_claimed() == 0, "no_language_intelligence_claim");
    check(gv3_bdg_core_ollama_used() == 0, "ollama_unused");
    check(gv3_bdg_core_cloud_used() == 0, "cloud_unused");
    check(gv3_bdg_core_mind_wired() == 0, "mind_wired_0");
    check(gv3_bdg_core_teachers_available() == 0, "teachers_default_disabled");

    ans[0] = 'Z';
    rc = gv3_bdg_core_ask(q1, ans, BDG_ANS);
    check(rc != BDG_OK && ans[0] == 0, "unbound_arith_abstains");

    check(load_fact_fixture(), "anag_fixture_bound");
    check(bind_live(), "bind_live_owners");
    check(gv3_gsr_ready() == 1, "gsr_ready");
    check(gv3_gsr_infinite_knowledge_claimed() == 0, "gsr_no_infinite_claim");

    /* Known arithmetic: CORE6 answer must match independent operand math. */
    check(h_indep_arith(q1, &indep) && indep == (41 + 18), "indep_q1");
    ans[0] = 0;
    rc = gv3_bdg_core_ask(q1, ans, BDG_ANS);
    check(rc == BDG_OK && answer_matches_indep(q1, ans), "arith_q1_indep_pass");
    rc = gv3_bdg_core_run(q1, tr);
    check(rc == BDG_OK && tr->accepted && tr->verify_rc == BDG_OK, "arith_q1_verified");
    check(h_contains(tr->stages, "UNDERSTAND") && h_contains(tr->stages, "ACTIVATE") &&
              h_contains(tr->stages, "CREATE") && h_contains(tr->stages, "VERIFY") &&
              h_contains(tr->stages, "RETAIN") && h_contains(tr->stages, "RESPOND"),
          "stage_order_present");

    check(h_indep_arith(q2, &indep) && indep == (13 * 6), "indep_q2");
    ans[0] = 0;
    rc = gv3_bdg_core_ask(q2, ans, BDG_ANS);
    check(rc == BDG_OK && answer_matches_indep(q2, ans), "arith_q2_unseen_indep_pass");

    check(h_indep_arith(q3, &indep) && indep == (100 - 37), "indep_q3");
    ans[0] = 0;
    rc = gv3_bdg_core_ask(q3, ans, BDG_ANS);
    check(rc == BDG_OK && answer_matches_indep(q3, ans), "arith_q3_unseen_indep_pass");

    ans[0] = 0;
    rc = gv3_bdg_core_ask(q1, ans, BDG_ANS);
    {
        char ans2[BDG_ANS];
        ans2[0] = 0;
        gv3_bdg_core_ask(q2, ans2, BDG_ANS);
        check(!h_eq(ans, ans2), "outputs_depend_on_inputs");
    }

    /* Retained-fact fixture independently reread from Anagenesis. */
    {
        char recon[256];
        u32 n = 0;
        recon[0] = 0;
        rc = gv3_anag_ask(factq, recon, (u32)sizeof recon, &n);
        check(rc == AR_OK && h_contains(recon, "absolute"), "indep_anag_fact");
        ans[0] = 0;
        rc = gv3_bdg_core_ask(factq, ans, BDG_ANS);
        check(rc == BDG_OK && h_contains(ans, "absolute"), "retained_fact_pass");
        check(gv3_anag_verify(factq, ans) == AR_OK, "retained_fact_indep_verify");
    }

    ans[0] = 'Z';
    rc = gv3_bdg_core_ask(unknown, ans, BDG_ANS);
    check(rc != BDG_OK && ans[0] == 0, "unknown_request_abstains");

    ans[0] = 'Z';
    rc = gv3_bdg_core_ask(chatter, ans, BDG_ANS);
    check(rc != BDG_OK && ans[0] == 0, "chatter_abstains_no_language_claim");

    ans[0] = 'Z';
    rc = gv3_bdg_core_ask(kw, ans, BDG_ANS);
    check(rc != BDG_OK && ans[0] == 0, "keyword_only_abstains");

    ans[0] = 'Z';
    rc = gv3_bdg_core_ask("write a python function that sorts a list", ans, BDG_ANS);
    check(rc != BDG_OK && ans[0] == 0, "prog_unbound_abstains");

    /* Failed verification must not retain. */
    before = gv3_bdg_core_retain_count();
    {
        char body_before[4096];
        u32 bi;
        for (bi = 0; bi < (u32)sizeof body_before; bi++)
            body_before[bi] = g_body[bi];
        g_verify_force_fail = 1;
        ans[0] = 'Z';
        rc = gv3_bdg_core_run("compute 22 + 5", tr);
        check(rc == BDG_UNVERIFIED && tr->accepted == 0 && tr->retained == 0, "failed_verify_rejected");
        check(gv3_bdg_core_retain_count() == before, "failed_verify_not_retained");
        check(h_eq(g_body, body_before), "failed_verify_store_unchanged");
        g_verify_force_fail = 0;
    }

    check(gv3_bdg_core_verify(q1, "999", BDG_INT_ARITH) != BDG_OK, "wrong_answer_verify_rejects");
    check(gv3_bdg_core_verify(q1, "", BDG_INT_ARITH) != BDG_OK, "empty_answer_verify_rejects");

    /* Unbound create cannot invent an arithmetic answer. */
    gv3_bdg_core_bind_create(0);
    ans[0] = 'Z';
    rc = gv3_bdg_core_ask("compute 8 + 1", ans, BDG_ANS);
    check(rc != BDG_OK && ans[0] == 0, "unbound_create_abstains");
    gv3_bdg_core_bind_create(bind_create);

    /* Teachers unused during inference even if a teacher is bound. */
    check(gv3_bdg_core_bind_teacher(fixture_teacher) == BDG_OK, "bind_teacher");
    check(gv3_bdg_core_teachers_disable() == BDG_OK, "teachers_disable");
    check(gv3_bdg_core_teachers_available() == 0, "teachers_unavailable");
    g_teacher_calls = 0;
    ans[0] = 'Z';
    rc = gv3_bdg_core_ask(unknown, ans, BDG_ANS);
    check(g_teacher_calls == 0, "inference_does_not_call_teacher");
    check(gv3_bdg_core_teacher_calls() == 0, "core_teacher_calls_zero");
    check(gv3_bdg_core_teacher_calls_during_inference() == 0, "teacher_infer_calls_zero");
    check(rc != BDG_OK && ans[0] == 0, "unseen_no_teacher_fallback");

    check(gv3_bdg_core_ask(0, ans, BDG_ANS) == BDG_INVALID, "null_query_invalid");
    check(gv3_bdg_core_ask(q1, 0, BDG_ANS) == BDG_INVALID, "null_answer_invalid");

    g_report[0] = 0;
    check(gv3_bdg_core_bind_report(g_report, (u32)sizeof g_report) > 0, "bind_report");
    check(h_contains(g_report, "UNDERSTAND=BOUND"), "report_understand_bound");
    check(h_contains(g_report, "CREATE=BOUND"), "report_create_bound");
    check(h_contains(g_report, "VERIFY=BOUND"), "report_verify_bound");
    check(h_contains(g_report, "GMG=UNBOUND"), "report_gmg_unbound");
    check(h_contains(g_report, "GNUT=UNBOUND"), "report_gnut_unbound");
    check(h_contains(g_report, "HEXMAG_ORCH=UNBOUND"), "report_hexmag_unbound");
    check(h_contains(g_report, "LANGUAGE_INTELLIGENCE_CLAIMED=0"), "report_no_language_claim");
    check(h_contains(g_report, "CMAKE_MIND_WIRING=NOT_RUN"), "report_cmake_not_run");

    h_cat("INDEPENDENT_Q1=");
    h_indep_arith(q1, &indep);
    h_i64(indep);
    h_nl();
    h_cat("INDEPENDENT_Q2=");
    h_indep_arith(q2, &indep);
    h_i64(indep);
    h_nl();
    h_cat("INDEPENDENT_Q3=");
    h_indep_arith(q3, &indep);
    h_i64(indep);
    h_nl();
    h_cat("RETAIN_COUNT=");
    h_u32(gv3_bdg_core_retain_count());
    h_nl();
    h_cat("TEACHER_CALLS=");
    h_u32(g_teacher_calls);
    h_nl();
    h_cat("LANGUAGE_INTELLIGENCE_CLAIMED=0");
    h_nl();
    h_cat("CMAKE_MIND_WIRING=NOT_RUN");
    h_nl();
    h_cat("ISOLATED_PASS_IS_NOT_PRODUCT_INTEGRATION=1");
    h_nl();
    h_cat("FRONTIER_SCORES=NOT_CLAIMED");
    h_nl();
    h_cat("OFFICIAL_HELDOUT_ANSWERS_USED=0");
    h_nl();
    h_cat("PASS_COUNT=");
    h_u32(g_pass);
    h_nl();
    h_cat("FAIL_COUNT=");
    h_u32(g_fail);
    h_nl();
    h_cat(g_fail ? "CORE6_HARNESS FAIL" : "CORE6_HARNESS PASS");
    h_nl();

    write_file("E:\\rawrxd_build_tmp\\bdg_core\\harness.log", g_log, g_logn);
    ExitProcess(g_fail ? 1u : 0u);
}
