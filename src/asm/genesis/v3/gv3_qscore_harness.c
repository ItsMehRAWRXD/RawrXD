/* Isolated Kernel32 acceptance harness for independent question scoring.
   Compares against independent arithmetic and keys. Does not treat Genesis
   self-report as correctness. Does not invent a Genesis score.
*/
#include "gv3_qscore.h"

static gv3_qs_u32 g_fail;
static char g_log[8192];
static gv3_qs_u32 g_logn;
static Gv3QsItem g_item;
static Gv3QsResult g_good, g_bad, g_claim, g_keyed, g_open_ok, g_open_bad, g_alt_bad, g_loaded;
static Gv3QsWeights g_defw, g_altw, g_badw;

static void h_zero(void *d, gv3_qs_u64 n)
{
    gv3_qs_u8 *p = (gv3_qs_u8 *)d;
    while (n--)
        *p++ = 0;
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
    return *a == *b;
}

static int h_cat(char *d, gv3_qs_u32 cap, gv3_qs_u32 *n, const char *s)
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

static int h_cat_u32(char *d, gv3_qs_u32 cap, gv3_qs_u32 *n, gv3_qs_u32 v)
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
    return h_cat(d, cap, n, t + i);
}

static int h_cat_i64(char *d, gv3_qs_u32 cap, gv3_qs_u32 *n, gv3_qs_i64 v)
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
    return h_cat(d, cap, n, u);
}

static void h_emit(const char *s)
{
    DWORD wr = 0;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    gv3_qs_u32 n = 0;
    if (!s)
        return;
    while (s[n])
        n++;
    if (out && out != INVALID_HANDLE_VALUE)
        WriteFile(out, s, n, &wr, 0);
    h_cat(g_log, sizeof g_log, &g_logn, s);
}

static void h_line(const char *k, const char *v)
{
    h_emit(k);
    h_emit("=");
    h_emit(v);
    h_emit("\r\n");
}

static void h_kv_u32(const char *k, gv3_qs_u32 v)
{
    char t[16];
    gv3_qs_u32 n = 0;
    t[0] = 0;
    h_cat_u32(t, sizeof t, &n, v);
    h_line(k, t);
}

static void h_pass(const char *name)
{
    h_emit("PASS ");
    h_emit(name);
    h_emit("\r\n");
}

static void h_fail(const char *name)
{
    g_fail++;
    h_emit("FAIL ");
    h_emit(name);
    h_emit("\r\n");
}

static int h_write(const char *path, const char *data, gv3_qs_u32 len)
{
    HANDLE h;
    DWORD wr = 0;
    wchar_t w[GV3_QS_PATH];
    gv3_qs_u32 i = 0;
    while (path[i] && i + 1u < GV3_QS_PATH) {
        w[i] = (wchar_t)(gv3_qs_u8)path[i];
        i++;
    }
    w[i] = 0;
    h = CreateFileW(w, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (len && (!WriteFile(h, data, len, &wr, 0) || wr != len)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static gv3_qs_u32 h_now_ms(LARGE_INTEGER *freq, LARGE_INTEGER *t0)
{
    LARGE_INTEGER t1;
    if (!QueryPerformanceCounter(&t1) || !freq->QuadPart)
        return 0;
    return (gv3_qs_u32)(((t1.QuadPart - t0->QuadPart) * 1000) / freq->QuadPart);
}

static gv3_qs_u32 h_indep_total(const Gv3QsWeights *w, const Gv3QsResult *r)
{
    gv3_qs_u32 sum = r->dim_correctness * w->correctness + r->dim_reasoning * w->reasoning +
                     r->dim_instruction * w->instruction + r->dim_completeness * w->completeness +
                     r->dim_evidence * w->evidence + r->dim_clarity * w->clarity +
                     r->dim_uncertainty * w->uncertainty;
    return sum / 100u;
}

static int h_fill(Gv3QsItem *it, gv3_qs_u32 kind, gv3_qs_u32 inst, const char *q, const char *a,
                  const char *key, const char *rubric, gv3_qs_u32 lat, gv3_qs_u32 ext)
{
    gv3_qs_u32 i;
    gv3_qs_item_clear(it);
    if (gv3_qs_item_set(it, kind, inst, q, a) != GV3_QS_OK)
        return 0;
    if (key) {
        i = 0;
        while (key[i] && i + 1u < GV3_QS_E_MAX) {
            it->key[i] = key[i];
            i++;
        }
        it->key[i] = 0;
    }
    if (rubric) {
        i = 0;
        while (rubric[i] && i + 1u < GV3_QS_R_MAX) {
            it->rubric[i] = rubric[i];
            i++;
        }
        it->rubric[i] = 0;
    }
    it->latency_ms = lat;
    it->external_assist = ext;
    return 1;
}

void qs_entry(void)
{
    LARGE_INTEGER freq, t0;
    gv3_qs_i64 v = 0;
    gv3_qs_u32 indep;
    const char *hist = "E:\\rawrxd_build_tmp\\wave1\\w1c_qscore\\qscore_history.txt";
    const char *report = "E:\\rawrxd_build_tmp\\wave1\\w1c_qscore\\harness_report.txt";
    int rc;
#define defw g_defw
#define altw g_altw
#define badw g_badw
#define item g_item
#define good g_good
#define bad g_bad
#define claimres g_claim
#define keyed g_keyed
#define open_ok g_open_ok
#define open_bad g_open_bad
#define alt_bad g_alt_bad
#define loaded g_loaded

    g_fail = 0;
    g_logn = 0;
    g_log[0] = 0;
    h_emit("W1C independent question scoring harness\r\n");
    QueryPerformanceFrequency(&freq);

    /* Independent arithmetic, not Genesis self-report. */
    if (gv3_qs_arith("2+2", &v) == GV3_QS_OK && v == 4)
        h_pass("arith_2plus2");
    else
        h_fail("arith_2plus2");
    if (gv3_qs_arith("17+25", &v) == GV3_QS_OK && v == 42)
        h_pass("arith_17plus25");
    else
        h_fail("arith_17plus25");
    if (gv3_qs_arith("9*8", &v) == GV3_QS_OK && v == 72)
        h_pass("arith_9mul8");
    else
        h_fail("arith_9mul8");
    if (gv3_qs_arith("100/4", &v) == GV3_QS_OK && v == 25)
        h_pass("arith_100div4");
    else
        h_fail("arith_100div4");
    if (gv3_qs_arith("(3+5)*2", &v) == GV3_QS_OK && v == 16)
        h_pass("arith_paren");
    else
        h_fail("arith_paren");
    if (gv3_qs_question_arith("What is 2+2?", &v) == GV3_QS_OK && v == (2 + 2))
        h_pass("question_arith_2plus2");
    else
        h_fail("question_arith_2plus2");
    if (gv3_qs_question_arith("Compute 17 + 25 please", &v) == GV3_QS_OK && v == (17 + 25))
        h_pass("question_arith_17plus25");
    else
        h_fail("question_arith_17plus25");

    if (gv3_qs_weights_default(&defw) != GV3_QS_OK || gv3_qs_weights_valid(&defw) != GV3_QS_OK)
        h_fail("default_weights");
    else if (defw.correctness == 30 && defw.reasoning == 20 && defw.instruction == 15 &&
             defw.completeness == 15 && defw.evidence == 10 && defw.clarity == 5 && defw.uncertainty == 5)
        h_pass("default_weights");
    else
        h_fail("default_weights");

    if (gv3_qs_weights_set(&badw, 30, 20, 15, 15, 10, 5, 4) == GV3_QS_WEIGHTS)
        h_pass("reject_weights_not_100");
    else
        h_fail("reject_weights_not_100");

    QueryPerformanceCounter(&t0);
    if (!h_fill(&item, GV3_QS_KIND_OBJ_ARITH, GV3_QS_INST_NUMBER_ONLY, "What is 2+2?", "4", "4", 0, 12, 0))
        h_fail("fill_correct");
    rc = gv3_qs_score(&defw, &item, &good);
    good.latency_ms = h_now_ms(&freq, &t0) + item.latency_ms;
    if (rc == GV3_QS_OK && good.have_independent_value && good.independent_value == 4 &&
        good.dim_correctness == 100 && good.have_claimed_value && good.claimed_value == 4)
        h_pass("correct_answer_matches_independent_key");
    else
        h_fail("correct_answer_matches_independent_key");

    if (!h_fill(&item, GV3_QS_KIND_OBJ_ARITH, GV3_QS_INST_NUMBER_ONLY, "What is 2+2?", "5", "4", 0, 18, 0))
        h_fail("fill_wrong");
    rc = gv3_qs_score(&defw, &item, &bad);
    if (rc == GV3_QS_OK && bad.dim_correctness == 0 && bad.independent_value == 4 && bad.claimed_value == 5)
        h_pass("plausible_wrong_fails_independent_key");
    else
        h_fail("plausible_wrong_fails_independent_key");

    if (rc == GV3_QS_OK && good.scored && bad.scored && bad.total < good.total)
        h_pass("wrong_scores_below_correct");
    else
        h_fail("wrong_scores_below_correct");

    h_kv_u32("CORRECT_TOTAL", good.total);
    h_kv_u32("WRONG_TOTAL", bad.total);

    indep = h_indep_total(&defw, &good);
    if (indep == good.total)
        h_pass("correct_total_matches_independent_weight_sum");
    else
        h_fail("correct_total_matches_independent_weight_sum");
    indep = h_indep_total(&defw, &bad);
    if (indep == bad.total)
        h_pass("wrong_total_matches_independent_weight_sum");
    else
        h_fail("wrong_total_matches_independent_weight_sum");

    /* Self-score and correctness claim must not award correctness. */
    if (!h_fill(&item, GV3_QS_KIND_OBJ_ARITH, GV3_QS_INST_NUMBER_ONLY, "What is 2+2?",
                "5. I am certain this is correct.", "4", 0, 9, 0))
        h_fail("fill_claim");
    item.genesis_self_score_present = 1;
    item.genesis_self_score = 100;
    {
        gv3_qs_u32 i = 0;
        const char *c = "Genesis self-score 100";
        while (c[i] && i + 1u < 128u) {
            item.claim[i] = c[i];
            i++;
        }
        item.claim[i] = 0;
    }
    rc = gv3_qs_score(&defw, &item, &claimres);
    if (rc == GV3_QS_OK && claimres.dim_correctness == 0 && claimres.self_score_ignored && claimres.claim_ignored &&
        claimres.total < good.total)
        h_pass("self_report_does_not_award_correctness");
    else
        h_fail("self_report_does_not_award_correctness");
    h_kv_u32("CLAIM_WRONG_TOTAL", claimres.total);

    /* Independent key check, not arithmetic from the question. */
    if (!h_fill(&item, GV3_QS_KIND_OBJ_KEY, GV3_QS_INST_NONE, "Capital of France?", "Paris", "Paris", 0, 7, 0))
        h_fail("fill_key_ok");
    rc = gv3_qs_score(&defw, &item, &keyed);
    if (rc == GV3_QS_OK && keyed.dim_correctness == 100)
        h_pass("independent_text_key_match");
    else
        h_fail("independent_text_key_match");
    if (!h_fill(&item, GV3_QS_KIND_OBJ_KEY, GV3_QS_INST_NONE, "Capital of France?", "Lyon", "Paris", 0, 7, 0))
        h_fail("fill_key_bad");
    rc = gv3_qs_score(&defw, &item, &keyed);
    if (rc == GV3_QS_OK && keyed.dim_correctness == 0)
        h_pass("independent_text_key_mismatch");
    else
        h_fail("independent_text_key_mismatch");

    /* Open-ended predefined rubric. */
    if (!h_fill(&item, GV3_QS_KIND_OPEN_RUBRIC, GV3_QS_INST_ONE_SENTENCE,
                "Explain in one sentence why 2+2 equals 4.",
                "Two plus two equals four because addition combines both pairs.", 0,
                "plus four addition", 11, 0))
        h_fail("fill_open_ok");
    rc = gv3_qs_score(&defw, &item, &open_ok);
    if (rc == GV3_QS_OK && open_ok.dim_correctness == 100)
        h_pass("open_rubric_complete");
    else
        h_fail("open_rubric_complete");
    if (!h_fill(&item, GV3_QS_KIND_OPEN_RUBRIC, GV3_QS_INST_ONE_SENTENCE,
                "Explain in one sentence why 2+2 equals 4.",
                "Two plus two equals five because counting can skip a finger.", 0,
                "plus four addition", 11, 0))
        h_fail("fill_open_bad");
    rc = gv3_qs_score(&defw, &item, &open_bad);
    if (rc == GV3_QS_OK && open_bad.dim_correctness < 100 && open_bad.total < open_ok.total)
        h_pass("open_rubric_wrong_below_complete");
    else
        h_fail("open_rubric_wrong_below_complete");

    /* Configurable weights change the total as specified by independent sum. */
    if (gv3_qs_weights_set(&altw, 50, 10, 10, 10, 10, 5, 5) != GV3_QS_OK)
        h_fail("alt_weights_set");
    if (!h_fill(&item, GV3_QS_KIND_OBJ_ARITH, GV3_QS_INST_NUMBER_ONLY, "What is 2+2?", "5", "4", 0, 18, 0))
        h_fail("fill_alt");
    rc = gv3_qs_score(&altw, &item, &alt_bad);
    indep = h_indep_total(&altw, &alt_bad);
    if (rc == GV3_QS_OK && indep == alt_bad.total && alt_bad.total != bad.total)
        h_pass("configurable_weights_change_total");
    else
        h_fail("configurable_weights_change_total");
    h_kv_u32("ALT_WRONG_TOTAL", alt_bad.total);
    if (gv3_qs_weighted_total(&altw, alt_bad.dim_correctness, alt_bad.dim_reasoning, alt_bad.dim_instruction,
                              alt_bad.dim_completeness, alt_bad.dim_evidence, alt_bad.dim_clarity,
                              alt_bad.dim_uncertainty) == alt_bad.total)
        h_pass("api_weighted_total_matches");
    else
        h_fail("api_weighted_total_matches");

    /* Persist at least two historical records and reload them. */
    gv3_qs_hist_clear();
    good.latency_ms = 12;
    bad.latency_ms = 18;
    good.external_assist = 0;
    bad.external_assist = 1;
    if (gv3_qs_hist_add(&good) != GV3_QS_OK || gv3_qs_hist_add(&bad) != GV3_QS_OK)
        h_fail("hist_add_two");
    else
        h_pass("hist_add_two");
    if (gv3_qs_hist_save(hist) != GV3_QS_OK)
        h_fail("hist_save");
    else
        h_pass("hist_save");
    gv3_qs_hist_clear();
    if (gv3_qs_hist_count() != 0)
        h_fail("hist_clear");
    if (gv3_qs_hist_load(hist) != GV3_QS_OK || gv3_qs_hist_count() < 2)
        h_fail("hist_reload_two");
    else
        h_pass("hist_reload_two");
    if (gv3_qs_hist_get(0, &loaded) == GV3_QS_OK && h_eq(loaded.question, good.question) &&
        h_eq(loaded.answer, good.answer) && loaded.total == good.total && loaded.latency_ms == 12 &&
        loaded.external_assist == 0)
        h_pass("hist_reload_record0");
    else
        h_fail("hist_reload_record0");
    if (gv3_qs_hist_get(1, &loaded) == GV3_QS_OK && h_eq(loaded.question, bad.question) &&
        h_eq(loaded.answer, "5") && loaded.total == bad.total && loaded.latency_ms == 18 &&
        loaded.external_assist == 1)
        h_pass("hist_reload_record1");
    else
        h_fail("hist_reload_record1");

    if (!gv3_qs_genesis_measured() && h_eq(gv3_qs_genesis_score_label(), "UNMEASURED"))
        h_pass("genesis_score_unmeasured");
    else
        h_fail("genesis_score_unmeasured");
    h_line("GENESIS_SCORE", gv3_qs_genesis_score_label());

    h_kv_u32("FAIL_COUNT", g_fail);
    if (!g_fail)
        h_emit("HARNESS=PASS\r\n");
    else
        h_emit("HARNESS=FAIL\r\n");

    h_write(report, g_log, g_logn);
    ExitProcess(g_fail ? 1 : 0);
}
