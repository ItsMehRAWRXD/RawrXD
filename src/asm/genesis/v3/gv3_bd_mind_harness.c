/* Isolated Kernel32 harness for the BD11 Mind adapter.
   Fail closed: missing knowledge abstains; unverified answers are not accepted.
   Does not claim Mind wiring, CMake wiring, or BD-A05/A12 intelligence gains.
*/
#include "gv3_bd_mind.h"

int _fltused = 0;

void *memset(void *d, int c, unsigned __int64 n);
void *memcpy(void *d, const void *s, unsigned __int64 n);
void *memmove(void *d, const void *s, unsigned __int64 n);
#pragma function(memset, memcpy, memmove)

void *memset(void *d, int c, unsigned __int64 n)
{
    unsigned char *p = (unsigned char *)d;
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}

void *memcpy(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *dd = (unsigned char *)d;
    const unsigned char *ss = (const unsigned char *)s;
    while (n--)
        *dd++ = *ss++;
    return d;
}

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

static char g_log[16384];
static u32 g_logn;
static u32 g_fail;
static u32 g_pass;
static char g_ans[BD11_ANS];
static char g_ret[BD11_TRACE];
static char g_dep[2048];
static Bd11Trace g_tr;
static Bd11Conclusion g_conc;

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

static int h_ieq(const char *a, const char *b)
{
    char ca, cb;
    if (!a || !b)
        return 0;
    while (*a && *b) {
        ca = *a;
        cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + 32);
        if (ca != cb)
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

static int g_retrieve_calls;
static int g_teacher_calls;
static int fixture_teacher(const char *prompt, char *s, u32 scap, char *r, u32 rcap,
                           char *o, u32 ocap)
{
    u32 i;
    g_teacher_calls++;
    if (!prompt || !s || !r || !o || scap < 8 || rcap < 8 || ocap < 8)
        return BD11_INVALID;
    /* Acquisition fixture only. Not Ollama, not a cloud model. */
    i = 0;
    while ("kelvin"[i] && i + 1u < scap) {
        s[i] = "kelvin"[i];
        i++;
    }
    s[i] = 0;
    i = 0;
    while ("unit"[i] && i + 1u < rcap) {
        r[i] = "unit"[i];
        i++;
    }
    r[i] = 0;
    i = 0;
    while ("absolute"[i] && i + 1u < ocap) {
        o[i] = "absolute"[i];
        i++;
    }
    o[i] = 0;
    return BD11_OK;
}

static int fixture_retrieve_hit(const char *query, char *out, u32 cap)
{
    (void)query;
    g_retrieve_calls++;
    if (!out || cap < 16)
        return BD11_INVALID;
    out[0] = 'x';
    out[1] = 0;
    return BD11_OK;
}

static int fixture_retrieve_miss(const char *query, char *out, u32 cap)
{
    (void)query;
    g_retrieve_calls++;
    if (out && cap)
        out[0] = 0;
    return BD11_ABSTAIN;
}

static int load_fixtures(void)
{
    int rc = BD11_OK;
    rc = gv3_bd_mind_ingest("genesis", "architecture", "kernel32", "fixture", 90);
    if (rc != BD11_OK)
        return rc;
    rc = gv3_bd_mind_ingest("genesis", "engine", "mind", "fixture", 90);
    if (rc != BD11_OK)
        return rc;
    rc = gv3_bd_mind_ingest("mind", "owns", "session", "fixture", 80);
    if (rc != BD11_OK)
        return rc;
    rc = gv3_bd_mind_ingest("digest", "produces", "facts", "fixture", 80);
    if (rc != BD11_OK)
        return rc;
    rc = gv3_bd_mind_ingest("facts", "support", "reason", "fixture", 80);
    if (rc != BD11_OK)
        return rc;
    rc = gv3_bd_mind_ingest_rule("pipeline", "order", "retrieve-reason-compose-answer-verify");
    return rc;
}

void bd11_mind_entry(void)
{
    char *ans = g_ans;
    char *ret = g_ret;
    char *dep = g_dep;
    Bd11Trace *tr = &g_tr;
    Bd11Conclusion *conc = &g_conc;
    int rc;
    u32 n;

    g_logn = 0;
    g_fail = 0;
    g_pass = 0;
    g_log[0] = 0;
    h_cat("BD11_MIND_HARNESS");
    h_nl();

    check(gv3_bd_mind_init() == BD11_OK, "init");
    check(gv3_bd_mind_unbind() == BD11_OK, "unbind");
    check(gv3_bd_mind_wired() == 0, "mind_wired_0");
    check(gv3_bd_mind_ollama_used() == 0, "ollama_unused");
    check(gv3_bd_mind_cloud_used() == 0, "cloud_unused");
    check(gv3_bd_mind_nfact() == 0, "empty_store");

    ans[0] = 'Z';
    ans[1] = 0;
    rc = gv3_bd_mind_ask("what is the architecture of genesis", ans, BD11_ANS);
    check(rc == BD11_ABSTAIN || rc == BD11_MISSING, "missing_knowledge_abstains");
    check(ans[0] == 0, "missing_knowledge_answer_cleared");

    rc = gv3_bd_mind_run("what is the architecture of genesis", tr);
    check(rc != BD11_OK && tr->accepted == 0 && tr->answer[0] == 0,
          "missing_knowledge_run_rejected");

    check(load_fixtures() == BD11_OK, "load_fixtures");
    check(gv3_bd_mind_nfact() >= 5, "fixture_count");

    ret[0] = 0;
    rc = gv3_bd_mind_retrieve("what is the architecture of genesis", ret, BD11_TRACE);
    check(rc == BD11_OK && h_contains(ret, "kernel32"), "retrieve_known");

    ret[0] = 0;
    rc = gv3_bd_mind_retrieve("what is the color of pluto", ret, BD11_TRACE);
    check(rc != BD11_OK && ret[0] == 0, "retrieve_unknown_abstains");

    ans[0] = 0;
    rc = gv3_bd_mind_ask("what is the architecture of genesis", ans, BD11_ANS);
    check(rc == BD11_OK && h_ieq(ans, "kernel32"), "ask_known_verified");

    rc = gv3_bd_mind_run("what is the architecture of genesis", tr);
    check(rc == BD11_OK && tr->accepted == 1 && tr->verify_rc == BD11_OK,
          "pipeline_verified_accept");
    check(tr->retrieve_rc == BD11_OK && tr->reason_rc == BD11_OK &&
              tr->compose_rc == BD11_OK && h_ieq(tr->answer, "kernel32"),
          "pipeline_stage_order");

    ans[0] = 'Q';
    ans[1] = 0;
    rc = gv3_bd_mind_ask("what is the color of pluto", ans, BD11_ANS);
    check(rc != BD11_OK && ans[0] == 0, "ask_unknown_abstains");

    check(gv3_bd_mind_verify("what is the architecture of genesis", "kernel32") == BD11_OK,
          "verify_correct");
    check(gv3_bd_mind_verify("what is the architecture of genesis", "linux") != BD11_OK,
          "verify_wrong_rejected");
    check(gv3_bd_mind_verify("what is the architecture of genesis", "") != BD11_OK,
          "verify_empty_rejected");

    /* Unverified composed text must not become an accepted ask result. */
    rc = gv3_bd_mind_retrieve("what is the architecture of genesis", ret, BD11_TRACE);
    rc = gv3_bd_mind_reason("what is the architecture of genesis", ret, conc);
    check(rc == BD11_OK, "reason_known");
    rc = gv3_bd_mind_compose("what is the architecture of genesis", conc, ans, BD11_ANS);
    check(rc == BD11_OK && h_ieq(ans, "kernel32"), "compose_known");
    ans[0] = 'n';
    ans[1] = 'o';
    ans[2] = 0;
    check(gv3_bd_mind_verify("what is the architecture of genesis", ans) != BD11_OK,
          "tampered_compose_unverified");

    check(gv3_bd_mind_ingest("genesis", "architecture", "win32", "conflict", 10) == BD11_OK,
          "ingest_conflict");
    ans[0] = 'Z';
    rc = gv3_bd_mind_ask("what is the architecture of genesis", ans, BD11_ANS);
    check(rc != BD11_OK && ans[0] == 0, "conflict_abstains");

    check(gv3_bd_mind_reset() == BD11_OK, "reset_after_conflict");
    check(load_fixtures() == BD11_OK, "reload_fixtures");

    ans[0] = 0;
    rc = gv3_bd_mind_ask("what support does digest have", ans, BD11_ANS);
    check(rc == BD11_OK && h_ieq(ans, "reason") &&
              gv3_bd_mind_verify("what support does digest have", ans) == BD11_OK,
          "chain_verified");

    ans[0] = 0;
    rc = gv3_bd_mind_ask("what is the order of pipeline", ans, BD11_ANS);
    check(rc == BD11_OK && h_contains(ans, "retrieve-reason-compose-answer-verify"),
          "rule_verified");

    check(gv3_bd_mind_ask(0, ans, BD11_ANS) == BD11_INVALID, "null_query_invalid");
    check(gv3_bd_mind_ask("what is the architecture of genesis", 0, 8) == BD11_INVALID,
          "null_answer_invalid");
    check(gv3_bd_mind_ingest("", "r", "o", "s", 1) == BD11_INVALID, "empty_ingest_invalid");

    /* Bound retriever abstain must not fall back to fixture knowledge. */
    g_retrieve_calls = 0;
    check(gv3_bd_mind_bind_retrieve(fixture_retrieve_miss) == BD11_OK, "bind_retrieve_miss");
    ans[0] = 'Z';
    rc = gv3_bd_mind_ask("what is the architecture of genesis", ans, BD11_ANS);
    check(g_retrieve_calls == 1, "bound_retrieve_called");
    check(rc != BD11_OK && ans[0] == 0, "bound_retrieve_miss_no_fallback");
    check(gv3_bd_mind_unbind() == BD11_OK, "unbind_after_miss");

    g_retrieve_calls = 0;
    check(gv3_bd_mind_bind_retrieve(fixture_retrieve_hit) == BD11_OK, "bind_retrieve_hit");
    ret[0] = 0;
    rc = gv3_bd_mind_retrieve("what is the architecture of genesis", ret, BD11_TRACE);
    check(g_retrieve_calls == 1 && rc == BD11_OK && h_eq(ret, "x"),
          "bound_retrieve_used");
    /* Bound retrieve text "x" cannot independently verify kernel32. */
    ans[0] = 'Z';
    rc = gv3_bd_mind_ask("what is the architecture of genesis", ans, BD11_ANS);
    check(rc != BD11_OK && ans[0] == 0, "bound_unverified_not_accepted");
    check(gv3_bd_mind_unbind() == BD11_OK, "unbind_after_hit");

    ans[0] = 0;
    rc = gv3_bd_mind_ask("what is the architecture of genesis", ans, BD11_ANS);
    check(rc == BD11_OK && h_ieq(ans, "kernel32"), "fixture_restored_after_unbind");

    n = gv3_bd_mind_dep_report(dep, (u32)sizeof g_dep);
    check(n > 0, "dep_report");
    check(h_contains(dep, "BD01=NOT_WIRED"), "bd01_not_wired");
    check(h_contains(dep, "BD02=NOT_WIRED"), "bd02_not_wired");
    check(h_contains(dep, "BD03=NOT_WIRED"), "bd03_not_wired");
    check(h_contains(dep, "BD04=NOT_WIRED"), "bd04_not_wired");
    check(h_contains(dep, "BD05=NOT_WIRED"), "bd05_not_wired");
    check(h_contains(dep, "BD06=NOT_WIRED"), "bd06_not_wired");
    check(h_contains(dep, "BD07=NOT_WIRED"), "bd07_not_wired");
    check(h_contains(dep, "BD08=NOT_WIRED"), "bd08_not_wired");
    check(h_contains(dep, "BD09=NOT_WIRED"), "bd09_not_wired");
    check(h_contains(dep, "BD10=NOT_WIRED"), "bd10_not_wired");
    check(h_contains(dep, "MIND_WIRED=0"), "dep_mind_wired_0");
    check(h_contains(dep, "DIGEST_API_READ=1"), "digest_api_read");
    check(h_contains(dep, "KNOWLEDGE_API_READ=1"), "knowledge_api_read");

    /* Isolated acquisition / restart / unseen sequence. Teachers optional
       during acquisition and unavailable during subsequent inference. */
    check(gv3_bd_mind_reset() == BD11_OK, "reset_before_acquire");
    check(gv3_bd_mind_teachers_available() == 0, "teachers_default_unavailable");
    check(gv3_bd_mind_acquire_begin() == BD11_OK, "acquire_begin");
    g_teacher_calls = 0;
    check(gv3_bd_mind_bind_teacher(fixture_teacher) == BD11_OK, "bind_teacher");
    check(gv3_bd_mind_teachers_available() == 1, "teacher_available_during_acquire");
    check(gv3_bd_mind_acquire_from_teacher("teach kelvin unit") == BD11_OK,
          "acquire_from_teacher");
    check(g_teacher_calls == 1 && gv3_bd_mind_teacher_calls() == 1, "teacher_called_on_acquire");
    check(gv3_bd_mind_ingest("digest", "produces", "facts", "acquired", 80) == BD11_OK,
          "acquire_local_fact");
    check(gv3_bd_mind_acquire_end() == BD11_OK, "acquire_end");
    check(gv3_bd_mind_teachers_available() == 0, "teachers_disabled_after_acquire");
    CreateDirectoryA("E:\\rawrxd_build_tmp\\bigdaddyg2", 0);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd11", 0);
    check(gv3_bd_mind_save("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd11\\acquired.store") == BD11_OK,
          "save_acquired");
    check(gv3_bd_mind_restart("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd11\\acquired.store") == BD11_OK,
          "restart_from_store");
    check(gv3_bd_mind_teachers_available() == 0, "teachers_unavailable_after_restart");
    check(gv3_bd_mind_ollama_used() == 0, "ollama_still_unused_after_restart");
    check(gv3_bd_mind_cloud_used() == 0, "cloud_still_unused_after_restart");
    ans[0] = 0;
    rc = gv3_bd_mind_ask("what is the unit of kelvin", ans, BD11_ANS);
    check(rc == BD11_OK && h_ieq(ans, "absolute") &&
              gv3_bd_mind_verify("what is the unit of kelvin", ans) == BD11_OK,
          "restart_solves_acquired");
    ans[0] = 'Z';
    rc = gv3_bd_mind_ask("what is the color of pluto", ans, BD11_ANS);
    check(rc != BD11_OK && ans[0] == 0, "unseen_abstains_without_teacher");
    g_teacher_calls = 0;
    check(gv3_bd_mind_bind_teacher(fixture_teacher) == BD11_OK, "rebind_teacher_after_restart");
    ans[0] = 'Z';
    rc = gv3_bd_mind_ask("what is the boiling point of kelvin", ans, BD11_ANS);
    check(g_teacher_calls == 0, "inference_does_not_call_teacher");
    check(gv3_bd_mind_teacher_calls_during_inference() == 0, "teacher_infer_calls_zero");
    check(rc != BD11_OK && ans[0] == 0, "unseen_no_teacher_fallback");
    check(gv3_bd_mind_acquire_from_teacher("teach kelvin unit") != BD11_OK,
          "teacher_blocked_during_inference");
    check(gv3_bd_mind_teachers_disable() == BD11_OK, "teachers_disable");
    check(gv3_bd_mind_ollama_used() == 0, "ollama_never_used");
    check(gv3_bd_mind_save("C:\\Windows\\Temp\\bd11.store") != BD11_OK, "save_rejects_foreign_path");

    h_cat("TEACHER_INDEPENDENCE=NOT_VERIFIED");
    h_nl();
    h_cat("TEACHER_INDEPENDENCE_BLOCKER=Mind product path unwired; acquisition/restart/unseen with all teachers unavailable not independently verified on genesis.exe");
    h_nl();
    h_cat("OLLAMA_USED=0");
    h_nl();
    h_cat("PASS_COUNT=");
    h_u32(g_pass);
    h_nl();
    h_cat("FAIL_COUNT=");
    h_u32(g_fail);
    h_nl();
    h_cat("MIND_WIRED=0");
    h_nl();
    h_cat("PROMOTE=0 CERTIFIED=0 RELEASE=HELD");
    h_nl();
    h_cat("NOT_CLAIMED=BD-A05,BD-A12,Mind_wiring,CMake_wiring,intelligence_improvement");
    h_nl();
    h_cat(g_fail ? "HARNESS=FAIL" : "HARNESS=PASS");
    h_nl();

    CreateDirectoryA("E:\\rawrxd_build_tmp\\bigdaddyg2", 0);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd11", 0);
    write_file("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd11\\harness_out.txt", g_log, g_logn);
    write_file("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd11\\dep_report.txt", dep, h_len(dep));
    ExitProcess(g_fail ? 1u : 0u);
}
