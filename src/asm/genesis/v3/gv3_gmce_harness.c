/* Isolated Kernel32 GMCE harness. No CRT.
   Independently executes gv3_eval, keeps a scaffolded capability incomplete,
   and fails closed on COMPLETE without evidence. */
#include "gv3_gmce.h"

static HANDLE g_out;
static HANDLE g_rep;
static u32 g_fail;
static u32 g_pass;

u64 SkillHash(const void *p, u64 n)
{
    const u8 *b = (const u8 *)p;
    u64 h = 14695981039346656037ull;
    if (!b)
        return h;
    while (n--) {
        h ^= *b++;
        h *= 1099511628211ull;
    }
    return h;
}

GvSkill *SkillLookup(GvReg *r, const char *name)
{
    (void)r;
    (void)name;
    return 0;
}

int SkillDispatch(GvReg *r, const char *name, const u64 *args, u32 argc, u64 *out)
{
    (void)r;
    (void)name;
    (void)args;
    (void)argc;
    (void)out;
    return 0;
}

int SkillRamfSave(GvReg *r, const wchar_t *path)
{
    (void)r;
    (void)path;
    return 0;
}

int SkillRamfLoad(GvReg *r, const wchar_t *path)
{
    (void)r;
    (void)path;
    return 0;
}

/* Isolated link: gv3_eval also references revise/legacy helpers.
   The harness exercises the infix evaluator only. These fail closed. */
int gs_fit(const GvDesc *d, u32 bytes, GvProg *p)
{
    (void)d;
    (void)bytes;
    (void)p;
    return 0;
}

int gs_eval(const GvProg *p, u64 x, u64 y, u64 *out)
{
    (void)p;
    (void)x;
    (void)y;
    (void)out;
    return 0;
}

int ExprParse(const char *s, GvCall *out, u32 cap)
{
    (void)s;
    (void)out;
    (void)cap;
    return 0;
}

static u32 h_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void h_write(HANDLE h, const char *s)
{
    DWORD w;
    if (!h || h == INVALID_HANDLE_VALUE || !s)
        return;
    WriteFile(h, s, h_len(s), &w, 0);
}

static void h_puts(const char *s)
{
    h_write(g_out, s);
    h_write(g_rep, s);
}

static void h_putn(i64 v)
{
    char t[24];
    u32 i = 24;
    u64 x;
    DWORD w;
    if (v < 0) {
        h_puts("-");
        x = (u64)(-v);
    } else
        x = (u64)v;
    if (!x) {
        h_puts("0");
        return;
    }
    while (x) {
        t[--i] = (char)('0' + (x % 10));
        x /= 10;
    }
    if (g_out)
        WriteFile(g_out, t + i, 24 - i, &w, 0);
    if (g_rep && g_rep != INVALID_HANDLE_VALUE)
        WriteFile(g_rep, t + i, 24 - i, &w, 0);
}

static void h_check(const char *name, int ok)
{
    h_puts(ok ? "PASS " : "FAIL ");
    h_puts(name);
    h_puts("\r\n");
    if (ok)
        g_pass++;
    else
        g_fail++;
}

static void h_put_u_into(char *d, u32 cap, u32 *n, u64 v)
{
    char tmp[24];
    u32 k = 0, i;
    if (!v)
        tmp[k++] = '0';
    while (v) {
        tmp[k++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    for (i = 0; i < k; i++) {
        if (*n + 1 >= cap)
            return;
        d[(*n)++] = tmp[k - 1 - i];
    }
    d[*n] = 0;
}

static void h_hex(const u8 *in, u32 n, char *out)
{
    static const char *h = "0123456789abcdef";
    u32 i;
    for (i = 0; i < n; i++) {
        out[i * 2] = h[(in[i] >> 4) & 15];
        out[i * 2 + 1] = h[in[i] & 15];
    }
    out[n * 2] = 0;
}

/* Independent arithmetic oracle. Does not call gv3_eval. */
static i64 h_indep_mix(i64 a, i64 b)
{
    return a * 3 + b;
}

static int h_file_exists(const wchar_t *path)
{
    DWORD attr = GetFileAttributesW(path);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static int h_write_text(const wchar_t *path, const char *s)
{
    HANDLE h;
    DWORD w = 0;
    u32 n = h_len(s);
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!WriteFile(h, s, n, &w, 0) || w != n) {
        CloseHandle(h);
        return 0;
    }
    return CloseHandle(h);
}

void gmce_entry(void)
{
    GmceCap cap;
    GmceStatus st;
    char expr[96];
    char fmt[GMCE_STATUS];
    char hex[65];
    u8 dig[32];
    u32 n = 0;
    i64 a, b, got = 0, indep;
    u32 tick;
    int rc;

    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    CreateDirectoryW(L"E:\\rawrxd_build_tmp\\gmce", 0);
    g_rep = CreateFileW(L"E:\\rawrxd_build_tmp\\gmce\\harness_out.txt",
                        GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    g_fail = 0;
    g_pass = 0;

    h_puts("GMCE_HARNESS begin\r\n");
    h_puts("MOTD_ACK=1\r\n");
    h_puts("TEACHER_ASSISTANCE=0\r\n");
    h_puts("OLLAMA_FALLBACK=0\r\n");
    h_puts("CLOUD_FALLBACK=0\r\n");

    h_check("tg01_missing_manifest_fail_closed",
            gv3_gmce_bind(L"E:\\rawrxd_build_tmp\\gmce") &&
            gv3_gmce_load_manifest(L"E:\\rawrxd_build_tmp\\gmce\\no_such.manifest") == GMCE_MISSING);

    h_check("bind", gv3_gmce_bind(L"E:\\rawrxd_build_tmp\\gmce") == 1);
    rc = gv3_gmce_load_manifest(L"E:\\rawrxd_build_tmp\\gmce\\capability.manifest");
    h_check("tg01_manifest_loaded", rc == GMCE_OK);

    rc = gv3_gmce_analyze_all();
    h_check("analyze_all", rc == GMCE_OK);

    rc = gv3_gmce_cap("gv3_eval", &cap);
    h_check("real_cap_analyzed", rc == GMCE_OK && cap.source_present == 1 &&
            cap.stub == 0 && (cap.state == GMCE_ST_IMPLEMENTED || cap.state == GMCE_ST_ANALYZED));

    rc = gv3_gmce_cap("gmce_missing_fold", &cap);
    h_check("scaffold_recognized", rc == GMCE_OK && cap.state == GMCE_ST_SCAFFOLDED && cap.stub == 1);

    h_check("tg07_stubs_remaining_nonzero", gv3_gmce_stubs_remaining() >= 1);
    h_check("tg09_no_self_score", gv3_gmce_score_claimed() == 0);
    h_check("scaffolded_is_not_complete_api", gv3_gmce_scaffolded_is_complete() == 0);

    /* Isolated harness compile of this engine plus gv3_eval is compile evidence
       for the real capability actually linked into this executable. */
    rc = gv3_gmce_set_evidence("gv3_eval", GMCE_EV_COMPILE);
    h_check("compile_evidence_real", rc == GMCE_OK);
    gv3_gmce_advance("gv3_eval");
    rc = gv3_gmce_cap("gv3_eval", &cap);
    h_check("real_compiled", rc == GMCE_OK && cap.state == GMCE_ST_COMPILED);

    /* Unseen inputs derived from process time, not a hardcoded benchmark table. */
    tick = GetTickCount();
    a = (i64)((tick % 17u) + 5u);
    b = (i64)((tick % 11u) + 2u);
    n = 0;
    expr[0] = 0;
    h_put_u_into(expr, sizeof expr, &n, (u64)a);
    if (n + 4 < sizeof expr) {
        expr[n++] = '*';
        expr[n++] = '3';
        expr[n++] = '+';
        expr[n] = 0;
    }
    h_put_u_into(expr, sizeof expr, &n, (u64)b);

    rc = gv3_eval(expr, 0, &got);
    indep = h_indep_mix(a, b);
    h_puts("EVAL_EXPR ");
    h_puts(expr);
    h_puts("\r\nOBSERVED ");
    h_putn(got);
    h_puts("\r\nINDEPENDENT ");
    h_putn(indep);
    h_puts("\r\n");
    h_check("real_capability_executed", rc == EV_OK);
    h_check("independent_match", rc == EV_OK && got == indep);

    rc = gv3_gmce_record_exec("gv3_eval", got, indep, 1);
    h_check("record_unseen_independent_exec", rc == GMCE_OK);
    gv3_gmce_advance("gv3_eval");
    rc = gv3_gmce_cap("gv3_eval", &cap);
    h_check("real_verified_only_if_independent",
            rc == GMCE_OK && cap.state == GMCE_ST_VERIFIED && got == indep);

    /* COMPLETE must still fail closed without integration evidence. */
    rc = gv3_gmce_try_complete("gv3_eval");
    h_check("complete_rejected_without_integration", rc == GMCE_INCOMPLETE);
    rc = gv3_gmce_cap("gv3_eval", &cap);
    h_check("real_not_complete", rc == GMCE_OK && cap.state == GMCE_ST_VERIFIED);

    rc = gv3_gmce_try_complete("gmce_missing_fold");
    h_check("tg06_scaffold_complete_rejected", rc == GMCE_REJECT);
    rc = gv3_gmce_cap("gmce_missing_fold", &cap);
    h_check("scaffold_remains_incomplete",
            rc == GMCE_OK && cap.state == GMCE_ST_SCAFFOLDED && cap.state != GMCE_ST_COMPLETE);

    rc = gv3_gmce_record_exec("gmce_missing_fold", 0, 0, 1);
    h_check("tg11_stub_exec_not_verified", rc == GMCE_INCOMPLETE);
    rc = gv3_gmce_cap("gmce_missing_fold", &cap);
    h_check("scaffold_still_scaffolded", rc == GMCE_OK && cap.state == GMCE_ST_SCAFFOLDED);

    /* TG02-TG05: COMPLETE rejected until compile+runtime+unseen+independent evidence. */
    rc = gv3_gmce_load_manifest(L"E:\\rawrxd_build_tmp\\gmce\\capability.manifest");
    h_check("tg02_reload_for_missing_evidence", rc == GMCE_OK);
    gv3_gmce_analyze_all();
    rc = gv3_gmce_try_complete("gv3_eval");
    h_check("tg02_complete_without_compile_rejected", rc == GMCE_UNVERIFIED);
    gv3_gmce_set_evidence("gv3_eval", GMCE_EV_COMPILE);
    gv3_gmce_advance("gv3_eval");
    rc = gv3_gmce_try_complete("gv3_eval");
    h_check("tg03_complete_without_runtime_rejected", rc == GMCE_UNVERIFIED);
    gv3_gmce_record_exec("gv3_eval", got, indep, 0);
    gv3_gmce_advance("gv3_eval");
    rc = gv3_gmce_try_complete("gv3_eval");
    h_check("tg04_complete_without_unseen_rejected", rc == GMCE_UNVERIFIED);
    gv3_gmce_set_evidence("gv3_eval", GMCE_EV_UNSEEN);
    rc = gv3_gmce_record_exec("gv3_eval", got, indep + 7, 1);
    h_check("tg05_indep_mismatch_clears_accept", rc == GMCE_REJECT);
    rc = gv3_gmce_try_complete("gv3_eval");
    h_check("tg05_complete_without_independent_rejected", rc != GMCE_OK);
    rc = gv3_gmce_load_manifest(L"E:\\rawrxd_build_tmp\\gmce\\capability.manifest");
    gv3_gmce_analyze_all();
    gv3_gmce_set_evidence("gv3_eval", GMCE_EV_COMPILE);
    gv3_gmce_record_exec("gv3_eval", got, indep, 1);
    gv3_gmce_advance("gv3_eval");
    rc = gv3_gmce_try_complete("gmce_missing_fold");
    h_check("tg02_tg05_scaffold_still_rejected", rc != GMCE_OK);

    rc = gv3_gmce_status(&st);
    h_check("status_ok", rc == GMCE_OK);
    h_check("complete_count_zero", st.complete_count == 0);
    h_check("stubs_remaining_tracked", st.stubs_remaining >= 1);
    h_check("verified_count_one", st.verified_count >= 1);
    h_check("score_claimed_zero", st.score_claimed == 0);
    h_check("SCAFFOLDED_NE_COMPLETE", st.scaffolded_ne_complete == 1);

    h_check("format", gv3_gmce_format(fmt, sizeof fmt) == 1);
    h_puts(fmt);

    /* TG10: teacher/cloud/ollama manifests fail closed. */
    h_write_text(L"E:\\rawrxd_build_tmp\\gmce\\bad_teacher.manifest",
                 "GMCE1\nteacher=on\ncap name=x kind=real source=none declared=MISSING\n");
    rc = gv3_gmce_load_manifest(L"E:\\rawrxd_build_tmp\\gmce\\bad_teacher.manifest");
    h_check("tg10_teacher_or_cloud_rejected", rc == GMCE_REJECT);

    h_write_text(L"E:\\rawrxd_build_tmp\\gmce\\bad_ollama.manifest",
                 "GMCE1\nprovider=ollama\ncap name=x kind=real source=none declared=MISSING\n");
    rc = gv3_gmce_load_manifest(L"E:\\rawrxd_build_tmp\\gmce\\bad_ollama.manifest");
    h_check("tg10_ollama_rejected", rc == GMCE_REJECT);

    h_write_text(L"E:\\rawrxd_build_tmp\\gmce\\bad_complete.manifest",
                 "GMCE1\ncap name=gmce_missing_fold kind=scaffold source=E:\\rawrxd_build_tmp\\gmce\\scaffold_missing_fold.c declared=COMPLETE stub=1\n");
    rc = gv3_gmce_load_manifest(L"E:\\rawrxd_build_tmp\\gmce\\bad_complete.manifest");
    h_check("tg06_declared_complete_scaffold_rejected", rc == GMCE_REJECT);

    h_write_text(L"E:\\rawrxd_build_tmp\\gmce\\bad_score.manifest",
                 "GMCE1\nscore=100\ncap name=gv3_eval kind=real source=F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_eval.c declared=IMPLEMENTED\n");
    rc = gv3_gmce_load_manifest(L"E:\\rawrxd_build_tmp\\gmce\\bad_score.manifest");
    h_check("tg09_self_score_rejected", rc == GMCE_REJECT);

    h_write_text(L"E:\\rawrxd_build_tmp\\gmce\\missing_src.manifest",
                 "GMCE1\ncap name=absent_fn kind=real source=E:\\rawrxd_build_tmp\\gmce\\no_such_capability.c declared=IMPLEMENTED\n");
    rc = gv3_gmce_load_manifest(L"E:\\rawrxd_build_tmp\\gmce\\missing_src.manifest");
    h_check("tg08_missing_src_manifest_loaded", rc == GMCE_OK);
    gv3_gmce_analyze_all();
    rc = gv3_gmce_cap("absent_fn", &cap);
    h_check("tg08_missing_source_not_implemented",
            rc == GMCE_OK && cap.state == GMCE_ST_MISSING && cap.source_present == 0);
    rc = gv3_gmce_try_complete("absent_fn");
    h_check("tg08_missing_complete_rejected", rc != GMCE_OK);

    /* Reload the good manifest after negative tests. */
    rc = gv3_gmce_load_manifest(L"E:\\rawrxd_build_tmp\\gmce\\capability.manifest");
    h_check("reload_good_manifest", rc == GMCE_OK);
    gv3_gmce_analyze_all();
    gv3_gmce_set_evidence("gv3_eval", GMCE_EV_COMPILE);
    gv3_gmce_record_exec("gv3_eval", got, indep, 1);
    gv3_gmce_advance("gv3_eval");
    rc = gv3_gmce_try_complete("gmce_missing_fold");
    h_check("scaffold_complete_still_rejected_after_reload", rc == GMCE_REJECT);

    /* Second unseen query, still independently checked. */
    a = a + 4;
    b = b + 3;
    n = 0;
    expr[0] = 0;
    h_put_u_into(expr, sizeof expr, &n, (u64)a);
    if (n + 4 < sizeof expr) {
        expr[n++] = '*';
        expr[n++] = '3';
        expr[n++] = '+';
        expr[n] = 0;
    }
    h_put_u_into(expr, sizeof expr, &n, (u64)b);
    got = 0;
    rc = gv3_eval(expr, 0, &got);
    indep = h_indep_mix(a, b);
    h_check("second_unseen_independent", rc == EV_OK && got == indep);

    /* Disagreement must fail closed. */
    rc = gv3_gmce_record_exec("gv3_eval", got, indep + 1, 1);
    h_check("independent_disagreement_rejected", rc == GMCE_REJECT);

    h_check("source_eval_present",
            h_file_exists(L"F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_eval.c"));
    h_check("scaffold_source_present",
            h_file_exists(L"E:\\rawrxd_build_tmp\\gmce\\scaffold_missing_fold.c"));
    h_check("gmg_read_only_present",
            h_file_exists(L"F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_gmg.c") &&
            h_file_exists(L"F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_gmg.h"));

    gv_sha("gmce", 4, dig);
    h_hex(dig, 32, hex);
    h_puts("PROBE_SHA ");
    h_puts(hex);
    h_puts("\r\n");

    h_puts("PASS_COUNT=");
    h_putn((i64)g_pass);
    h_puts(" FAIL_COUNT=");
    h_putn((i64)g_fail);
    h_puts("\r\n");
    h_puts("STUBS_REMAINING=");
    h_putn((i64)gv3_gmce_stubs_remaining());
    h_puts("\r\n");
    h_puts("SCAFFOLDED_NE_COMPLETE=1\r\n");
    h_puts("SCORE_CLAIMED=0\r\n");
    h_puts("AUTONOMOUS_COMPLETION=UNVERIFIED\r\n");
    h_puts("ISOLATED_PASS_IS_NOT_AUTONOMOUS_50K_COMPLETION=1\r\n");
    h_puts("TG12_ISOLATED_PASS_NOT_50K=1\r\n");
    h_puts(g_fail ? "GMCE_HARNESS FAIL\r\n" : "GMCE_HARNESS PASS\r\n");

    if (g_rep && g_rep != INVALID_HANDLE_VALUE)
        CloseHandle(g_rep);
    ExitProcess(g_fail ? 1u : 0u);
}
