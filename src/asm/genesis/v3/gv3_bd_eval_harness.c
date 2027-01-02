/* Independent BD12 held-out harness. Kernel32 only, no CRT.
   Evaluates retrieval, reasoning, retention, and transfer separately.
   Does not read official frontier datasets. Does not rescore GSM8K/MATH/
   HumanEval/IFEval/MMLU. Does not modify frozen candidate 500719C1.
   BD-A01..BD-A12 stay NOT_RUN unless the corresponding implementation is
   independently executed by this harness. BD-A12 remains NOT_RUN.
*/
#include "gv3_bd_eval.h"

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

static const char *BD12_DIR = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12";
static const char *GEN = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\bin\\genesis_candidate_500719C1.exe";
static const char *HEAD = "80226b7fdbdbe1c4a868308617a2c31d29a22e40";

static char g_log[262144];
static u32 g_logn;
static char g_out[262144];
static char g_receipt[32768];
static u32 g_receiptn;
static u32 g_fail;
static u32 g_pass;
static u32 g_notrun;
static u32 g_ret_pass, g_ret_fail;
static u32 g_rea_pass, g_rea_fail;
static u32 g_keep_pass, g_keep_fail;
static u32 g_xfr_pass, g_xfr_fail;
static u64 g_ingested;
static u64 g_retained;

static void h_cat(char *d, u32 cap, u32 *n, const char *s)
{
    while (s && *s && *n + 1 < cap) {
        d[(*n)++] = *s++;
    }
    if (d && cap)
        d[*n] = 0;
}

static void h_u64(char *d, u32 cap, u32 *n, u64 v)
{
    char t[24];
    u32 i = 23;
    t[23] = 0;
    do {
        t[--i] = (char)('0' + (v % 10ull));
        v /= 10ull;
    } while (v && i);
    h_cat(d, cap, n, t + i);
}

static void log_s(const char *s)
{
    h_cat(g_log, sizeof g_log, &g_logn, s);
}

static void rec_s(const char *s)
{
    h_cat(g_receipt, sizeof g_receipt, &g_receiptn, s);
}

static int h_write(const char *path, const void *data, u32 n)
{
    HANDLE h;
    DWORD w = 0;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!WriteFile(h, data, n, &w, 0) || w != n) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int h_read(const char *path, char *out, u32 cap, u32 *n)
{
    HANDLE h;
    DWORD got = 0, sz;
    if (n)
        *n = 0;
    if (!out || cap < 2)
        return 0;
    out[0] = 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    sz = GetFileSize(h, 0);
    if (sz == INVALID_FILE_SIZE || sz + 1 > cap) {
        CloseHandle(h);
        return 0;
    }
    if (!ReadFile(h, out, sz, &got, 0)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    out[got] = 0;
    if (n)
        *n = got;
    return 1;
}

static int h_exists(const char *path)
{
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES;
}

static void h_mkdir(const char *path)
{
    CreateDirectoryA(path, 0);
}

static void h_join(char *out, u32 cap, const char *a, const char *b)
{
    u32 n = 0;
    out[0] = 0;
    h_cat(out, cap, &n, a);
    h_cat(out, cap, &n, "\\");
    h_cat(out, cap, &n, b);
}

static void wipe_dir(const char *dir)
{
    WIN32_FIND_DATAA fd;
    HANDLE f;
    char pat[320], path[320];
    u32 n;
    n = 0;
    pat[0] = 0;
    h_cat(pat, sizeof pat, &n, dir);
    h_cat(pat, sizeof pat, &n, "\\*");
    f = FindFirstFileA(pat, &fd);
    if (f == INVALID_HANDLE_VALUE)
        return;
    do {
        if (fd.cFileName[0] == '.' && (fd.cFileName[1] == 0 || (fd.cFileName[1] == '.' && fd.cFileName[2] == 0)))
            continue;
        h_join(path, sizeof path, dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            wipe_dir(path);
        else
            DeleteFileA(path);
    } while (FindNextFileA(f, &fd));
    FindClose(f);
    RemoveDirectoryA(dir);
}

static int run_capture(const char *cmdline, char *out, u32 cap)
{
    SECURITY_ATTRIBUTES sa;
    HANDLE rd = 0, wr = 0;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char cmd[1024];
    u32 n = 0, gotn = 0;
    DWORD got = 0, wait, code = 1;
    if (!cmdline || !out || cap < 2)
        return 0;
    out[0] = 0;
    cmd[0] = 0;
    h_cat(cmd, sizeof cmd, &n, cmdline);
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    sa.bInheritHandle = 1;
    if (!CreatePipe(&rd, &wr, &sa, 0))
        return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    if (!CreateProcessA(0, cmd, 0, 0, 1, CREATE_NO_WINDOW, 0, 0, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return 0;
    }
    CloseHandle(wr);
    for (;;) {
        if (gotn + 1 >= cap)
            break;
        if (!ReadFile(rd, out + gotn, cap - 1 - gotn, &got, 0) || !got)
            break;
        gotn += got;
        out[gotn] = 0;
    }
    CloseHandle(rd);
    wait = WaitForSingleObject(pi.hProcess, 20000);
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 9);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 0;
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    (void)code;
    return 1;
}

static int mind_cmd(const char *root, const char *req, char *out, u32 cap)
{
    char cmd[1024];
    u32 n = 0;
    cmd[0] = 0;
    h_cat(cmd, sizeof cmd, &n, "\"");
    h_cat(cmd, sizeof cmd, &n, GEN);
    h_cat(cmd, sizeof cmd, &n, "\" --mind \"");
    h_cat(cmd, sizeof cmd, &n, root);
    h_cat(cmd, sizeof cmd, &n, "\" \"");
    h_cat(cmd, sizeof cmd, &n, req);
    h_cat(cmd, sizeof cmd, &n, "\"");
    return run_capture(cmd, out, cap);
}

static int eval_cmd(const char *expr, char *out, u32 cap)
{
    char cmd[512];
    u32 n = 0;
    cmd[0] = 0;
    h_cat(cmd, sizeof cmd, &n, "\"");
    h_cat(cmd, sizeof cmd, &n, GEN);
    h_cat(cmd, sizeof cmd, &n, "\" --eval ");
    h_cat(cmd, sizeof cmd, &n, expr);
    return run_capture(cmd, out, cap);
}

static void save_raw(const char *name, const char *text)
{
    char path[320];
    h_join(path, sizeof path, "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\logs", name);
    h_write(path, text, gv3_bd_eval_len(text));
}

static void mark(const char *id, const char *dim, int ran, int ok, const char *detail)
{
    log_s(id);
    log_s(" ");
    if (!ran) {
        log_s("NOT_RUN ");
        g_notrun++;
    } else if (ok) {
        log_s("PASS ");
        g_pass++;
        if (gv3_bd_eval_eq(dim, "RETRIEVAL"))
            g_ret_pass++;
        else if (gv3_bd_eval_eq(dim, "REASONING"))
            g_rea_pass++;
        else if (gv3_bd_eval_eq(dim, "RETENTION"))
            g_keep_pass++;
        else if (gv3_bd_eval_eq(dim, "TRANSFER"))
            g_xfr_pass++;
    } else {
        log_s("FAIL ");
        g_fail++;
        if (gv3_bd_eval_eq(dim, "RETRIEVAL"))
            g_ret_fail++;
        else if (gv3_bd_eval_eq(dim, "REASONING"))
            g_rea_fail++;
        else if (gv3_bd_eval_eq(dim, "RETENTION"))
            g_keep_fail++;
        else if (gv3_bd_eval_eq(dim, "TRANSFER"))
            g_xfr_fail++;
    }
    log_s(dim);
    log_s(" ");
    log_s(detail);
    log_s("\r\n");
}

static int write_fixture(const char *name, const char *body)
{
    char path[320];
    h_join(path, sizeof path, "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\fixtures", name);
    return h_write(path, body, gv3_bd_eval_len(body));
}

static void rec_test(const char *id, int ran, int ok)
{
    rec_s(id);
    rec_s("=");
    if (!ran)
        rec_s("NOT_RUN");
    else
        rec_s(ok ? "PASS" : "FAIL");
    rec_s("\r\n");
}

static int harness_run(void)
{
    char mind[320], req[512], path[320];
    static char body[4096];
    u32 nread = 0;
    int ran, ok;
    u64 facts = 0;

    g_logn = 0;
    g_log[0] = 0;
    g_receiptn = 0;
    g_receipt[0] = 0;
    g_fail = g_pass = g_notrun = 0;
    g_ret_pass = g_ret_fail = 0;
    g_rea_pass = g_rea_fail = 0;
    g_keep_pass = g_keep_fail = 0;
    g_xfr_pass = g_xfr_fail = 0;
    g_ingested = 0;
    g_retained = 0;

    h_mkdir(BD12_DIR);
    h_mkdir("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\logs");
    h_mkdir("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\fixtures");
    h_mkdir("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\bin");

    log_s("BD12 INDEPENDENT HELD-OUT HARNESS\r\n");
    log_s("HEAD=");
    log_s(HEAD);
    log_s("\r\nCANDIDATE=");
    log_s(GEN);
    log_s("\r\nOFFICIAL_DATASETS_READ=0\r\nOFFICIAL_SCORES_MODIFIED=0\r\nINDEXING_IS_NOT_LEARNING=1\r\n");

    if (!h_exists(GEN)) {
        log_s("BLOCKER candidate copy missing\r\n");
        h_write("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\logs\\harness.log", g_log, g_logn);
        return 1;
    }

    write_fixture("bd12_qorvex.txt",
                  "The qorvex lumen setpoint is 41.\r\n"
                  "The qorvex lumen bay is 7.\r\n"
                  "bd12dbl(n)=n+n\r\n");
    write_fixture("bd12_nembly_a.txt", "The nembly hopper count is 12.\r\n");
    write_fixture("bd12_nembly_b.txt", "The nembly hopper extra is 5.\r\n");
    write_fixture("bd12_holdout_never.txt", "The zylophane drydock clerk is never ingested.\r\n");

    /* ----- RETRIEVAL ----- */
    h_join(mind, sizeof mind, BD12_DIR, "mind_ret");
    wipe_dir(mind);
    h_mkdir(mind);

    ran = mind_cmd(mind, "ask what is the qorvex lumen setpoint", g_out, sizeof g_out);
    save_raw("ret_before.txt", g_out);
    ok = ran && gv3_bd_eval_decision_abstain(g_out) && !gv3_bd_eval_exact_answer(g_out, "41");
    mark("BD12-RET-00", "RETRIEVAL", ran, ok, "unknown question abstains before ingest");

    h_join(path, sizeof path, "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\fixtures", "bd12_qorvex.txt");
    nread = 0;
    h_read(path, body, sizeof body, &nread);
    g_ingested += nread;
    req[0] = 0;
    {
        u32 n = 0;
        h_cat(req, sizeof req, &n, "digest ");
        h_cat(req, sizeof req, &n, path);
    }
    ran = mind_cmd(mind, req, g_out, sizeof g_out);
    save_raw("ret_digest.txt", g_out);
    ok = ran && gv3_bd_eval_decision_accept(g_out) && gv3_bd_eval_contains(g_out, "DOCUMENT_DIGESTION=EXTRACTED");
    mark("BD12-RET-01", "RETRIEVAL", ran, ok, "held-out document digested");

    ran = mind_cmd(mind, "intel-retrieve setpoint", g_out, sizeof g_out);
    save_raw("ret_unseen_setpoint.txt", g_out);
    ok = ran && gv3_bd_eval_decision_accept(g_out) && gv3_bd_eval_contains(g_out, "fact setpoint 41");
    mark("BD12-RET-02", "RETRIEVAL", ran, ok, "unseen query setpoint retrieves retained fact 41");

    ran = mind_cmd(mind, "intel-retrieve qorvex", g_out, sizeof g_out);
    save_raw("ret_unseen_entity.txt", g_out);
    ok = ran && gv3_bd_eval_decision_accept(g_out) && gv3_bd_eval_contains_i(g_out, "qorvex");
    mark("BD12-RET-03", "RETRIEVAL", ran, ok, "unseen entity query qorvex retrieves relevant retained content");

    ran = mind_cmd(mind, "intel-retrieve zylophane", g_out, sizeof g_out);
    save_raw("ret_negative.txt", g_out);
    ok = ran && gv3_bd_eval_decision_abstain(g_out);
    mark("BD12-RET-04", "RETRIEVAL", ran, ok, "unrelated query zylophane abstains");

    ran = mind_cmd(mind, "ask what is the qorvex lumen setpoint", g_out, sizeof g_out);
    save_raw("ret_ask_setpoint.txt", g_out);
    ok = ran && gv3_bd_eval_decision_accept(g_out) && gv3_bd_eval_exact_answer(g_out, "41");
    mark("BD12-RET-05", "RETRIEVAL", ran, ok, "held-out factual question answers 41 after digest");

    /* ----- REASONING ----- */
    ran = eval_cmd("23+48", g_out, sizeof g_out);
    save_raw("rea_eval.txt", g_out);
    ok = ran && gv3_bd_eval_contains(g_out, "RESULT=71");
    mark("BD12-REA-01", "REASONING", ran, ok, "independent arithmetic 23+48 equals 71");

    h_join(mind, sizeof mind, BD12_DIR, "mind_rea");
    wipe_dir(mind);
    h_mkdir(mind);
    ran = mind_cmd(mind, "math 19*3", g_out, sizeof g_out);
    save_raw("rea_math.txt", g_out);
    ok = ran && gv3_bd_eval_decision_accept(g_out) &&
         (gv3_bd_eval_exact_answer(g_out, "57") || gv3_bd_eval_contains(g_out, "value 57"));
    mark("BD12-REA-02", "REASONING", ran, ok, "math 19*3 equals 57");

    h_join(path, sizeof path, "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\fixtures", "bd12_nembly_a.txt");
    req[0] = 0;
    {
        u32 n = 0;
        h_cat(req, sizeof req, &n, "digest ");
        h_cat(req, sizeof req, &n, path);
    }
    mind_cmd(mind, req, g_out, sizeof g_out);
    save_raw("rea_digest_a.txt", g_out);
    h_read(path, body, sizeof body, &nread);
    g_ingested += nread;
    h_join(path, sizeof path, "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\fixtures", "bd12_nembly_b.txt");
    req[0] = 0;
    {
        u32 n = 0;
        h_cat(req, sizeof req, &n, "digest ");
        h_cat(req, sizeof req, &n, path);
    }
    mind_cmd(mind, req, g_out, sizeof g_out);
    save_raw("rea_digest_b.txt", g_out);
    h_read(path, body, sizeof body, &nread);
    g_ingested += nread;

    ran = mind_cmd(mind, "ask what is the nembly hopper count plus extra", g_out, sizeof g_out);
    save_raw("rea_compose.txt", g_out);
    ok = ran && gv3_bd_eval_decision_accept(g_out) && gv3_bd_eval_exact_answer(g_out, "17");
    mark("BD12-REA-03", "REASONING", ran, ok, "compose 12 plus 5 from two held-out documents equals 17");

    ran = mind_cmd(mind, "ask who operates the zylophane drydock bd12holdout99", g_out, sizeof g_out);
    save_raw("rea_unknown.txt", g_out);
    ok = ran && gv3_bd_eval_decision_abstain(g_out) && !gv3_bd_eval_contains_i(g_out, "nembly");
    mark("BD12-REA-04", "REASONING", ran, ok, "unknown factual question abstains without leaking fixture answers");

    /* ----- RETENTION ----- */
    h_join(mind, sizeof mind, BD12_DIR, "mind_keep");
    wipe_dir(mind);
    h_mkdir(mind);
    h_join(path, sizeof path, "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\fixtures", "bd12_qorvex.txt");
    req[0] = 0;
    {
        u32 n = 0;
        h_cat(req, sizeof req, &n, "digest ");
        h_cat(req, sizeof req, &n, path);
    }
    ran = mind_cmd(mind, req, g_out, sizeof g_out);
    save_raw("keep_digest.txt", g_out);
    ran = ran && mind_cmd(mind, "ask what is the qorvex lumen bay", g_out, sizeof g_out);
    save_raw("keep_before_restart.txt", g_out);
    ok = ran && gv3_bd_eval_exact_answer(g_out, "7");
    mark("BD12-KEEP-01", "RETENTION", ran, ok, "pre-restart answer bay 7");

    /* Each --mind invocation is a new process; persisted mind root is the restart. */
    ran = mind_cmd(mind, "intel-retrieve bay", g_out, sizeof g_out);
    save_raw("keep_after_restart_retrieve.txt", g_out);
    ok = ran && gv3_bd_eval_contains(g_out, "fact bay 7");
    mark("BD12-KEEP-02", "RETENTION", ran, ok, "retrieve bay 7 after process restart");

    ran = mind_cmd(mind, "ask what is the qorvex lumen bay", g_out, sizeof g_out);
    save_raw("keep_after_restart_ask.txt", g_out);
    ok = ran && gv3_bd_eval_decision_accept(g_out) && gv3_bd_eval_exact_answer(g_out, "7");
    mark("BD12-KEEP-03", "RETENTION", ran, ok, "answer bay 7 after process restart");

    ran = mind_cmd(mind, "account", g_out, sizeof g_out);
    save_raw("keep_account.txt", g_out);
    facts = 0;
    gv3_bd_eval_u64_line(g_out, "RETAINED_BYTES=", &g_retained);
    gv3_bd_eval_u64_line(g_out, "RETAINED_FACTS=", &facts);
    ok = ran && g_retained > 0 && facts > 0;
    mark("BD12-KEEP-04", "RETENTION", ran, ok, "retained bytes and facts measured after restart");

    /* ----- TRANSFER ----- */
    h_join(mind, sizeof mind, BD12_DIR, "mind_xfr");
    wipe_dir(mind);
    h_mkdir(mind);
    h_join(path, sizeof path, "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\fixtures", "bd12_qorvex.txt");
    req[0] = 0;
    {
        u32 n = 0;
        h_cat(req, sizeof req, &n, "digest ");
        h_cat(req, sizeof req, &n, path);
    }
    mind_cmd(mind, req, g_out, sizeof g_out);
    save_raw("xfr_digest.txt", g_out);

    ran = mind_cmd(mind, "generalize bd12dbl 17", g_out, sizeof g_out);
    save_raw("xfr_generalize_17.txt", g_out);
    ok = ran && gv3_bd_eval_decision_accept(g_out) && gv3_bd_eval_exact_answer(g_out, "34");
    mark("BD12-XFR-01", "TRANSFER", ran, ok, "retained bd12dbl applied to unseen input 17 equals 34");

    ran = mind_cmd(mind, "run bd12dbl 23", g_out, sizeof g_out);
    save_raw("xfr_run_23.txt", g_out);
    ok = ran && gv3_bd_eval_decision_accept(g_out) && gv3_bd_eval_exact_answer(g_out, "46");
    mark("BD12-XFR-02", "TRANSFER", ran, ok, "retained bd12dbl applied to unseen input 23 equals 46");

    ran = mind_cmd(mind, "generalize bd12dbl 17", g_out, sizeof g_out);
    save_raw("xfr_generalize_restart.txt", g_out);
    ok = ran && gv3_bd_eval_exact_answer(g_out, "34");
    mark("BD12-XFR-03", "TRANSFER", ran, ok, "transfer still holds after process restart");

    /* ----- BD-A presence scan: do not execute sibling packages here ----- */
    rec_s("TASK_ID=BD12\r\n");
    rec_s("OWNER=BD12 Independent evaluation\r\n");
    rec_s("ROLE=BACKGROUND_WORKER\r\n");
    rec_s("REPO=F:\\rawrxd\r\n");
    rec_s("BRANCH=codex/genesis-native-push\r\n");
    rec_s("HEAD=");
    rec_s(HEAD);
    rec_s("\r\nMOTD_ACK=1\r\n");
    rec_s("COMMIT=0\r\nPUSH=0\r\nPROMOTE=0\r\nCERTIFIED=0\r\nRELEASE=HELD\r\nTIP_CLIMB=HOLD\r\n");
    rec_s("OFFICIAL_DATASETS_READ=0\r\nOFFICIAL_SCORES_MODIFIED=0\r\nOFFICIAL_DATASETS_RESCORED=0\r\n");
    rec_s("INDEXING_IS_NOT_LEARNING=1\r\nLEARNING_CLAIMED=0\r\n");
    rec_s("CANDIDATE_SHA256_PREFIX=500719C1\r\n");
    rec_s("CANDIDATE_COPY=");
    rec_s(GEN);
    rec_s("\r\n");
    rec_s("SOURCE_FILES_MODIFIED=BD12_EXCLUSIVE_ONLY\r\n");
    rec_s("MIND_WIRED=0\r\nCMAKE_WIRED=0\r\n");
    rec_test("BD12-RET-00", 1, gv3_bd_eval_contains(g_log, "BD12-RET-00 PASS"));
    rec_test("BD12-RET-01", 1, gv3_bd_eval_contains(g_log, "BD12-RET-01 PASS"));
    rec_test("BD12-RET-02", 1, gv3_bd_eval_contains(g_log, "BD12-RET-02 PASS"));
    rec_test("BD12-RET-03", 1, gv3_bd_eval_contains(g_log, "BD12-RET-03 PASS"));
    rec_test("BD12-RET-04", 1, gv3_bd_eval_contains(g_log, "BD12-RET-04 PASS"));
    rec_test("BD12-RET-05", 1, gv3_bd_eval_contains(g_log, "BD12-RET-05 PASS"));
    rec_test("BD12-REA-01", 1, gv3_bd_eval_contains(g_log, "BD12-REA-01 PASS"));
    rec_test("BD12-REA-02", 1, gv3_bd_eval_contains(g_log, "BD12-REA-02 PASS"));
    rec_test("BD12-REA-03", 1, gv3_bd_eval_contains(g_log, "BD12-REA-03 PASS"));
    rec_test("BD12-REA-04", 1, gv3_bd_eval_contains(g_log, "BD12-REA-04 PASS"));
    rec_test("BD12-KEEP-01", 1, gv3_bd_eval_contains(g_log, "BD12-KEEP-01 PASS"));
    rec_test("BD12-KEEP-02", 1, gv3_bd_eval_contains(g_log, "BD12-KEEP-02 PASS"));
    rec_test("BD12-KEEP-03", 1, gv3_bd_eval_contains(g_log, "BD12-KEEP-03 PASS"));
    rec_test("BD12-KEEP-04", 1, gv3_bd_eval_contains(g_log, "BD12-KEEP-04 PASS"));
    rec_test("BD12-XFR-01", 1, gv3_bd_eval_contains(g_log, "BD12-XFR-01 PASS"));
    rec_test("BD12-XFR-02", 1, gv3_bd_eval_contains(g_log, "BD12-XFR-02 PASS"));
    rec_test("BD12-XFR-03", 1, gv3_bd_eval_contains(g_log, "BD12-XFR-03 PASS"));

    rec_s("RETRIEVAL_PASS=");
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_ret_pass);
        rec_s(t);
    }
    rec_s("\r\nRETRIEVAL_FAIL=");
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_ret_fail);
        rec_s(t);
    }
    rec_s("\r\nREASONING_PASS=");
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_rea_pass);
        rec_s(t);
    }
    rec_s("\r\nREASONING_FAIL=");
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_rea_fail);
        rec_s(t);
    }
    rec_s("\r\nRETENTION_PASS=");
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_keep_pass);
        rec_s(t);
    }
    rec_s("\r\nRETENTION_FAIL=");
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_keep_fail);
        rec_s(t);
    }
    rec_s("\r\nTRANSFER_PASS=");
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_xfr_pass);
        rec_s(t);
    }
    rec_s("\r\nTRANSFER_FAIL=");
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_xfr_fail);
        rec_s(t);
    }
    rec_s("\r\nINGESTED_BYTES=");
    {
        char t[24];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_ingested);
        rec_s(t);
    }
    rec_s("\r\nRETAINED_BYTES=");
    {
        char t[24];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_retained);
        rec_s(t);
    }
    rec_s("\r\n");

    rec_s("BD-A01=NOT_RUN\r\nBD-A02=NOT_RUN\r\nBD-A03=NOT_RUN\r\nBD-A04=NOT_RUN\r\n");
    rec_s("BD-A05=NOT_RUN\r\nBD-A06=NOT_RUN\r\nBD-A07=NOT_RUN\r\nBD-A08=NOT_RUN\r\n");
    rec_s("BD-A09=NOT_RUN\r\nBD-A10=NOT_RUN\r\nBD-A11=NOT_RUN\r\nBD-A12=NOT_RUN\r\n");
    rec_s("BD-A12_REASON=official datasets were not independently rescored by parent; BD12 must not rescore official datasets\r\n");
    rec_s("SIBLING_IMPLEMENTATION_EXECUTED=0\r\n");
    rec_s("HARNESS_PASS=");
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_pass);
        rec_s(t);
    }
    rec_s("\r\nHARNESS_FAIL=");
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_u64(t, sizeof t, &n, g_fail);
        rec_s(t);
    }
    rec_s("\r\n");
    rec_s(g_fail ? "BD12_HELD_OUT=FAIL\r\n" : "BD12_HELD_OUT=PASS\r\n");
    rec_s("CERTIFICATION_CLAIM=0\r\nINTELLIGENCE_SCORE_IMPROVEMENT=NOT_RUN\r\n");

    h_write("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\logs\\harness.log", g_log, g_logn);
    h_write("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd12\\RECEIPT.txt", g_receipt, g_receiptn);
    return g_fail ? 1 : 0;
}

void mainCRTStartup(void)
{
    ExitProcess((UINT)harness_run());
}
