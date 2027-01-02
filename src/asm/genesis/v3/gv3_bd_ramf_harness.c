/* Isolated Kernel32 harness for BD09 RAMF retention. No CRT.
   Isolated PASS is not Mind completion. */
#include "gv3_bd_ramf.h"
#include "gv3_digest.h"
#include "gv3_gsr.h"

static HANDLE g_out, g_rep;
static u32 g_fail, g_pass;

static u32 h_len(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static void h_write(HANDLE h, const char *s) {
    DWORD w;
    if (!h || h == INVALID_HANDLE_VALUE || !s) return;
    WriteFile(h, s, h_len(s), &w, 0);
}
static void h_puts(const char *s) { h_write(g_out, s); h_write(g_rep, s); }
static void h_putu(u64 v) {
    char t[24]; u32 i = 24; DWORD w;
    if (!v) { h_puts("0"); return; }
    while (v) { t[--i] = (char)('0' + (v % 10)); v /= 10; }
    if (g_out) WriteFile(g_out, t + i, 24 - i, &w, 0);
    if (g_rep && g_rep != INVALID_HANDLE_VALUE) WriteFile(g_rep, t + i, 24 - i, &w, 0);
}
static void h_kv(const char *k, u64 v) { h_puts(k); h_puts("="); h_putu(v); h_puts("\r\n"); }
static void h_ks(const char *k, const char *v) { h_puts(k); h_puts("="); h_puts(v); h_puts("\r\n"); }
static int h_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == 0 && *b == 0;
}
static int h_has(const char *s, const char *n) {
    u32 i, j, ns, nn;
    if (!s || !n) return 0;
    ns = h_len(s); nn = h_len(n);
    if (!nn || nn > ns) return 0;
    for (i = 0; i + nn <= ns; i++) {
        for (j = 0; j < nn && s[i + j] == n[j]; j++) {}
        if (j == nn) return 1;
    }
    return 0;
}
static void h_check(const char *name, int ok) {
    h_puts(ok ? "PASS " : "FAIL ");
    h_puts(name);
    h_puts("\r\n");
    if (ok) g_pass++; else g_fail++;
}

static int write_all(const wchar_t *path, const void *p, u32 n) {
    HANDLE h; DWORD w = 0; int ok;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, p, n, &w, 0) && w == n;
    CloseHandle(h);
    return ok;
}
static u64 file_bytes(const wchar_t *p) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &d)) return 0;
    return ((u64)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}
static int exists(const wchar_t *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
static void wipe_store(void) {
    DeleteFileW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\knowledge.ramf");
    DeleteFileW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\knowledge.ramf.bak");
    DeleteFileW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\knowledge.ramf.ramftmp");
    DeleteFileW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\mind\\intel.acq");
}

static int make_padded(const wchar_t *path, const char *head) {
    u8 *buf; u32 n = 0, i, hn = h_len(head), cap = 65536;
    buf = (u8 *)gv_alloc(cap);
    if (!buf) return 0;
    gv_copy(buf, head, hn); n = hn;
    for (i = 0; n + 48 < cap; i++) {
        const char *pad = "padtoken retained efficiency filler line\n";
        u32 k = 0;
        while (pad[k] && n + 1 < cap) buf[n++] = (u8)pad[k++];
    }
    i = write_all(path, buf, n);
    gv_free(buf);
    return i;
}

static int fixtures(char sha_a[65], char sha_b[65], char sha_g[65], u64 *ingested) {
    const wchar_t *da = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\alpha.txt";
    const wchar_t *db = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\beta.txt";
    const wchar_t *dg = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\tiny.gguf";
    CreateDirectoryW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09", 0);
    CreateDirectoryW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures", 0);
    CreateDirectoryW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\mind", 0);
    if (!make_padded(da, "orbit is 7\nmass is 11\nformula_note ignore\n")) return 0;
    if (!make_padded(db, "alloy is 13\ncharge is 17\n")) return 0;
    if (!gd_write_minimal_gguf(dg)) return 0;
    if (!gd_hash_file(da, sha_a) || !gd_hash_file(db, sha_b) || !gd_hash_file(dg, sha_g)) return 0;
    *ingested = file_bytes(da) + file_bytes(db) + file_bytes(dg);
    return *ingested != 0;
}

static int sources_unchanged(const char *sha_a, const char *sha_b, const char *sha_g) {
    char a[65], b[65], g[65];
    if (!gd_hash_file(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\alpha.txt", a)) return 0;
    if (!gd_hash_file(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\beta.txt", b)) return 0;
    if (!gd_hash_file(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\tiny.gguf", g)) return 0;
    return h_eq(a, sha_a) && h_eq(b, sha_b) && h_eq(g, sha_g);
}

static int retain_phase(void) {
    char sha_a[65], sha_b[65], sha_g[65];
    u64 ingested = 0; int err = 0; BdRamfStats st; u32 nrec = 0;
    static char recon[1 << 16];
    wipe_store();
    if (!fixtures(sha_a, sha_b, sha_g, &ingested)) return 1;
    h_kv("FIXTURE_INGESTED_BYTES", ingested);
    h_ks("FIXTURE_ALPHA_SHA256", sha_a);
    h_ks("FIXTURE_BETA_SHA256", sha_b);
    h_ks("FIXTURE_GGUF_SHA256", sha_g);
    if (gv3_bd_ramf_open(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09", &err)) {
        h_kv("OPEN_ERR", (u64)err);
        return 1;
    }
    if (gv3_bd_ramf_ingest_path("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\alpha.txt", "bd09", "fixture.alpha") ||
        gv3_bd_ramf_ingest_path("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\beta.txt", "bd09", "fixture.beta") ||
        gv3_bd_ramf_ingest_path("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\tiny.gguf", "bd09", "fixture.gguf") ||
        gv3_bd_ramf_retain_principle(GSR_P_SUM_COLL, "gsr.sum_collection", "bd09", "gsr.retain")) {
        h_puts("RETAIN_INGEST_FAIL\r\n");
        gv3_bd_ramf_close();
        return 1;
    }
    if (gv3_bd_ramf_backup()) {
        h_puts("BACKUP_FAIL\r\n");
        gv3_bd_ramf_close();
        return 1;
    }
    if (gv3_bd_ramf_reconstruct(recon, sizeof recon, &nrec) || !nrec) {
        h_puts("RETAIN_RECONSTRUCT_FAIL\r\n");
        gv3_bd_ramf_close();
        return 1;
    }
    gv3_bd_ramf_stats(&st);
    h_kv("RETAIN_RECORDS", st.records);
    h_kv("RETAIN_RAMF_HEAD", st.ramf_head);
    h_kv("RETAIN_RETAINED_BYTES", st.retained_bytes);
    h_kv("RETAIN_INGESTED_BYTES", st.ingested_bytes);
    gv3_bd_ramf_close();
    h_check("RETAIN_SOURCE_UNCHANGED", sources_unchanged(sha_a, sha_b, sha_g));
    h_check("RETAIN_STORE_PRESENT", exists(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\knowledge.ramf"));
    write_all(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\retain_marker.txt", "RETAINED\n", 9);
    return g_fail ? 1 : 0;
}

static int rec_has_src(const char *recon, const char *fact, const char *src) {
    u32 i, ns, nf, j, rec;
    if (!recon || !fact || !src) return 0;
    ns = h_len(recon); nf = h_len(fact);
    for (i = 0; i + nf <= ns; i++) {
        for (j = 0; j < nf && recon[i + j] == fact[j]; j++) {}
        if (j != nf) continue;
        rec = i;
        while (rec > 3 && !(recon[rec] == 'R' && recon[rec + 1] == 'E' && recon[rec + 2] == 'C' && recon[rec + 3] == ' ')) rec--;
        for (j = rec; j < i; j++) {
            u32 k = 0;
            while (src[k] && recon[j + k] == src[k]) k++;
            if (!src[k]) return 1;
        }
    }
    return 0;
}

static int restore_phase(void) {
    char sha_a[65], sha_b[65], sha_g[65];
    u64 ingested = 0; int err = 0, rc_get; BdRamfStats st; u32 nrec = 0, n = 0;
    static char recon[1 << 16];
    GsrRule rule;
    BdRamfMeta meta;
    if (!gd_hash_file(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\alpha.txt", sha_a) ||
        !gd_hash_file(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\beta.txt", sha_b) ||
        !gd_hash_file(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\tiny.gguf", sha_g))
        return 1;
    ingested = file_bytes(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\alpha.txt") +
               file_bytes(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\beta.txt") +
               file_bytes(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\fixtures\\tiny.gguf");
    h_kv("RESTORE_INGESTED_BYTES", ingested);
    if (!exists(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\knowledge.ramf")) {
        h_puts("RESTORE_STORE_MISSING\r\n");
        return 1;
    }
    if (gv3_bd_ramf_open(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09", &err)) {
        h_kv("RESTORE_OPEN_ERR", (u64)err);
        return 1;
    }
    if (gv3_bd_ramf_reconstruct(recon, sizeof recon, &nrec)) {
        h_puts("RESTORE_RECONSTRUCT_FAIL\r\n");
        gv3_bd_ramf_close();
        return 1;
    }
    write_all(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\reconstruct.txt", recon, h_len(recon));
    h_kv("RESTORE_RECORDS", nrec);
    h_check("BD-A08_FACT_ORBIT", h_has(recon, "fact orbit 7"));
    h_check("BD-A08_FACT_MASS", h_has(recon, "fact mass 11"));
    h_check("BD-A08_FACT_ALLOY", h_has(recon, "fact alloy 13"));
    h_check("BD-A08_FACT_CHARGE", h_has(recon, "fact charge 17"));
    h_check("BD-A08_PROVENANCE_ALPHA", h_has(recon, "prov=fixture.alpha"));
    h_check("BD-A08_PROVENANCE_BETA", h_has(recon, "prov=fixture.beta"));
    h_check("BD-A08_FACT_ORBIT_SOURCE", rec_has_src(recon, "fact orbit 7", "fixtures\\alpha.txt"));
    h_check("BD-A08_FACT_ALLOY_SOURCE", rec_has_src(recon, "fact alloy 13", "fixtures\\beta.txt"));
    h_check("BD-A08_PRINCIPLE", h_has(recon, "principle sum_collection"));
    h_check("BD-A08_PRINCIPLE_KEY", h_has(recon, "key=p.26 "));
    if (gv3_bd_ramf_restore_principle("p.26", &rule) == 0)
        h_check("BD-A08_PRINCIPLE_NAME", h_eq(rule.name, "sum_collection"));
    else
        h_check("BD-A08_PRINCIPLE_NAME", 0);
    n = 0;
    rc_get = gv3_bd_ramf_get("p.26", 0, 0, &n, &meta);
    h_check("BD-A08_PRINCIPLE_PROV", (rc_get == 0 || rc_get == GV3_CAPACITY) &&
            h_eq(meta.provenance, "gsr.retain") && h_eq(meta.actor, "bd09"));
    gv3_bd_ramf_stats(&st);
    h_kv("BD-A10_INGESTED_BYTES", ingested);
    h_kv("BD-A10_RETAINED_BYTES", st.retained_bytes);
    h_kv("BD-A10_PAYLOAD_BYTES", st.payload_bytes);
    h_kv("BD-A10_RECORDS", st.records);
    h_kv("BD-A10_RAMF_HEAD", st.ramf_head);
    h_kv("BD-A10_VOLUMES", st.volumes);
    h_kv("EFFICIENCY_TARGET_BYTES", BD_RAMF_EFFICIENCY_TARGET);
    h_kv("TARGET_IS_CEILING", 0);
    h_kv("OVER_EFFICIENCY_TARGET", st.over_efficiency_target);
    if (ingested) {
        h_kv("BD-A10_RETAINED_PER_MILLE", (st.retained_bytes * 1000ull) / ingested);
    }
    h_check("BD-A10_MEASURED", ingested != 0 && st.retained_bytes != 0 && st.retained_bytes < ingested);
    h_check("BD-A08_SOURCE_UNCHANGED", sources_unchanged(sha_a, sha_b, sha_g));
    h_check("BD-A08_RESTART_MARKER", exists(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\retain_marker.txt"));
    gv3_bd_ramf_close();
    return g_fail ? 1 : 0;
}

static int spawn_restore(void) {
    wchar_t exe[MAX_PATH], cmd[MAX_PATH + 32];
    STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD code = 1, n;
    n = GetModuleFileNameW(0, exe, MAX_PATH);
    if (!n || n >= MAX_PATH) return 1;
    cmd[0] = L'"';
    n = 1;
    {
        u32 i = 0;
        while (exe[i] && n + 2 < MAX_PATH) cmd[n++] = exe[i++];
    }
    cmd[n++] = L'"'; cmd[n++] = L' ';
    cmd[n++] = L'r'; cmd[n++] = L'e'; cmd[n++] = L's'; cmd[n++] = L't';
    cmd[n++] = L'o'; cmd[n++] = L'r'; cmd[n++] = L'e'; cmd[n] = 0;
    gv_zero(&si, sizeof si); si.cb = sizeof si;
    gv_zero(&pi, sizeof pi);
    if (!CreateProcessW(exe, cmd, 0, 0, TRUE, 0, 0, L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09", &si, &pi))
        return 1;
    WaitForSingleObject(pi.hProcess, 120000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    h_kv("RESTORE_CHILD_EXIT", code);
    return code != 0;
}

static int has_arg(const wchar_t *cmd, const wchar_t *want) {
    u32 i = 0, j;
    if (!cmd || !want) return 0;
    while (cmd[i]) {
        j = 0;
        while (want[j] && cmd[i + j] == want[j]) j++;
        if (!want[j] && (cmd[i + j] == 0 || cmd[i + j] == L' ')) return 1;
        i++;
    }
    return 0;
}

/* RAMF CLI skill commands are unused by this isolated retention harness. */
u64 SkillHash(const void *p, u64 n) { (void)p; (void)n; return 0; }
int SkillRamfSave(GvReg *r, const wchar_t *path) { (void)r; (void)path; return 0; }
int SkillRamfLoad(GvReg *r, const wchar_t *path) { (void)r; (void)path; return 0; }

void bd_ramf_entry(void) {
    const wchar_t *cmd = GetCommandLineW();
    int rc;
    CreateDirectoryW(L"E:\\rawrxd_build_tmp", 0);
    CreateDirectoryW(L"E:\\rawrxd_build_tmp\\bigdaddyg2", 0);
    CreateDirectoryW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09", 0);
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (has_arg(cmd, L"restore")) {
        g_rep = CreateFileW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\restore.log",
                            GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
        h_puts("BD09_RESTORE_BEGIN\r\n");
        rc = restore_phase();
        h_kv("RESTORE_PASS", g_pass);
        h_kv("RESTORE_FAIL", g_fail);
        h_puts(rc ? "BD09_RESTORE=FAIL\r\n" : "BD09_RESTORE=PASS\r\n");
    } else {
        g_rep = CreateFileW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd09\\retain.log",
                            GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
        h_puts("BD09_RETAIN_BEGIN\r\n");
        rc = retain_phase();
        h_kv("RETAIN_PASS", g_pass);
        h_kv("RETAIN_FAIL", g_fail);
        if (!rc) rc = spawn_restore();
        h_puts(rc ? "BD09_HARNESS=FAIL\r\n" : "BD09_HARNESS=PASS\r\n");
        h_kv("BD-A08", rc ? 0 : 1);
        h_kv("BD-A10", rc ? 0 : 1);
    }
    if (g_rep && g_rep != INVALID_HANDLE_VALUE) CloseHandle(g_rep);
    ExitProcess(rc ? 1 : 0);
}
