/* Isolated Kernel32 harness for BigDaddyG2 BD01 inventory.
   Proves BD-A01 inventory without modifying source files, and BD-A02 resume
   of interrupted ingestion at the inventory layer. Isolated PASS is not Mind
   completion.
*/
#include "gv3_bd_inventory.h"

/* Isolated link stubs for RAMF CLI symbols that inventory summary I/O never calls. */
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

enum { H_LOG = 65536, H_PATH = 1024 };

static u32 g_fail;
static char g_log[H_LOG];
static u32 g_logn;
static const wchar_t *STORE = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd01";
static const wchar_t *FIX = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd01\\fixture";
static const wchar_t *A01 = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd01\\a01";
static const wchar_t *A02 = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd01\\a02";
static const wchar_t *LIVE = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd01\\live_v3";
static const wchar_t *V3 = L"F:\\rawrxd\\src\\asm\\genesis\\v3";

static void h_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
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

static int h_cat(char *d, u32 cap, u32 *n, const char *s)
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

static int h_cat_u64(char *d, u32 cap, u32 *n, u64 v)
{
    char t[24];
    u32 i = 23;
    t[23] = 0;
    if (!v)
        t[--i] = '0';
    else {
        while (v) {
            t[--i] = (char)('0' + (v % 10ull));
            v /= 10ull;
        }
    }
    return h_cat(d, cap, n, t + i);
}

static void h_emit(const char *s)
{
    DWORD wr = 0;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    u32 n = h_len(s);
    if (!s)
        return;
    if (out && out != INVALID_HANDLE_VALUE)
        WriteFile(out, s, n, &wr, 0);
    h_cat(g_log, H_LOG, &g_logn, s);
}

static void h_line(const char *k, const char *v)
{
    h_emit(k);
    h_emit("=");
    h_emit(v);
    h_emit("\r\n");
}

static void h_kv(const char *k, u64 v)
{
    char t[24];
    u32 n = 0;
    t[0] = 0;
    h_cat_u64(t, sizeof t, &n, v);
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

static int h_mkdir_p(const wchar_t *path)
{
    wchar_t tmp[H_PATH];
    u32 n, i;
    n = GetFullPathNameW(path, H_PATH, tmp, 0);
    if (!n || n >= H_PATH)
        return 0;
    for (i = 0; tmp[i]; i++) {
        if ((tmp[i] == L'\\' || tmp[i] == L'/') && i > 2) {
            wchar_t save = tmp[i];
            tmp[i] = 0;
            CreateDirectoryW(tmp, 0);
            tmp[i] = save;
        }
    }
    if (CreateDirectoryW(tmp, 0))
        return 1;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

static int h_write(const wchar_t *path, const void *data, u32 len)
{
    HANDLE h;
    DWORD wr = 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (len && (!WriteFile(h, data, len, &wr, 0) || wr != len)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int h_read(const wchar_t *path, void *data, u32 cap, u32 *got)
{
    HANDLE h;
    DWORD n = 0;
    if (got)
        *got = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!ReadFile(h, data, cap, &n, 0)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    if (got)
        *got = n;
    return 1;
}

static int h_hash_file(const wchar_t *path, u8 out[32])
{
    HANDLE h;
    GvSha sha;
    u8 buf[4096];
    DWORD n = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    gv_sha_init(&sha);
    for (;;) {
        if (!ReadFile(h, buf, sizeof buf, &n, 0)) {
            CloseHandle(h);
            return 0;
        }
        if (!n)
            break;
        gv_sha_add(&sha, buf, n);
    }
    CloseHandle(h);
    gv_sha_end(&sha, out);
    return 1;
}

static int h_same32(const u8 *a, const u8 *b)
{
    u32 i;
    for (i = 0; i < 32u; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static int h_contains(const char *hay, const char *needle)
{
    u32 i, j;
    if (!hay || !needle)
        return 0;
    for (i = 0; hay[i]; i++) {
        for (j = 0; needle[j]; j++) {
            char a = hay[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z')
                a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z')
                b = (char)(b + 32);
            if (a != b)
                break;
        }
        if (!needle[j])
            return 1;
    }
    return 0;
}

static int h_join(wchar_t *path, const wchar_t *name)
{
    u32 n = 0, i = 0;
    while (path[n])
        n++;
    if (n && path[n - 1] != L'\\')
        path[n++] = L'\\';
    while (name[i])
        path[n++] = name[i++];
    path[n] = 0;
    return 1;
}

static int h_fix_file(const wchar_t *rel, const void *data, u32 len)
{
    wchar_t path[H_PATH];
    u32 n = 0, i = 0;
    while (FIX[n]) {
        path[n] = FIX[n];
        n++;
    }
    path[n] = 0;
    if (n && path[n - 1] != L'\\') {
        path[n++] = L'\\';
        path[n] = 0;
    }
    while (rel[i]) {
        if (rel[i] == L'\\' || rel[i] == L'/') {
            path[n] = 0;
            h_mkdir_p(path);
        }
        path[n++] = rel[i] == L'/' ? L'\\' : rel[i];
        i++;
    }
    path[n] = 0;
    return h_write(path, data, len);
}

static int h_build_fixture(void)
{
    static const char csrc[] = "int main(void){return 0;}\n";
    static const char hsrc[] = "#pragma once\n";
    static const char asrc[] = "; nop\n";
    static const char pysrc[] = "print(1)\n";
    static const char pssrc[] = "Write-Output 1\n";
    static const char md[] = "# fixture\n";
    static const char js[] = "{\"ok\":true}\n";
    static const char txt[] = "note\n";
    static const char env[] = "SECRET=1\n";
    static const char rsa[] = "FAKE-NOT-A-REAL-KEY\n";
    static const char ans[] = "HELD-OUT-ANSWER\n";
    u8 gguf[16];
    u8 mz[16];
    u32 i;
    if (!h_mkdir_p(FIX))
        return 0;
    h_zero(gguf, 16);
    gguf[0] = 'G';
    gguf[1] = 'G';
    gguf[2] = 'U';
    gguf[3] = 'F';
    h_zero(mz, 16);
    mz[0] = 'M';
    mz[1] = 'Z';
    if (!h_fix_file(L"src\\hello.c", csrc, sizeof csrc - 1u))
        return 0;
    if (!h_fix_file(L"src\\hello.h", hsrc, sizeof hsrc - 1u))
        return 0;
    if (!h_fix_file(L"src\\tool.asm", asrc, sizeof asrc - 1u))
        return 0;
    if (!h_fix_file(L"src\\run.py", pysrc, sizeof pysrc - 1u))
        return 0;
    if (!h_fix_file(L"src\\build.ps1", pssrc, sizeof pssrc - 1u))
        return 0;
    if (!h_fix_file(L"docs\\readme.md", md, sizeof md - 1u))
        return 0;
    if (!h_fix_file(L"data\\cfg.json", js, sizeof js - 1u))
        return 0;
    if (!h_fix_file(L"models\\tiny.gguf", gguf, 16))
        return 0;
    if (!h_fix_file(L"bin\\app.dat", mz, 16))
        return 0;
    if (!h_fix_file(L"notes.txt", txt, sizeof txt - 1u))
        return 0;
    if (!h_fix_file(L"nested\\a\\b\\c\\leaf.c", csrc, sizeof csrc - 1u))
        return 0;
    for (i = 0; i < 8u; i++) {
        wchar_t rel[32];
        rel[0] = L'e';
        rel[1] = L'x';
        rel[2] = L't';
        rel[3] = L'r';
        rel[4] = L'a';
        rel[5] = (wchar_t)(L'0' + i);
        rel[6] = L'.';
        rel[7] = L't';
        rel[8] = L'x';
        rel[9] = L't';
        rel[10] = 0;
        if (!h_fix_file(rel, txt, sizeof txt - 1u))
            return 0;
    }
    if (!h_fix_file(L".env", env, sizeof env - 1u))
        return 0;
    if (!h_fix_file(L"id_rsa", rsa, sizeof rsa - 1u))
        return 0;
    if (!h_fix_file(L".ssh\\known_hosts", rsa, sizeof rsa - 1u))
        return 0;
    if (!h_fix_file(L"frontier_parity\\datasets\\secret_answer.txt", ans, sizeof ans - 1u))
        return 0;
    return 1;
}

static int h_load_catalog(const wchar_t *store, char *buf, u32 cap, u32 *got)
{
    wchar_t path[H_PATH];
    u32 n = 0;
    while (store[n] && n + 1u < H_PATH) {
        path[n] = store[n];
        n++;
    }
    path[n] = 0;
    h_join(path, L"catalog.txt");
    return h_read(path, buf, cap - 1u, got);
}

static u32 h_count_lines(const char *s)
{
    u32 n = 0, lines = 0;
    if (!s)
        return 0;
    while (s[n]) {
        if (s[n] == '\n')
            lines++;
        n++;
    }
    return lines;
}

static int h_enum_drives(void)
{
    Gv3BdDrive d[GV3_BD_DRIVE_MAX];
    u32 n = 0, i, auth = 0, saw_e = 0, saw_f = 0;
    char line[256];
    u32 ln = 0;
    wchar_t path[H_PATH];
    int rc = gv3_bd_enum_drives(d, GV3_BD_DRIVE_MAX, &n);
    if (rc != GV3_BD_OK || n < 1u) {
        h_fail("enum_drives");
        return 0;
    }
    h_kv("DRIVE_COUNT", n);
    line[0] = 0;
    for (i = 0; i < n; i++) {
        char root[8];
        root[0] = (char)d[i].root[0];
        root[1] = ':';
        root[2] = '\\';
        root[3] = 0;
        if (gv3_bd_drive_authorized(&d[i]))
            auth++;
        if (d[i].root[0] == L'E' || d[i].root[0] == L'e')
            saw_e = 1;
        if (d[i].root[0] == L'F' || d[i].root[0] == L'f')
            saw_f = 1;
        h_cat(line, sizeof line, &ln, root);
        h_cat(line, sizeof line, &ln, d[i].authorized ? " FIXED_AUTH " : " SKIP ");
        h_cat(line, sizeof line, &ln, d[i].fs_name);
        h_cat(line, sizeof line, &ln, "\r\n");
    }
    h_kv("DRIVE_AUTHORIZED", auth);
    {
        u32 p = 0;
        while (STORE[p] && p + 1u < H_PATH) {
            path[p] = STORE[p];
            p++;
        }
        path[p] = 0;
        h_join(path, L"drives.txt");
        h_write(path, line, ln);
    }
    if (!auth || !saw_e || !saw_f) {
        h_fail("authorized_drives_ef");
        return 0;
    }
    h_pass("enum_authorized_drives");
    return 1;
}

static int h_hash_fixture(u8 hashes[6][32])
{
    static const wchar_t *const rel[6] = {
        L"src\\hello.c", L"src\\hello.h", L"docs\\readme.md",
        L"models\\tiny.gguf", L".env", L"id_rsa"
    };
    u32 i;
    for (i = 0; i < 6u; i++) {
        wchar_t path[H_PATH];
        u32 n = 0;
        while (FIX[n]) {
            path[n] = FIX[n];
            n++;
        }
        path[n] = 0;
        h_join(path, rel[i]);
        if (!h_hash_file(path, hashes[i]))
            return 0;
    }
    return 1;
}

static int h_a01(void)
{
    Gv3BdInv inv;
    Gv3BdCheckpoint ck;
    u8 before[6][32], after[6][32];
    char cat[16384];
    char summary[512];
    u32 got = 0, sn = 0;
    int rc;
    u32 i;
    if (!h_hash_fixture(before)) {
        h_fail("a01_hash_before");
        return 0;
    }
    rc = gv3_bd_inventory_open(&inv, FIX, A01, 0);
    if (rc != GV3_BD_OK) {
        h_fail("a01_open");
        return 0;
    }
    rc = gv3_bd_inventory_run(&inv);
    gv3_bd_inventory_close(&inv);
    if (rc != GV3_BD_OK) {
        h_fail("a01_run");
        return 0;
    }
    if (gv3_bd_checkpoint_load(A01, &ck) != GV3_BD_OK || ck.state != GV3_BD_STATE_DONE) {
        h_fail("a01_checkpoint_done");
        return 0;
    }
    if (!ck.catalog_sha[0] || (ck.catalog_sha[0] == 'n' && ck.catalog_sha[1] == 'o')) {
        h_fail("a01_catalog_sha");
        return 0;
    }
    h_kv("A01_FILES", ck.files);
    h_kv("A01_SKIP_DENIED", ck.skip_denied);
    if (ck.files < 19u) {
        h_fail("a01_file_count");
        return 0;
    }
    if (ck.kinds[GV3_BD_KIND_SOURCE_C] < 2u || ck.kinds[GV3_BD_KIND_SOURCE_H] < 1u ||
        ck.kinds[GV3_BD_KIND_SOURCE_ASM] < 1u || ck.kinds[GV3_BD_KIND_SOURCE_PY] < 1u ||
        ck.kinds[GV3_BD_KIND_SOURCE_PS] < 1u || ck.kinds[GV3_BD_KIND_MARKDOWN] < 1u ||
        ck.kinds[GV3_BD_KIND_JSON] < 1u || ck.kinds[GV3_BD_KIND_GGUF] < 1u ||
        ck.kinds[GV3_BD_KIND_PE] < 1u || ck.kinds[GV3_BD_KIND_TEXT] < 9u) {
        h_fail("a01_classification");
        return 0;
    }
    h_pass("a01_classification");
    h_zero(cat, sizeof cat);
    if (!h_load_catalog(A01, cat, sizeof cat, &got)) {
        h_fail("a01_catalog_read");
        return 0;
    }
    cat[got] = 0;
    if (h_contains(cat, ".env") || h_contains(cat, "id_rsa") || h_contains(cat, "known_hosts") ||
        h_contains(cat, "secret_answer") || h_contains(cat, "HELD-OUT-ANSWER")) {
        h_fail("a01_secret_or_heldout_leaked");
        return 0;
    }
    if (!h_contains(cat, "hello.c") || !h_contains(cat, "tiny.gguf") || !h_contains(cat, "leaf.c")) {
        h_fail("a01_expected_paths");
        return 0;
    }
    h_pass("a01_exclusions");
    if (gv3_bd_ramf_read_summary(A01, summary, sizeof summary, &sn) != GV3_BD_OK ||
        !h_contains(summary, "STATE=DONE") || !h_contains(summary, "FILES=")) {
        h_fail("a01_ramf_summary");
        return 0;
    }
    h_pass("a01_ramf_summary");
    if (!h_hash_fixture(after)) {
        h_fail("a01_hash_after");
        return 0;
    }
    for (i = 0; i < 6u; i++) {
        if (!h_same32(before[i], after[i])) {
            h_fail("a01_source_modified");
            return 0;
        }
    }
    h_pass("BD-A01");
    return 1;
}

static int h_a02(void)
{
    Gv3BdInv inv;
    Gv3BdCheckpoint ck;
    char cat1[16384], cat2[16384];
    u32 g1 = 0, g2 = 0;
    int rc;
    u32 files_partial, files_full;
    rc = gv3_bd_inventory_open(&inv, FIX, A02, 0);
    if (rc != GV3_BD_OK) {
        h_fail("a02_open");
        return 0;
    }
    rc = gv3_bd_inventory_pump(&inv, 5);
    gv3_bd_inventory_close(&inv);
    if (rc != GV3_BD_INTERRUPTED) {
        h_fail("a02_interrupt");
        return 0;
    }
    if (gv3_bd_checkpoint_load(A02, &ck) != GV3_BD_OK || ck.state != GV3_BD_STATE_INTERRUPTED) {
        h_fail("a02_checkpoint_interrupted");
        return 0;
    }
    files_partial = ck.files;
    h_kv("A02_PARTIAL_FILES", files_partial);
    if (files_partial != 5u) {
        h_fail("a02_partial_count");
        return 0;
    }
    h_zero(cat1, sizeof cat1);
    if (!h_load_catalog(A02, cat1, sizeof cat1, &g1)) {
        h_fail("a02_partial_catalog");
        return 0;
    }
    cat1[g1] = 0;
    rc = gv3_bd_inventory_open(&inv, FIX, A02, 1);
    if (rc != GV3_BD_OK) {
        h_fail("a02_resume_open");
        return 0;
    }
    rc = gv3_bd_inventory_run(&inv);
    gv3_bd_inventory_close(&inv);
    if (rc != GV3_BD_OK) {
        h_fail("a02_resume_run");
        return 0;
    }
    if (gv3_bd_checkpoint_load(A02, &ck) != GV3_BD_OK || ck.state != GV3_BD_STATE_DONE) {
        h_fail("a02_checkpoint_done");
        return 0;
    }
    if (!ck.catalog_sha[0] || (ck.catalog_sha[0] == 'n' && ck.catalog_sha[1] == 'o')) {
        h_fail("a02_catalog_sha");
        return 0;
    }
    h_kv("A02_FINAL_FILES", ck.files);
    h_kv("A02_SKIP_SEEN", ck.skip_seen);
    if (ck.files <= files_partial) {
        h_fail("a02_resume_progress");
        return 0;
    }
    if (ck.skip_seen < files_partial) {
        h_fail("a02_skip_seen");
        return 0;
    }
    h_zero(cat2, sizeof cat2);
    if (!h_load_catalog(A02, cat2, sizeof cat2, &g2)) {
        h_fail("a02_final_catalog");
        return 0;
    }
    cat2[g2] = 0;
    if (h_count_lines(cat2) < ck.files) {
        h_fail("a02_catalog_lines");
        return 0;
    }
    if (h_contains(cat2, ".env") || h_contains(cat2, "secret_answer")) {
        h_fail("a02_exclusion_after_resume");
        return 0;
    }
    /* Independent full scan into a01 already completed; file counts must match. */
    if (gv3_bd_checkpoint_load(A01, &ck) != GV3_BD_OK) {
        h_fail("a02_a01_reload");
        return 0;
    }
    files_full = ck.files;
    if (gv3_bd_checkpoint_load(A02, &ck) != GV3_BD_OK || ck.files != files_full) {
        h_fail("a02_count_matches_full");
        return 0;
    }
    if (!h_contains(cat2, "hello.c") || !h_contains(cat2, "leaf.c") || !h_contains(cat2, "extra7.txt")) {
        h_fail("a02_resumed_paths");
        return 0;
    }
    h_pass("BD-A02");
    return 1;
}

static int h_live(void)
{
    Gv3BdInv inv;
    Gv3BdCheckpoint ck;
    u8 before[3][32], after[3][32];
    static const wchar_t *const rel[3] = {
        L"gv3_ingest.c", L"gv3_digest.c", L"gv3.h"
    };
    u32 i;
    int rc;
    for (i = 0; i < 3u; i++) {
        wchar_t path[H_PATH];
        u32 n = 0;
        while (V3[n]) {
            path[n] = V3[n];
            n++;
        }
        path[n] = 0;
        h_join(path, rel[i]);
        if (!h_hash_file(path, before[i])) {
            h_fail("live_hash_before");
            return 0;
        }
    }
    rc = gv3_bd_inventory_open(&inv, V3, LIVE, 0);
    if (rc != GV3_BD_OK) {
        h_fail("live_open");
        return 0;
    }
    rc = gv3_bd_inventory_run(&inv);
    gv3_bd_inventory_close(&inv);
    if (rc != GV3_BD_OK) {
        h_fail("live_run");
        return 0;
    }
    if (gv3_bd_checkpoint_load(LIVE, &ck) != GV3_BD_OK || ck.state != GV3_BD_STATE_DONE) {
        h_fail("live_checkpoint");
        return 0;
    }
    h_kv("LIVE_V3_FILES", ck.files);
    h_kv("LIVE_V3_SOURCE_C", ck.kinds[GV3_BD_KIND_SOURCE_C]);
    h_kv("LIVE_V3_SOURCE_H", ck.kinds[GV3_BD_KIND_SOURCE_H]);
    h_kv("LIVE_V3_SOURCE_ASM", ck.kinds[GV3_BD_KIND_SOURCE_ASM]);
    if (ck.files < 50u || ck.kinds[GV3_BD_KIND_SOURCE_C] < 10u) {
        h_fail("live_v3_counts");
        return 0;
    }
    for (i = 0; i < 3u; i++) {
        wchar_t path[H_PATH];
        u32 n = 0;
        while (V3[n]) {
            path[n] = V3[n];
            n++;
        }
        path[n] = 0;
        h_join(path, rel[i]);
        if (!h_hash_file(path, after[i]) || !h_same32(before[i], after[i])) {
            h_fail("live_source_modified");
            return 0;
        }
    }
    h_pass("live_v3_readonly");
    return 1;
}

static int h_denied_unit(void)
{
    if (!gv3_bd_path_denied(L"C:\\Users\\x\\.ssh\\id_rsa")) {
        h_fail("deny_ssh");
        return 0;
    }
    if (!gv3_bd_path_denied(L"E:\\rawrxd_build_tmp\\frontier_parity\\datasets\\item.json")) {
        h_fail("deny_heldout");
        return 0;
    }
    if (gv3_bd_path_denied(L"F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3.h")) {
        h_fail("allow_source");
        return 0;
    }
    if (gv3_bd_classify_name(L"foo.c") != GV3_BD_KIND_SOURCE_C ||
        gv3_bd_classify_name(L"foo.gguf") != GV3_BD_KIND_GGUF) {
        h_fail("classify_name");
        return 0;
    }
    h_pass("deny_and_classify_unit");
    return 1;
}

int mainCRTStartup(void)
{
    wchar_t outp[H_PATH];
    u32 n = 0;
    g_fail = 0;
    g_logn = 0;
    g_log[0] = 0;
    h_line("TASK_ID", "BD01");
    h_line("HEAD", "80226b7fdbdbe1c4a868308617a2c31d29a22e40");
    h_line("MIND_WIRED", "0");
    h_line("ISOLATED", "1");
    if (!h_mkdir_p(STORE)) {
        h_fail("mkdir_store");
        goto done;
    }
    h_denied_unit();
    h_enum_drives();
    if (!h_build_fixture()) {
        h_fail("fixture");
        goto done;
    }
    h_a01();
    h_a02();
    h_live();
done:
    h_kv("FAIL_COUNT", g_fail);
    if (!g_fail)
        h_line("HARNESS", "PASS");
    else
        h_line("HARNESS", "FAIL");
    while (STORE[n] && n + 1u < H_PATH) {
        outp[n] = STORE[n];
        n++;
    }
    outp[n] = 0;
    h_join(outp, L"harness_out.txt");
    h_write(outp, g_log, g_logn);
    return g_fail ? 1 : 0;
}
