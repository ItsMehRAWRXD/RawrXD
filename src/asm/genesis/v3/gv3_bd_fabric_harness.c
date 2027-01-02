/* Isolated Kernel32 harness for BigDaddyG2 Fabric integration.
   Proves BD-A11 configurable memory budgets on local fixtures.
   Does not load models, does not run inference, does not touch frozen
   Genesis binaries, PID 38016, or FP04.
*/
#include "gv3_bd_fabric.h"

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

static HANDLE g_out;
static HANDLE g_rep;
static gv3_bd_u32 g_fail;
static gv3_bd_u32 g_pass;
static char g_log[16384];
static gv3_bd_u32 g_logn;

static const wchar_t *BD10 = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd10";
static const wchar_t *STORE = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd10\\store";
static const wchar_t *FIXA = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd10\\fixture_a.bin";
static const wchar_t *FIXB = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd10\\fixture_b.bin";
static const wchar_t *FIXC = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd10\\fixture_c.bin";

static gv3_bd_u32 h_len(const char *s)
{
    gv3_bd_u32 n = 0;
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

static void h_cat(const char *s)
{
    while (s && *s && g_logn + 1u < sizeof g_log)
        g_log[g_logn++] = *s++;
    g_log[g_logn] = 0;
}

static void h_puts(const char *s)
{
    h_write(g_out, s);
    h_write(g_rep, s);
    h_cat(s);
}

static void h_u64(gv3_bd_u64 v)
{
    char t[24];
    gv3_bd_u32 i = 24;
    DWORD w;
    if (!v) {
        h_puts("0");
        return;
    }
    while (v) {
        t[--i] = (char)('0' + (v % 10ull));
        v /= 10ull;
    }
    if (g_out)
        WriteFile(g_out, t + i, 24 - i, &w, 0);
    if (g_rep && g_rep != INVALID_HANDLE_VALUE)
        WriteFile(g_rep, t + i, 24 - i, &w, 0);
    while (i < 24 && g_logn + 1u < sizeof g_log)
        g_log[g_logn++] = t[i++];
    g_log[g_logn] = 0;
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

static int h_contains(const char *s, const char *n)
{
    gv3_bd_u32 i, j, ns = h_len(s), nn = h_len(n);
    if (!nn || nn > ns)
        return 0;
    for (i = 0; i + nn <= ns; i++) {
        for (j = 0; j < nn; j++) {
            if (s[i + j] != n[j])
                break;
        }
        if (j == nn)
            return 1;
    }
    return 0;
}

static void h_key(char *dst, gv3_bd_u32 n)
{
    dst[0] = 'k';
    dst[1] = (char)('0' + ((n / 100) % 10));
    dst[2] = (char)('0' + ((n / 10) % 10));
    dst[3] = (char)('0' + (n % 10));
    dst[4] = 0;
}

static void h_val(char *dst, gv3_bd_u32 n)
{
    const char *p = "fabric paging residency knowledge ";
    gv3_bd_u32 i = 0;
    while (p[i]) {
        dst[i] = p[i];
        i++;
    }
    dst[i++] = (char)('0' + ((n / 100) % 10));
    dst[i++] = (char)('0' + ((n / 10) % 10));
    dst[i++] = (char)('0' + (n % 10));
    dst[i] = 0;
}

static int h_write_fixture(const wchar_t *path, gv3_bd_u32 bytes, gv3_bd_u8 seed)
{
    HANDLE h;
    DWORD w = 0;
    gv3_bd_u8 *buf;
    gv3_bd_u32 i;
    buf = (gv3_bd_u8 *)VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf)
        return 0;
    for (i = 0; i < bytes; i++)
        buf[i] = (gv3_bd_u8)((i * 131u + seed * 17u) & 0xFFu);
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) {
        VirtualFree(buf, 0, MEM_RELEASE);
        return 0;
    }
    WriteFile(h, buf, bytes, &w, 0);
    CloseHandle(h);
    VirtualFree(buf, 0, MEM_RELEASE);
    return w == bytes;
}

static int h_read_all(const wchar_t *path, gv3_bd_u8 *dst, gv3_bd_u32 cap, gv3_bd_u32 *n)
{
    HANDLE h;
    DWORD got = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!ReadFile(h, dst, cap, &got, 0)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    *n = got;
    return 1;
}

static void h_wipe_store_dir(void)
{
    WIN32_FIND_DATAW fd;
    HANDLE find;
    wchar_t pat[280];
    gv3_bd_u32 i = 0;
    const wchar_t *s = STORE;
    while (s[i] && i + 3 < 280) {
        pat[i] = s[i];
        i++;
    }
    pat[i++] = L'\\';
    pat[i++] = L'*';
    pat[i] = 0;
    find = FindFirstFileW(pat, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return;
    do {
        wchar_t path[280];
        gv3_bd_u32 n = 0, k = 0;
        if (fd.cFileName[0] == L'.')
            continue;
        while (s[n]) {
            path[n] = s[n];
            n++;
        }
        path[n++] = L'\\';
        while (fd.cFileName[k] && n + 1 < 280)
            path[n++] = fd.cFileName[k++];
        path[n] = 0;
        DeleteFileW(path);
    } while (FindNextFileW(find, &fd));
    FindClose(find);
}

void bd_fabric_entry(void)
{
    Gv3BdFabricStats st, st2, st3;
    char key[16], val[80], got[GV3_BD_FAB_VAL];
    gv3_bd_u8 before[256], after[256], digest[32];
    gv3_bd_u32 i, nfix = 0, nhit = 0, slot = 0;
    gv3_bd_u64 id = 0, ids[GV3_BD_FAB_HIT];
    gv3_bd_u64 base = 0, sz = 0;
    gv3_bd_u8 space_buf[64];
    int rc;
    wchar_t rpath[] = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd10\\harness_out.txt";

    CreateDirectoryW(L"E:\\rawrxd_build_tmp", 0);
    CreateDirectoryW(L"E:\\rawrxd_build_tmp\\bigdaddyg2", 0);
    CreateDirectoryW(BD10, 0);
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_rep = CreateFileW(rpath, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);

    h_puts("BD10_FABRIC_HARNESS\r\n");
    h_wipe_store_dir();
    CreateDirectoryW(STORE, 0);

    h_check("fixture_a_written", h_write_fixture(FIXA, 96 * 1024, 1));
    h_check("fixture_b_written", h_write_fixture(FIXB, 96 * 1024, 2));
    h_check("fixture_c_written", h_write_fixture(FIXC, 96 * 1024, 3));
    h_check("fixture_a_read", h_read_all(FIXA, before, sizeof before, &nfix) && nfix == sizeof before);

    rc = gv3_bd_fabric_open(STORE, 65536, 8192);
    h_check("open_budget_64k", rc == GV3_BD_FAB_OK);
    h_check("reject_small_budget", gv3_bd_fabric_set_budget(1024) == GV3_BD_FAB_BUDGET);

    for (i = 1; i <= 80; i++) {
        h_key(key, i);
        h_val(val, i);
        rc = gv3_bd_fabric_put(key, val, &id);
        if (rc != GV3_BD_FAB_OK)
            break;
    }
    h_puts("PUT_COUNT=");
    h_u64(gv3_bd_fabric_count());
    h_puts(" LAST_ID=");
    h_u64(id);
    h_puts("\r\n");
    h_check("put_80_records_storage_backed", rc == GV3_BD_FAB_OK && gv3_bd_fabric_count() == 80 && id == 80);

    gv3_bd_fabric_stats(&st);
    h_puts("STORES=");
    h_u64(st.store_count);
    h_puts(" PEAK_RESIDENT=");
    h_u64(st.peak_store_resident_bytes);
    h_puts(" PAGE_BUDGET=");
    h_u64(st.page_budget_bytes);
    h_puts("\r\n");
    h_check("chained_stores_no_record_ceiling", st.store_count >= 3);
    h_check("peak_resident_within_64k", st.peak_store_resident_bytes <= 65536);
    h_check("live_resident_within_64k", st.store_resident_bytes <= 65536);

    h_key(key, 1);
    rc = gv3_bd_fabric_get(key, got, sizeof got);
    h_val(val, 1);
    h_check("get_first_record", rc == GV3_BD_FAB_OK && h_eq(got, val));
    h_key(key, 80);
    rc = gv3_bd_fabric_get(key, got, sizeof got);
    h_val(val, 80);
    h_check("get_last_record", rc == GV3_BD_FAB_OK && h_eq(got, val));
    rc = gv3_bd_fabric_get("missing-key", got, sizeof got);
    h_check("missing_key_fail_closed", rc == GV3_BD_FAB_MISSING);

    rc = gv3_bd_fabric_find("paging residency", ids, GV3_BD_FAB_HIT, &nhit);
    h_check("lexical_find_hits", rc == GV3_BD_FAB_OK && nhit > 0);
    rc = gv3_bd_fabric_read(ids[0], key, sizeof key, got, sizeof got);
    h_check("find_read_roundtrip", rc == GV3_BD_FAB_OK && h_contains(got, "knowledge"));

    rc = gv3_bd_fabric_set_budget(8192);
    h_check("reconfigure_budget_8k", rc == GV3_BD_FAB_OK);
    h_key(key, 17);
    rc = gv3_bd_fabric_get(key, got, sizeof got);
    h_val(val, 17);
    gv3_bd_fabric_stats(&st);
    h_puts("TIGHT_PEAK_RESIDENT=");
    h_u64(st.peak_store_resident_bytes);
    h_puts("\r\n");
    h_check("tight_budget_get", rc == GV3_BD_FAB_OK && h_eq(got, val));
    h_check("tight_peak_resident_within_8k", st.peak_store_resident_bytes <= 8192);
    h_check("tight_live_resident_within_8k", st.store_resident_bytes <= 8192);

    rc = gv3_bd_fabric_close();
    h_check("close_persists", rc == GV3_BD_FAB_OK);
    rc = gv3_bd_fabric_open(STORE, 65536, 8192);
    h_check("reopen_after_restart", rc == GV3_BD_FAB_OK && gv3_bd_fabric_count() == 80);
    h_key(key, 42);
    rc = gv3_bd_fabric_get(key, got, sizeof got);
    h_val(val, 42);
    h_check("restart_retrieval", rc == GV3_BD_FAB_OK && h_eq(got, val));

    rc = gv3_bd_fabric_set_budget(262144);
    gv3_bd_fabric_stats(&st2);
    h_puts("BUDGET_AFTER_RECONFIG=");
    h_u64(st2.budget_bytes);
    h_puts("\r\n");
    h_check("reconfigure_budget_256k", rc == GV3_BD_FAB_OK && st2.budget_bytes == 262144);
    for (i = 81; i <= 100; i++) {
        h_key(key, i);
        h_val(val, i);
        rc = gv3_bd_fabric_put(key, val, &id);
        if (rc != GV3_BD_FAB_OK)
            break;
    }
    gv3_bd_fabric_stats(&st2);
    h_check("put_beyond_80_under_256k", rc == GV3_BD_FAB_OK && gv3_bd_fabric_count() == 100);
    h_check("peak_resident_within_256k", st2.peak_store_resident_bytes <= 262144);

    h_check("open_lease_shard", gv3_bd_fabric_open_lease_shard(FIXA, &slot) == GV3_BD_FAB_OK);
    h_check("lease_roundtrip_page0",
            gv3_bd_fabric_lease_roundtrip(0, slot, 0, 4096) == GV3_BD_FAB_OK);

    rc = gv3_bd_fabric_map_shard(FIXA, &base, &sz);
    h_check("map_fixture_a", rc == GV3_BD_FAB_OK && sz == 96 * 1024);
    rc = gv3_bd_fabric_map_shard(FIXB, &base, &sz);
    h_check("map_fixture_b", rc == GV3_BD_FAB_OK);
    rc = gv3_bd_fabric_space_read(base + 100, space_buf, 64);
    h_check("space_read_fixture", rc == GV3_BD_FAB_OK);
    rc = gv3_bd_fabric_map_shard(FIXC, &base, &sz);
    h_check("map_fixture_c", rc == GV3_BD_FAB_OK && sz == 96 * 1024);
    rc = gv3_bd_fabric_space_read(base + 4096, space_buf, 64);
    h_check("space_read_third_shard", rc == GV3_BD_FAB_OK);
    gv3_bd_fabric_stats(&st3);
    h_puts("SPACE_PEAK=");
    h_u64(st3.space_peak_view_bytes);
    h_puts(" VIEW_BUDGET=");
    h_u64(st3.view_budget_bytes);
    h_puts(" FABRIC_CAPACITY=");
    h_u64(st3.fabric_capacity);
    h_puts("\r\n");
    h_check("space_peak_within_view_budget", st3.space_peak_view_bytes <= st3.view_budget_bytes);
    h_check("fabric_capacity_preserved", st3.fabric_capacity == 3435973836800ull);

    h_check("sha256_fixture", gv3_bd_fabric_sha256_file(FIXA, digest) == GV3_BD_FAB_OK);
    h_check("runtime_probe_no_inference", gv3_bd_fabric_runtime_probe() == GV3_BD_FAB_OK);

    gv3_bd_fabric_close();
    h_check("fixture_unmodified", h_read_all(FIXA, after, sizeof after, &nfix) && nfix == sizeof before);
    {
        gv3_bd_u32 k, same = 1;
        for (k = 0; k < sizeof before; k++) {
            if (before[k] != after[k])
                same = 0;
        }
        h_check("fixture_bytes_identical", same);
    }

    h_puts("PASS_COUNT=");
    h_u64(g_pass);
    h_puts(" FAIL_COUNT=");
    h_u64(g_fail);
    h_puts("\r\n");
    h_puts(g_fail ? "BD10_HARNESS FAIL\r\n" : "BD10_HARNESS PASS\r\n");
    h_puts("BD_A11=");
    h_puts(g_fail ? "FAIL\r\n" : "PASS\r\n");
    h_puts("KNOWLEDGE_CAPACITY_CEILING=0\r\n");
    h_puts("FABRIC_REPLACED=0\r\n");
    h_puts("MIND_WIRED=0\r\n");
    h_puts("CMAKE_WIRED=0\r\n");
    h_puts("INFERENCE_RUN=0\r\n");

    if (g_rep && g_rep != INVALID_HANDLE_VALUE)
        CloseHandle(g_rep);
    ExitProcess(g_fail ? 1u : 0u);
}
