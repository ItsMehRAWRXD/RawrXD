/* Isolated Kernel32 harness for BD-A03 content deduplication.
   Does not claim Mind completion, certification, or score improvement.
*/
#include "gv3_bd_dedup.h"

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

void gv_putn(const char *s, u32 n)
{
    (void)s;
    (void)n;
}

static u32 g_fail;
static char g_log[16384];
static u32 g_logn;
static Gv3BdIndex g_ix, g_prev, g_cur;
static Gv3BdGroup g_groups[GV3_BD_MAX_FILES];
static Gv3BdChange g_chg[GV3_BD_MAX_FILES * 2];

static const wchar_t *OUT_DIR = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd02";
static const wchar_t *FIX_DUP = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd02\\fixture_dup";
static const wchar_t *FIX_CHG = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd02\\fixture_chg";
static const char *LOG_PATH = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd02\\harness_out.txt";

static void h_cat(const char *s)
{
    while (s && *s && g_logn + 1u < sizeof g_log)
        g_log[g_logn++] = *s++;
    g_log[g_logn] = 0;
}

static void h_u32(u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    do {
        t[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v && i);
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
    if (!ok)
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
    return *a == 0 && *b == 0;
}

static u32 h_wlen(const wchar_t *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int h_join(wchar_t *out, u32 cap, const wchar_t *dir, const wchar_t *name)
{
    u32 n = 0, i = 0;
    if (!out || !cap || !dir || !name)
        return 0;
    while (dir[n] && n + 1u < cap) {
        out[n] = dir[n];
        n++;
    }
    if (dir[n])
        return 0;
    if (n && out[n - 1u] != L'\\' && out[n - 1u] != L'/') {
        if (n + 1u >= cap)
            return 0;
        out[n++] = L'\\';
    }
    while (name[i]) {
        if (n + 1u >= cap)
            return 0;
        out[n++] = name[i++];
    }
    out[n] = 0;
    return 1;
}

static int h_mkdir(const wchar_t *path)
{
    if (CreateDirectoryW(path, 0))
        return 1;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

static int h_write_file(const wchar_t *path, const char *data)
{
    HANDLE h;
    DWORD wr = 0, n = 0;
    if (!path || !data)
        return 0;
    while (data[n])
        n++;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!WriteFile(h, data, n, &wr, 0) || wr != n) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int h_exists(const wchar_t *path)
{
    DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int h_set_mtime(const wchar_t *path, u64 mtime)
{
    HANDLE h;
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)mtime;
    ft.dwHighDateTime = (DWORD)(mtime >> 32);
    h = CreateFileW(path, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!SetFileTime(h, 0, 0, &ft)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int write_log(void)
{
    HANDLE h;
    DWORD wr = 0;
    h = CreateFileA(LOG_PATH, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    WriteFile(h, g_log, g_logn, &wr, 0);
    CloseHandle(h);
    return wr == g_logn;
}

static void emit_hex(const char *key, const u8 hash[32])
{
    char hex[65];
    gv3_bd_hash_hex(hash, hex);
    h_cat(key);
    h_cat("=");
    h_cat(hex);
    h_nl();
}

static int find_change(const Gv3BdChange *chg, u32 n, const wchar_t *suffix, u32 kind)
{
    u32 i, sl, pl;
    sl = h_wlen(suffix);
    for (i = 0; i < n; i++) {
        pl = h_wlen(chg[i].path);
        if (pl < sl)
            continue;
        if (chg[i].kind != kind)
            continue;
        {
            u32 k, ok = 1;
            for (k = 0; k < sl; k++) {
                wchar_t a = chg[i].path[pl - sl + k];
                wchar_t b = suffix[k];
                if (a >= L'A' && a <= L'Z')
                    a = (wchar_t)(a + 32);
                if (b >= L'A' && b <= L'Z')
                    b = (wchar_t)(b + 32);
                if (a != b)
                    ok = 0;
            }
            if (ok)
                return 1;
        }
    }
    return 0;
}

void bd02_entry(void)
{
    wchar_t pa[GV3_BD_PATH_CCH], pb[GV3_BD_PATH_CCH], pc[GV3_BD_PATH_CCH];
    wchar_t palpha[GV3_BD_PATH_CCH], pbeta[GV3_BD_PATH_CCH], pgamma[GV3_BD_PATH_CCH];
    u8 empty_hash[32], abc_hash[32], ha[32], hb[32], hc[32], href[32];
    u64 sa = 0, sb = 0, sc = 0, ma = 0, mb = 0, mc = 0;
    u32 ngroups = 0, ndups = 0, removed = 0, nchg = 0, i;
    int eq = 0, rc;
    static const u8 empty_ref[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    static const u8 abc_ref[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    static const char payload[] = "identical-content-payload";
    static const char unique[] = "unique-content-payload";

    g_fail = 0;
    g_logn = 0;
    g_log[0] = 0;
    h_cat("BD02_HARNESS\r\n");
    h_cat("TASK_ID=BD02\r\n");
    h_cat("CASE=BD-A03\r\n");

    check(h_mkdir(L"E:\\rawrxd_build_tmp\\bigdaddyg2"), "mkdir_bigdaddyg2");
    check(h_mkdir(OUT_DIR), "mkdir_bd02");
    check(h_mkdir(FIX_DUP), "mkdir_fixture_dup");
    check(h_mkdir(FIX_CHG), "mkdir_fixture_chg");

    rc = gv3_bd_hash_bytes("", 0, empty_hash);
    check(rc == GV3_BD_OK && gv3_bd_same_hash(empty_hash, empty_ref), "sha256_empty_matches_gv3_sha");
    emit_hex("SHA256_EMPTY", empty_hash);
    rc = gv3_bd_hash_bytes("abc", 3, abc_hash);
    check(rc == GV3_BD_OK && gv3_bd_same_hash(abc_hash, abc_ref), "sha256_abc_matches_gv3_sha");
    emit_hex("SHA256_ABC", abc_hash);
    gv_sha("abc", 3, href);
    check(gv3_bd_same_hash(abc_hash, href), "hash_bytes_reuses_gv_sha");

    check(h_join(pa, GV3_BD_PATH_CCH, FIX_DUP, L"a.txt"), "join_a");
    check(h_join(pb, GV3_BD_PATH_CCH, FIX_DUP, L"b.txt"), "join_b");
    check(h_join(pc, GV3_BD_PATH_CCH, FIX_DUP, L"c.txt"), "join_c");
    check(h_write_file(pa, payload), "write_a");
    check(h_write_file(pb, payload), "write_b");
    check(h_write_file(pc, unique), "write_c");

    check(gv3_bd_hash_file(pa, ha, &sa, &ma) == GV3_BD_OK, "hash_a");
    check(gv3_bd_hash_file(pb, hb, &sb, &mb) == GV3_BD_OK, "hash_b");
    check(gv3_bd_hash_file(pc, hc, &sc, &mc) == GV3_BD_OK, "hash_c");
    emit_hex("HASH_A", ha);
    emit_hex("HASH_B", hb);
    emit_hex("HASH_C", hc);
    check(gv3_bd_same_hash(ha, hb), "identical_files_same_hash");
    check(!gv3_bd_same_hash(ha, hc), "distinct_files_different_hash");
    check(sa == sb && sa != sc, "identical_files_same_size");
    rc = gv3_bd_files_equal(pa, pb, &eq);
    check(rc == GV3_BD_OK && eq, "identical_files_byte_equal");
    rc = gv3_bd_files_equal(pa, pc, &eq);
    check(rc == GV3_BD_OK && !eq, "distinct_files_not_byte_equal");

    gv3_bd_index_clear(&g_ix);
    check(gv3_bd_index_dir(&g_ix, FIX_DUP) == GV3_BD_OK, "index_dup_dir");
    check(g_ix.n == 3, "index_three_files");
    check(gv3_bd_find_dups(&g_ix, g_groups, GV3_BD_MAX_FILES, &ngroups, &ndups) == GV3_BD_OK, "find_dups");
    h_cat("DUP_GROUPS=");
    h_u32(ngroups);
    h_nl();
    h_cat("DUP_FILES=");
    h_u32(ndups);
    h_nl();
    check(ngroups == 1 && ndups == 1, "detect_one_duplicate_group");
    check(g_groups[0].count == 2, "duplicate_group_has_two_members");

    check(gv3_bd_dedup(&g_ix, &removed) == GV3_BD_OK, "dedup_apply");
    h_cat("REMOVED=");
    h_u32(removed);
    h_nl();
    check(removed == 1, "dedup_removed_one_copy");
    check(g_ix.n == 2, "index_two_files_after_dedup");
    check(h_exists(pa) || h_exists(pb), "canonical_identical_copy_kept");
    check(!(h_exists(pa) && h_exists(pb)), "extra_identical_copy_deleted");
    check(h_exists(pc), "unique_file_kept");
    ngroups = 99;
    ndups = 99;
    check(gv3_bd_find_dups(&g_ix, g_groups, GV3_BD_MAX_FILES, &ngroups, &ndups) == GV3_BD_OK, "find_dups_after");
    check(ngroups == 0 && ndups == 0, "no_duplicates_remain");

    check(h_join(palpha, GV3_BD_PATH_CCH, FIX_CHG, L"alpha.txt"), "join_alpha");
    check(h_join(pbeta, GV3_BD_PATH_CCH, FIX_CHG, L"beta.txt"), "join_beta");
    check(h_join(pgamma, GV3_BD_PATH_CCH, FIX_CHG, L"gamma.txt"), "join_gamma");
    DeleteFileW(palpha);
    DeleteFileW(pbeta);
    DeleteFileW(pgamma);
    check(h_write_file(palpha, "alpha-v1"), "write_alpha_v1");
    check(h_write_file(pbeta, "beta-keep"), "write_beta");
    gv3_bd_index_clear(&g_prev);
    check(gv3_bd_index_dir(&g_prev, FIX_CHG) == GV3_BD_OK, "snapshot_prev");
    check(g_prev.n == 2, "prev_two_files");
    check(h_write_file(palpha, "alpha-v2-changed"), "write_alpha_v2");
    {
        u64 beta_mtime = 0;
        u8 beta_hash[32];
        u64 beta_size = 0;
        check(gv3_bd_hash_file(pbeta, beta_hash, &beta_size, &beta_mtime) == GV3_BD_OK, "hash_beta_before_touch");
        check(h_set_mtime(pbeta, beta_mtime + 10000000ull), "touch_beta_mtime");
    }
    check(h_write_file(pgamma, "gamma-new"), "write_gamma");
    gv3_bd_index_clear(&g_cur);
    check(gv3_bd_index_dir(&g_cur, FIX_CHG) == GV3_BD_OK, "snapshot_cur");
    check(g_cur.n == 3, "cur_three_files");
    check(gv3_bd_track(&g_prev, &g_cur, g_chg, GV3_BD_MAX_FILES * 2, &nchg) == GV3_BD_OK, "track_changes");
    h_cat("CHANGE_RECORDS=");
    h_u32(nchg);
    h_nl();
    for (i = 0; i < nchg; i++) {
        char hex[65];
        h_cat("CHANGE kind=");
        h_u32(g_chg[i].kind);
        h_cat(" size=");
        h_u32((u32)g_chg[i].new_size);
        h_cat(" hash=");
        gv3_bd_hash_hex(g_chg[i].new_hash, hex);
        h_cat(g_chg[i].kind == GV3_BD_CHG_REMOVED ? "removed" : hex);
        h_nl();
    }
    check(find_change(g_chg, nchg, L"alpha.txt", GV3_BD_CHG_CONTENT), "track_content_change");
    check(find_change(g_chg, nchg, L"beta.txt", GV3_BD_CHG_META), "track_mtime_change");
    check(find_change(g_chg, nchg, L"gamma.txt", GV3_BD_CHG_ADDED), "track_added_file");
    check(!find_change(g_chg, nchg, L"alpha.txt", GV3_BD_CHG_UNCHANGED), "alpha_not_unchanged");

    check(gv3_bd_hash_file(0, ha, 0, 0) == GV3_BD_ARGS, "reject_null_path");
    check(gv3_bd_index_add(0, pa) == GV3_BD_ARGS, "reject_null_index");
    check(h_eq("ok", "ok"), "harness_self_eq");

    h_cat("FAIL_COUNT=");
    h_u32(g_fail);
    h_nl();
    h_cat(g_fail ? "HARNESS=FAIL\r\n" : "HARNESS=PASS\r\n");
    h_cat("MIND_COMPLETION=NOT_CLAIMED\r\n");
    h_cat("CERTIFIED=0\r\n");
    h_cat("PROMOTE=0\r\n");
    h_cat("RELEASE=HELD\r\n");
    if (!write_log())
        g_fail++;
    ExitProcess(g_fail ? 1u : 0u);
}
