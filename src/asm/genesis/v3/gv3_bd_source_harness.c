/* Isolated Kernel32 harness for BD04 source intelligence. No CRT.
   Extracts from held-out fixtures, reconstructs BD-A06, independent oracle.
   Isolated PASS is not Mind completion. Not HumanEval parity. */
#include "gv3_bd_source.h"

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

void gv3_copy_bytes(void *d, const void *s, u64 n) { memcpy(d, s, n); }
void gv3_zero_bytes(void *d, u64 n) { memset(d, 0, n); }
u32 gv3_len_cstr(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
int gv3_eq_cstr(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
int gv3_ieq_cstr(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
        a++; b++;
    }
    return *a == *b;
}
int gv3_starts_cstr(const char *s, const char *p) {
    if (!s || !p) return 0;
    while (*p) { if (*s != *p) return 0; s++; p++; }
    return 1;
}
int gv3_isspace_ch(int c) { return c == 32 || c == 9 || c == 10 || c == 13; }
int gv3_isid0_ch(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
int gv3_isid_ch(int c) { return gv3_isid0_ch(c) || (c >= '0' && c <= '9'); }
int gv3_u64_cstr(const char *s, u64 *out) {
    u64 v = 0;
    int any = 0;
    if (!s || !out) return 0;
    while (*s >= '0' && *s <= '9') {
        any = 1;
        if (v > 18446744073709551615ULL / 10ULL) return 0;
        v = v * 10ULL + (u64)(*s - '0');
        s++;
    }
    if (!any || *s) return 0;
    *out = v;
    return 1;
}

static const char *OUT_DIR = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd04";
static const char *FIX_ROOT = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd04\\fixtures\\algo";
static const char *A06_PATH = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd04\\heldout\\a06_clamp.c";
static const char *SUM_PATH = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd04\\fixtures\\algo\\while_sum.c";
static const char *DEP_PATH = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd04\\fixtures\\algo\\uses_helper.c";
static const char *CRED_PATH = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd04\\excluded\\credentials.c";
static const char *BENCH_PATH = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd04\\excluded\\humaneval_answers.c";
static const char *RECEIPT = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd04\\RECEIPT.txt";
static const char *HEAD = "80226b7fdbdbe1c4a868308617a2c31d29a22e40";

static char g_log[16384];
static u32 g_logn;
static u32 g_fail;
static char g_receipt[12288];
static u32 g_rn;
static u8 g_hash_before[32];
static u8 g_hash_after[32];
static char g_hex_before[65];
static char g_hex_after[65];
static char g_raise[BD_SRC_RAISE];
static char g_algos[BD_SRC_LIST];
static char g_deps[BD_SRC_LIST];
static char g_prin[BD_SRC_LIST];
static char g_model[BD_SRC_LIST];

static const u32 SHA_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static u32 sha_ror(u32 x, u32 n) { return (x >> n) | (x << (32u - n)); }

static void sha256(const u8 *data, u32 n, u8 out[32])
{
    u32 h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    u8 block[64];
    u32 i, used = 0, total = n, w[64], v[8], t1, t2;
    const u8 *p = data;
    while (n >= 64 || used) {
        if (!used && n >= 64) {
            for (i = 0; i < 64; i++) block[i] = p[i];
            p += 64; n -= 64;
        } else {
            while (n && used < 64) { block[used++] = *p++; n--; }
            if (used < 64) break;
            used = 0;
        }
        for (i = 0; i < 16; i++)
            w[i] = ((u32)block[i * 4] << 24) | ((u32)block[i * 4 + 1] << 16) | ((u32)block[i * 4 + 2] << 8) | block[i * 4 + 3];
        for (i = 16; i < 64; i++)
            w[i] = w[i - 16] + w[i - 7] + (sha_ror(w[i - 15], 7) ^ sha_ror(w[i - 15], 18) ^ (w[i - 15] >> 3)) +
                   (sha_ror(w[i - 2], 17) ^ sha_ror(w[i - 2], 19) ^ (w[i - 2] >> 10));
        for (i = 0; i < 8; i++) v[i] = h[i];
        for (i = 0; i < 64; i++) {
            t1 = v[7] + (sha_ror(v[4], 6) ^ sha_ror(v[4], 11) ^ sha_ror(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + SHA_K[i] + w[i];
            t2 = (sha_ror(v[0], 2) ^ sha_ror(v[0], 13) ^ sha_ror(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1; v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
        }
        for (i = 0; i < 8; i++) h[i] += v[i];
        if (!n && used == 0) break;
    }
    used = total & 63u;
    for (i = 0; i < used; i++) block[i] = data[total - used + i];
    block[used++] = 0x80;
    if (used > 56) {
        while (used < 64) block[used++] = 0;
        for (i = 0; i < 16; i++)
            w[i] = ((u32)block[i * 4] << 24) | ((u32)block[i * 4 + 1] << 16) | ((u32)block[i * 4 + 2] << 8) | block[i * 4 + 3];
        for (i = 16; i < 64; i++)
            w[i] = w[i - 16] + w[i - 7] + (sha_ror(w[i - 15], 7) ^ sha_ror(w[i - 15], 18) ^ (w[i - 15] >> 3)) +
                   (sha_ror(w[i - 2], 17) ^ sha_ror(w[i - 2], 19) ^ (w[i - 2] >> 10));
        for (i = 0; i < 8; i++) v[i] = h[i];
        for (i = 0; i < 64; i++) {
            t1 = v[7] + (sha_ror(v[4], 6) ^ sha_ror(v[4], 11) ^ sha_ror(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + SHA_K[i] + w[i];
            t2 = (sha_ror(v[0], 2) ^ sha_ror(v[0], 13) ^ sha_ror(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1; v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
        }
        for (i = 0; i < 8; i++) h[i] += v[i];
        used = 0;
    }
    while (used < 56) block[used++] = 0;
    {
        u64 bits = (u64)total * 8u;
        for (i = 0; i < 8; i++) block[56 + i] = (u8)(bits >> (56 - 8 * i));
    }
    for (i = 0; i < 16; i++)
        w[i] = ((u32)block[i * 4] << 24) | ((u32)block[i * 4 + 1] << 16) | ((u32)block[i * 4 + 2] << 8) | block[i * 4 + 3];
    for (i = 16; i < 64; i++)
        w[i] = w[i - 16] + w[i - 7] + (sha_ror(w[i - 15], 7) ^ sha_ror(w[i - 15], 18) ^ (w[i - 15] >> 3)) +
               (sha_ror(w[i - 2], 17) ^ sha_ror(w[i - 2], 19) ^ (w[i - 2] >> 10));
    for (i = 0; i < 8; i++) v[i] = h[i];
    for (i = 0; i < 64; i++) {
        t1 = v[7] + (sha_ror(v[4], 6) ^ sha_ror(v[4], 11) ^ sha_ror(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + SHA_K[i] + w[i];
        t2 = (sha_ror(v[0], 2) ^ sha_ror(v[0], 13) ^ sha_ror(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1; v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) h[i] += v[i];
    for (i = 0; i < 32; i++) out[i] = (u8)(h[i / 4] >> (24 - 8 * (i % 4)));
}

static void hex32(const u8 *d, char *out)
{
    static const char *xd = "0123456789ABCDEF";
    u32 i;
    for (i = 0; i < 32; i++) {
        out[i * 2] = xd[d[i] >> 4];
        out[i * 2 + 1] = xd[d[i] & 15];
    }
    out[64] = 0;
}

static int hash_file(const char *path, u8 out[32])
{
    HANDLE h;
    DWORD got = 0, n = 0;
    u8 buf[4096];
    u8 *all;
    u32 cap = 65536, used = 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    all = (u8 *)VirtualAlloc(0, cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!all) { CloseHandle(h); return 0; }
    for (;;) {
        if (!ReadFile(h, buf, sizeof buf, &got, 0)) { VirtualFree(all, 0, MEM_RELEASE); CloseHandle(h); return 0; }
        if (!got) break;
        if (used + got > cap) { VirtualFree(all, 0, MEM_RELEASE); CloseHandle(h); return 0; }
        memcpy(all + used, buf, got);
        used += got;
        n += got;
    }
    CloseHandle(h);
    sha256(all, used, out);
    VirtualFree(all, 0, MEM_RELEASE);
    (void)n;
    return 1;
}

static void h_cat(char *d, u32 cap, u32 *n, const char *s)
{
    while (s && *s && *n + 1u < cap) d[(*n)++] = *s++;
    if (d && cap) d[*n] = 0;
}

static void log_cat(const char *s) { h_cat(g_log, sizeof g_log, &g_logn, s); }
static void rec_cat(const char *s) { h_cat(g_receipt, sizeof g_receipt, &g_rn, s); }

static void cat_u32(char *d, u32 cap, u32 *n, u32 v)
{
    char t[12];
    u32 i = 11;
    t[i] = 0;
    if (!v) t[--i] = '0';
    while (v) { t[--i] = (char)('0' + (v % 10u)); v /= 10u; }
    h_cat(d, cap, n, t + i);
}

static void cat_i64(char *d, u32 cap, u32 *n, i64 v)
{
    if (v < 0) { h_cat(d, cap, n, "-"); cat_u32(d, cap, n, (u32)(-(v + 1)) + 1u); }
    else cat_u32(d, cap, n, (u32)v);
}

static void check(int ok, const char *name)
{
    log_cat(ok ? "PASS " : "FAIL ");
    log_cat(name);
    log_cat("\n");
    rec_cat(ok ? "PASS " : "FAIL ");
    rec_cat(name);
    rec_cat("\r\n");
    if (!ok) g_fail++;
}

static int has_line(const char *list, const char *item)
{
    u32 i = 0, j;
    if (!list || !item) return 0;
    while (list[i]) {
        j = 0;
        while (list[i + j] && list[i + j] != '\n' && item[j] && list[i + j] == item[j]) j++;
        if (!item[j] && (list[i + j] == 0 || list[i + j] == '\n')) return 1;
        while (list[i] && list[i] != '\n') i++;
        if (list[i] == '\n') i++;
    }
    return 0;
}

static int write_file(const char *path, const char *data, u32 n)
{
    HANDLE h;
    DWORD wr = 0;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!WriteFile(h, data, n, &wr, 0) || wr != n) { CloseHandle(h); return 0; }
    return CloseHandle(h) ? 1 : 0;
}

static i64 oracle_clamp(i64 x, i64 lo, i64 hi)
{
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

static i64 oracle_while_sum(i64 n)
{
    i64 s = 0, i = 0;
    while (i < n) { s = s + i; i = i + 1; }
    return s;
}

void bd_source_entry(void)
{
    static char found[BD_SRC_PATH];
    static char src[BD_SRC_TEXT];
    static SemGraph g;
    static AixdIr ir, ir_sum;
    static GdRec rec;
    u32 hits = 0, n = 0, nalgo = 0, ndep = 0, nprin = 0, nmodel = 0;
    i64 got = 0, args[3];
    int rc;

    g_logn = 0; g_fail = 0; g_rn = 0;
    g_log[0] = 0; g_receipt[0] = 0;
    write_file("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd04\\crumb.txt", "START\n", 6);
    log_cat("BD04_SOURCE_HARNESS\n");
    rec_cat("TASK_ID=BD04\r\nOWNER=BD04 Source intelligence\r\nROLE=BACKGROUND_WORKER\r\n");
    rec_cat("REPO=F:\\rawrxd\r\nBRANCH=codex/genesis-native-push\r\nHEAD=");
    rec_cat(HEAD);
    rec_cat("\r\nMOTD_ACK=1\r\nCOMMIT=0\r\nPUSH=0\r\nPROMOTE=0\r\nCERTIFIED=0\r\nRELEASE=HELD\r\n");
    rec_cat("TIP_CLIMB=HOLD\r\nSOURCE_FILES=READ_ONLY\r\nKERNEL32_ONLY=1\r\n");
    rec_cat("ISOLATED_PASS_NE_MIND_COMPLETION=1\r\nHUMANEVAL_PARITY=NOT_CLAIMED\r\n");
    rec_cat("CMAKE_MIND_WIRING=NOT_RUN\r\n");

    check(hash_file(A06_PATH, g_hash_before), "hash_a06_before");
    hex32(g_hash_before, g_hex_before);

    check(gv3_bd_source_index(FIX_ROOT) == SEM_OK, "repo_index_fixtures");
    rec_cat("REPO_FILES="); cat_u32(g_receipt, sizeof g_receipt, &g_rn, gv3_bd_source_files()); rec_cat("\r\n");
    rec_cat("REPO_SYMBOLS="); cat_u32(g_receipt, sizeof g_receipt, &g_rn, gv3_bd_source_symbols()); rec_cat("\r\n");
    check(gv3_bd_source_files() >= 3, "fixture_file_count");
    check(gv3_bd_source_find("bd_while_sum", found, sizeof found, &hits) == SEM_OK && hits >= 1, "repo_find_while_sum");
    check(gv3_bd_source_find("bd_scale_add", found, sizeof found, &hits) == SEM_OK && hits >= 1, "repo_find_scale_add");

    check(gv3_bd_source_banned_path(CRED_PATH) == 1, "ban_credentials_path");
    check(gv3_bd_source_banned_path(BENCH_PATH) == 1, "ban_benchmark_path");
    check(gv3_bd_source_read(CRED_PATH, src, sizeof src, &n) != SEM_OK, "refuse_credentials_read");
    check(gv3_bd_source_read(BENCH_PATH, src, sizeof src, &n) != SEM_OK, "refuse_benchmark_read");
    check(gv3_bd_source_index(CRED_PATH) != SEM_OK, "refuse_credentials_index");

    check(gv3_bd_source_read(A06_PATH, src, sizeof src, &n) == SEM_OK && n > 0, "read_heldout_a06");
    check(gv3_bd_source_parse(src, &g) == SEM_OK, "parse_a06_clamp");
    rc = gv3_bd_source_algorithms(&g, g_algos, sizeof g_algos, &nalgo);
    check(rc == SEM_OK && has_line(g_algos, "algorithm branch_select"), "extract_branch_select");
    rc = gv3_bd_source_principles(&g, g_prin, sizeof g_prin, &nprin);
    check(rc == SEM_OK && nprin >= 4, "extract_principles");
    check(has_line(g_prin, "principle source_read_only"), "principle_read_only");

    check(gv3_bd_source_read(DEP_PATH, src, sizeof src, &n) == SEM_OK, "read_deps_fixture");
    check(gv3_bd_source_parse(src, &g) == SEM_OK, "parse_deps_fixture");
    rc = gv3_bd_source_deps(src, &g, g_deps, sizeof g_deps, &ndep);
    check(rc == SEM_OK && has_line(g_deps, "include:helper.h"), "extract_include_dep");
    check(has_line(g_deps, "call:bd_inc"), "extract_call_dep");

    memset(&rec, 0, sizeof rec);
    rec.architecture[0] = 'l'; rec.architecture[1] = 'l'; rec.architecture[2] = 'a'; rec.architecture[3] = 'm'; rec.architecture[4] = 'a';
    rec.n_embed = 1; rec.embd = 8; rec.n_attn = 1; rec.heads = 4; rec.n_ffn = 1; rec.n_norm = 1; rec.n_out = 1; rec.vocab = 32;
    rc = gv3_bd_source_model_algorithms(&rec, g_model, sizeof g_model, &nmodel);
    check(rc == SEM_OK && nmodel >= 1 && rec.procedures >= 1, "reuse_algorithm_extract");
    check(rec.procedures >= 1, "algorithm_extract_procedure_count");

    check(gv3_bd_source_reconstruct(A06_PATH, "bd_a06_clamp", &ir, g_raise, sizeof g_raise) == SEM_OK, "reconstruct_bd_a06");
    check(g_raise[0] == 'a' && g_raise[1] == 'i' && g_raise[2] == 'x' && g_raise[3] == 'd', "raise_aixd_ir");
    args[0] = -5; args[1] = 0; args[2] = 10;
    rc = gv3_bd_source_eval(&ir, args, 3, &got);
    check(rc == SEM_OK, "eval_a06_low");
    check(rc == SEM_OK && got == oracle_clamp(-5, 0, 10), "independent_a06_low");
    rec_cat("A06_LOW_GOT="); cat_i64(g_receipt, sizeof g_receipt, &g_rn, got); rec_cat("\r\n");
    rec_cat("A06_LOW_ORACLE="); cat_i64(g_receipt, sizeof g_receipt, &g_rn, oracle_clamp(-5, 0, 10)); rec_cat("\r\n");
    args[0] = 7; args[1] = 0; args[2] = 10;
    rc = gv3_bd_source_eval(&ir, args, 3, &got);
    check(rc == SEM_OK && got == oracle_clamp(7, 0, 10), "independent_a06_mid");
    args[0] = 99; args[1] = 0; args[2] = 10;
    rc = gv3_bd_source_eval(&ir, args, 3, &got);
    check(rc == SEM_OK && got == oracle_clamp(99, 0, 10), "independent_a06_high");
    rec_cat("A06_HIGH_GOT="); cat_i64(g_receipt, sizeof g_receipt, &g_rn, got); rec_cat("\r\n");
    rec_cat("A06_HIGH_ORACLE="); cat_i64(g_receipt, sizeof g_receipt, &g_rn, oracle_clamp(99, 0, 10)); rec_cat("\r\n");

    check(gv3_bd_source_reconstruct(SUM_PATH, "bd_while_sum", &ir_sum, 0, 0) == SEM_OK, "reconstruct_while_sum");
    args[0] = 5;
    rc = gv3_bd_source_eval(&ir_sum, args, 1, &got);
    check(rc == SEM_OK && got == oracle_while_sum(5), "independent_while_sum");
    rec_cat("WHILE_SUM_GOT="); cat_i64(g_receipt, sizeof g_receipt, &g_rn, got); rec_cat("\r\n");
    rec_cat("WHILE_SUM_ORACLE="); cat_i64(g_receipt, sizeof g_receipt, &g_rn, oracle_while_sum(5)); rec_cat("\r\n");

    check(hash_file(A06_PATH, g_hash_after), "hash_a06_after");
    hex32(g_hash_after, g_hex_after);
    check(g_hex_before[0] && gv3_eq_cstr(g_hex_before, g_hex_after), "source_unchanged_readonly");
    rec_cat("A06_SHA256_BEFORE="); rec_cat(g_hex_before); rec_cat("\r\n");
    rec_cat("A06_SHA256_AFTER="); rec_cat(g_hex_after); rec_cat("\r\n");
    rec_cat("ALGORITHMS=\r\n"); rec_cat(g_algos);
    rec_cat("DEPS=\r\n"); rec_cat(g_deps);
    rec_cat("PRINCIPLES=\r\n"); rec_cat(g_prin);
    rec_cat("MODEL_ALGORITHMS=\r\n"); rec_cat(g_model);
    rec_cat("RAISE=\r\n"); rec_cat(g_raise);
    rec_cat("FAIL_COUNT="); cat_u32(g_receipt, sizeof g_receipt, &g_rn, g_fail); rec_cat("\r\n");
    rec_cat("HARNESS_RESULT="); rec_cat(g_fail ? "FAIL" : "PASS"); rec_cat("\r\n");
    rec_cat("BD-A06="); rec_cat(g_fail ? "FAIL" : "PASS"); rec_cat("\r\n");
    rec_cat("MIND_COMPLETION=NOT_CLAIMED\r\n");
    rec_cat("NOT_RUN=CMake wiring,Mind wiring,canonical genesis.exe,official HumanEval\r\n");

    log_cat("FAIL_COUNT=");
    cat_u32(g_log, sizeof g_log, &g_logn, g_fail);
    log_cat("\n");
    write_file("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd04\\harness_out.txt", g_log, g_logn);
    write_file(RECEIPT, g_receipt, g_rn);
    (void)OUT_DIR;
    ExitProcess(g_fail ? 1u : 0u);
}
