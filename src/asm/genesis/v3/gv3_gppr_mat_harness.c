/* Isolated Kernel32 acceptance harness for GPPR material-map synthesis.
   Freestanding C, no CRT. Hashes map bytes with SHA-256. Does not claim
   photorealistic rendering or a complete GPPR pipeline.
*/
#include "gv3_gppr_mat.h"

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

enum { H_LOG = 65536, H_PATH = 260 };

static u32 g_fail;
static char g_log[H_LOG];
static u32 g_logn;
static char g_root[] = "E:\\rawrxd_build_tmp\\gppr\\mat\\";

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

static int h_cat_u32(char *d, u32 cap, u32 *n, u32 v)
{
    char t[12];
    u32 i = 11;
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

static int h_cat_hex64(char *d, u32 cap, u32 *n, u64 v)
{
    char t[17];
    u32 i;
    t[16] = 0;
    for (i = 0; i < 16u; i++) {
        u32 nib = (u32)((v >> ((15u - i) * 4u)) & 15u);
        t[i] = (char)(nib < 10u ? '0' + nib : 'a' + (nib - 10u));
    }
    return h_cat(d, cap, n, t);
}

static int h_cat_sha(char *d, u32 cap, u32 *n, const u8 *sha)
{
    char t[65];
    u32 i;
    t[64] = 0;
    for (i = 0; i < 32u; i++) {
        u32 hi = (sha[i] >> 4) & 15u;
        u32 lo = sha[i] & 15u;
        t[i * 2u] = (char)(hi < 10u ? '0' + hi : 'a' + (hi - 10u));
        t[i * 2u + 1u] = (char)(lo < 10u ? '0' + lo : 'a' + (lo - 10u));
    }
    return h_cat(d, cap, n, t);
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

static int h_write(const char *path, const void *data, u32 len)
{
    HANDLE h;
    DWORD wr = 0;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (len && (!WriteFile(h, data, len, &wr, 0) || wr != len)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int h_mkdir(const char *path)
{
    if (CreateDirectoryA(path, 0))
        return 1;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

static u32 rotr(u32 x, u32 n)
{
    return (x >> n) | (x << (32u - n));
}

static void sha256(const u8 *data, u32 len, u8 out[32])
{
    static const u32 K[64] = {
        0x428A2F98u, 0x71374491u, 0xB5C0FBCFu, 0xE9B5DBA5u, 0x3956C25Bu, 0x59F111F1u, 0x923F82A4u, 0xAB1C5ED5u,
        0xD807AA98u, 0x12835B01u, 0x243185BEu, 0x550C7DC3u, 0x72BE5D74u, 0x80DEB1FEu, 0x9BDC06A7u, 0xC19BF174u,
        0xE49B69C1u, 0xEFBE4786u, 0x0FC19DC6u, 0x240CA1CCu, 0x2DE92C6Fu, 0x4A7484AAu, 0x5CB0A9DCu, 0x76F988DAu,
        0x983E5152u, 0xA831C66Du, 0xB00327C8u, 0xBF597FC7u, 0xC6E00BF3u, 0xD5A79147u, 0x06CA6351u, 0x14292967u,
        0x27B70A85u, 0x2E1B2138u, 0x4D2C6DFCu, 0x53380D13u, 0x650A7354u, 0x766A0ABBu, 0x81C2C92Eu, 0x92722C85u,
        0xA2BFE8A1u, 0xA81A664Bu, 0xC24B8B70u, 0xC76C51A3u, 0xD192E819u, 0xD6990624u, 0xF40E3585u, 0x106AA070u,
        0x19A4C116u, 0x1E376C08u, 0x2748774Cu, 0x34B0BCB5u, 0x391C0CB3u, 0x4ED8AA4Au, 0x5B9CCA4Fu, 0x682E6FF3u,
        0x748F82EEu, 0x78A5636Fu, 0x84C87814u, 0x8CC70208u, 0x90BEFFFAu, 0xA4506CEBu, 0xBEF9A3F7u, 0xC67178F2u};
    u32 h[8] = {0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au, 0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};
    u8 block[64];
    u32 w[64];
    u32 i, off, nblk, rem;
    u64 bits;
    u32 a, b, c, d, e, f, g, hh, t1, t2, s0, s1;

    bits = (u64)len * 8ull;
    nblk = len / 64u;
    rem = len % 64u;
    for (off = 0; off < nblk; off++) {
        const u8 *p = data + off * 64u;
        for (i = 0; i < 16u; i++)
            w[i] = ((u32)p[i * 4u] << 24) | ((u32)p[i * 4u + 1u] << 16) | ((u32)p[i * 4u + 2u] << 8) | (u32)p[i * 4u + 3u];
        for (i = 16u; i < 64u; i++) {
            s0 = rotr(w[i - 15u], 7u) ^ rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
            s1 = rotr(w[i - 2u], 17u) ^ rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }
        a = h[0];
        b = h[1];
        c = h[2];
        d = h[3];
        e = h[4];
        f = h[5];
        g = h[6];
        hh = h[7];
        for (i = 0; i < 64u; i++) {
            s1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
            t1 = hh + s1 + ((e & f) ^ ((~e) & g)) + K[i] + w[i];
            s0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
            t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
    h_zero(block, 64);
    for (i = 0; i < rem; i++)
        block[i] = data[nblk * 64u + i];
    block[rem] = 0x80u;
    if (rem >= 56u) {
        for (i = 0; i < 16u; i++)
            w[i] = ((u32)block[i * 4u] << 24) | ((u32)block[i * 4u + 1u] << 16) | ((u32)block[i * 4u + 2u] << 8) |
                   (u32)block[i * 4u + 3u];
        for (i = 16u; i < 64u; i++) {
            s0 = rotr(w[i - 15u], 7u) ^ rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
            s1 = rotr(w[i - 2u], 17u) ^ rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }
        a = h[0];
        b = h[1];
        c = h[2];
        d = h[3];
        e = h[4];
        f = h[5];
        g = h[6];
        hh = h[7];
        for (i = 0; i < 64u; i++) {
            s1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
            t1 = hh + s1 + ((e & f) ^ ((~e) & g)) + K[i] + w[i];
            s0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
            t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
        h_zero(block, 64);
    }
    block[56] = (u8)(bits >> 56);
    block[57] = (u8)(bits >> 48);
    block[58] = (u8)(bits >> 40);
    block[59] = (u8)(bits >> 32);
    block[60] = (u8)(bits >> 24);
    block[61] = (u8)(bits >> 16);
    block[62] = (u8)(bits >> 8);
    block[63] = (u8)bits;
    for (i = 0; i < 16u; i++)
        w[i] = ((u32)block[i * 4u] << 24) | ((u32)block[i * 4u + 1u] << 16) | ((u32)block[i * 4u + 2u] << 8) |
               (u32)block[i * 4u + 3u];
    for (i = 16u; i < 64u; i++) {
        s0 = rotr(w[i - 15u], 7u) ^ rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        s1 = rotr(w[i - 2u], 17u) ^ rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    a = h[0];
    b = h[1];
    c = h[2];
    d = h[3];
    e = h[4];
    f = h[5];
    g = h[6];
    hh = h[7];
    for (i = 0; i < 64u; i++) {
        s1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
        t1 = hh + s1 + ((e & f) ^ ((~e) & g)) + K[i] + w[i];
        s0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
        t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
    for (i = 0; i < 8u; i++) {
        out[i * 4u] = (u8)(h[i] >> 24);
        out[i * 4u + 1u] = (u8)(h[i] >> 16);
        out[i * 4u + 2u] = (u8)(h[i] >> 8);
        out[i * 4u + 3u] = (u8)h[i];
    }
}

static int sha_eq(const u8 *a, const u8 *b)
{
    u32 i;
    for (i = 0; i < 32u; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static int make_path(char *out, u32 cap, const char *kind, u32 seed, const char *map)
{
    u32 n = 0;
    out[0] = 0;
    if (!h_cat(out, cap, &n, g_root))
        return 0;
    if (!h_cat(out, cap, &n, kind))
        return 0;
    if (!h_cat(out, cap, &n, "_s"))
        return 0;
    if (!h_cat_u32(out, cap, &n, seed))
        return 0;
    if (!h_cat(out, cap, &n, "_"))
        return 0;
    if (!h_cat(out, cap, &n, map))
        return 0;
    if (!h_cat(out, cap, &n, ".ppm"))
        return 0;
    return 1;
}

static void log_sha(const char *kind, u32 seed, const char *map, const u8 *sha)
{
    char line[192];
    u32 n = 0;
    line[0] = 0;
    h_cat(line, sizeof line, &n, "SHA256 ");
    h_cat(line, sizeof line, &n, kind);
    h_cat(line, sizeof line, &n, " seed=");
    h_cat_u32(line, sizeof line, &n, seed);
    h_cat(line, sizeof line, &n, " ");
    h_cat(line, sizeof line, &n, map);
    h_cat(line, sizeof line, &n, " ");
    h_cat_sha(line, sizeof line, &n, sha);
    h_emit(line);
    h_emit("\r\n");
}

static void log_fnv(const char *kind, u32 seed, const Gv3GpprMatHash *h)
{
    char line[192];
    u32 n = 0;
    line[0] = 0;
    h_cat(line, sizeof line, &n, "FNV64 ");
    h_cat(line, sizeof line, &n, kind);
    h_cat(line, sizeof line, &n, " seed=");
    h_cat_u32(line, sizeof line, &n, seed);
    h_cat(line, sizeof line, &n, " set=");
    h_cat_hex64(line, sizeof line, &n, h->set);
    h_emit(line);
    h_emit("\r\n");
}

static u32 mean_albedo(const Gv3MatBuf *b)
{
    u32 x, y, r, g, bl;
    u64 sum = 0;
    u32 n = 0;
    for (y = 0; y < b->h; y++) {
        for (x = 0; x < b->w; x++) {
            if (gv3_mat_pixel(b, x, y, &r, &g, &bl) != GV3_MAT_OK)
                return 0;
            sum += r + g + bl;
            n += 3u;
        }
    }
    return n ? (u32)(sum / n) : 0;
}

static u32 mean_gray(const Gv3TexBuf *b)
{
    u32 i;
    u64 sum = 0;
    if (!b->px || !b->bytes)
        return 0;
    for (i = 0; i < b->bytes; i++)
        sum += b->px[i];
    return (u32)(sum / b->bytes);
}

static int write_maps(const char *kind, u32 seed, const Gv3GpprMatMaps *maps)
{
    char path[H_PATH];
    if (!make_path(path, H_PATH, kind, seed, "albedo") ||
        gv3_gppr_mat_write_ppm_rgb(path, &maps->albedo) != GV3_GPPR_MAT_OK)
        return 0;
    if (!make_path(path, H_PATH, kind, seed, "roughness") ||
        gv3_gppr_mat_write_ppm_gray(path, &maps->roughness) != GV3_GPPR_MAT_OK)
        return 0;
    if (!make_path(path, H_PATH, kind, seed, "metallic") ||
        gv3_gppr_mat_write_ppm_gray(path, &maps->metallic) != GV3_GPPR_MAT_OK)
        return 0;
    if (!make_path(path, H_PATH, kind, seed, "normal") ||
        gv3_gppr_mat_write_ppm_rgb(path, &maps->normal) != GV3_GPPR_MAT_OK)
        return 0;
    if (!make_path(path, H_PATH, kind, seed, "displacement") ||
        gv3_gppr_mat_write_ppm_gray(path, &maps->displacement) != GV3_GPPR_MAT_OK)
        return 0;
    return 1;
}

static int hash_maps_sha(const Gv3GpprMatMaps *maps, u8 albedo[32], u8 rough[32], u8 metal[32], u8 nrm[32], u8 disp[32])
{
    if (!maps->albedo.px || !maps->roughness.px || !maps->metallic.px || !maps->normal.px || !maps->displacement.px)
        return 0;
    sha256(maps->albedo.px, maps->albedo.bytes, albedo);
    sha256(maps->roughness.px, maps->roughness.bytes, rough);
    sha256(maps->metallic.px, maps->metallic.bytes, metal);
    sha256(maps->normal.px, maps->normal.bytes, nrm);
    sha256(maps->displacement.px, maps->displacement.bytes, disp);
    return 1;
}

static int run_kind_seed(u32 kind, u32 seed, u8 setsha[32], int write)
{
    Gv3GpprMatDesc d;
    Gv3GpprMatMaps a, b;
    Gv3GpprMatHash ha, hb;
    u8 aA[32], aR[32], aM[32], aN[32], aD[32];
    u8 bA[32], bR[32], bM[32], bN[32], bD[32];
    const char *name = gv3_gppr_mat_kind_name(kind);
    char tag[96];
    u32 n = 0;
    u8 concat[160];

    gv3_gppr_mat_maps_zero(&a);
    gv3_gppr_mat_maps_zero(&b);
    if (!name)
        return 0;
    if (gv3_gppr_mat_desc_default(kind, seed, &d) != GV3_GPPR_MAT_OK)
        return 0;
    if (gv3_gppr_mat_generate(&d, 64u, 64u, &a) != GV3_GPPR_MAT_OK)
        return 0;
    if (gv3_gppr_mat_generate(&d, 64u, 64u, &b) != GV3_GPPR_MAT_OK) {
        gv3_gppr_mat_maps_destroy(&a);
        return 0;
    }
    if (!hash_maps_sha(&a, aA, aR, aM, aN, aD) || !hash_maps_sha(&b, bA, bR, bM, bN, bD)) {
        gv3_gppr_mat_maps_destroy(&a);
        gv3_gppr_mat_maps_destroy(&b);
        return 0;
    }
    if (gv3_gppr_mat_hash_maps(&a, &ha) != GV3_GPPR_MAT_OK || gv3_gppr_mat_hash_maps(&b, &hb) != GV3_GPPR_MAT_OK) {
        gv3_gppr_mat_maps_destroy(&a);
        gv3_gppr_mat_maps_destroy(&b);
        return 0;
    }
    tag[0] = 0;
    h_cat(tag, sizeof tag, &n, name);
    h_cat(tag, sizeof tag, &n, "_seed_");
    h_cat_u32(tag, sizeof tag, &n, seed);
    h_cat(tag, sizeof tag, &n, "_stable");
    if (sha_eq(aA, bA) && sha_eq(aR, bR) && sha_eq(aM, bM) && sha_eq(aN, bN) && sha_eq(aD, bD) && ha.set == hb.set)
        h_pass(tag);
    else
        h_fail(tag);

    log_sha(name, seed, "albedo", aA);
    log_sha(name, seed, "roughness", aR);
    log_sha(name, seed, "metallic", aM);
    log_sha(name, seed, "normal", aN);
    log_sha(name, seed, "displacement", aD);
    log_fnv(name, seed, &ha);

    memcpy(concat, aA, 32);
    memcpy(concat + 32, aR, 32);
    memcpy(concat + 64, aM, 32);
    memcpy(concat + 96, aN, 32);
    memcpy(concat + 128, aD, 32);
    sha256(concat, 160, setsha);

    if (write && !write_maps(name, seed, &a)) {
        h_fail("write_ppm");
        gv3_gppr_mat_maps_destroy(&a);
        gv3_gppr_mat_maps_destroy(&b);
        return 0;
    }
    gv3_gppr_mat_maps_destroy(&a);
    gv3_gppr_mat_maps_destroy(&b);
    return 1;
}

static int harness_run(void)
{
    Gv3GpprMatDesc d;
    Gv3GpprMatMaps maps;
    u32 kind = 0;
    u32 kinds[5];
    u32 seeds[2];
    u32 i;
    u8 sha_a[5][32];
    u8 sha_b[5][32];
    u32 dry_alb, wet_alb, dry_rgh, wet_rgh;
    Gv3GpprMatMaps dry, wetm;
    char report[] = "E:\\rawrxd_build_tmp\\gppr\\mat\\harness_out.txt";

    g_fail = 0;
    g_logn = 0;
    g_log[0] = 0;
    h_emit("GPPR_MAT_HARNESS\r\n");
    h_emit("PHOTOREAL_CLAIMED=0\r\n");
    h_emit("RENDERER_CLAIMED=0\r\n");

    if (!h_mkdir("E:\\rawrxd_build_tmp") || !h_mkdir("E:\\rawrxd_build_tmp\\gppr") ||
        !h_mkdir("E:\\rawrxd_build_tmp\\gppr\\mat")) {
        h_fail("mkdir");
        h_write(report, g_log, g_logn);
        return 1;
    }

    if (gv3_gppr_mat_kind_from_name("stone", &kind) == GV3_GPPR_MAT_OK && kind == GV3_GPPR_KIND_STONE)
        h_pass("name_stone");
    else
        h_fail("name_stone");
    if (gv3_gppr_mat_kind_from_name("moss", &kind) == GV3_GPPR_MAT_OK && kind == GV3_GPPR_KIND_MOSS)
        h_pass("name_moss");
    else
        h_fail("name_moss");
    if (gv3_gppr_mat_kind_from_name("sand", &kind) == GV3_GPPR_MAT_OK && kind == GV3_GPPR_KIND_SAND)
        h_pass("name_sand");
    else
        h_fail("name_sand");
    if (gv3_gppr_mat_kind_from_name("wet_stone", &kind) == GV3_GPPR_MAT_OK && kind == GV3_GPPR_KIND_WET_STONE)
        h_pass("name_wet_stone");
    else
        h_fail("name_wet_stone");
    if (gv3_gppr_mat_kind_from_name("water_surface", &kind) == GV3_GPPR_MAT_OK && kind == GV3_GPPR_KIND_WATER_SURFACE)
        h_pass("name_water_surface");
    else
        h_fail("name_water_surface");
    if (gv3_gppr_mat_kind_from_name("lava", &kind) == GV3_GPPR_MAT_UNSUPPORTED)
        h_pass("invalid_kind_name");
    else
        h_fail("invalid_kind_name");

    gv3_gppr_mat_maps_zero(&maps);
    if (gv3_gppr_mat_desc_default(GV3_GPPR_KIND_STONE, 17u, &d) != GV3_GPPR_MAT_OK)
        h_fail("desc_stone");
    d.kind = 99u;
    if (gv3_gppr_mat_generate(&d, 64u, 64u, &maps) == GV3_GPPR_MAT_UNSUPPORTED)
        h_pass("invalid_kind_generate");
    else
        h_fail("invalid_kind_generate");
    if (gv3_gppr_mat_desc_default(GV3_GPPR_KIND_STONE, 17u, &d) != GV3_GPPR_MAT_OK)
        h_fail("desc_stone2");
    if (gv3_gppr_mat_generate(&d, 4097u, 8u, &maps) == GV3_GPPR_MAT_CAPACITY)
        h_pass("oversize_map");
    else
        h_fail("oversize_map");
    if (gv3_gppr_mat_generate(&d, 0u, 8u, &maps) == GV3_GPPR_MAT_INVALID)
        h_pass("zero_dim");
    else
        h_fail("zero_dim");
    d.wetness = 300u;
    if (gv3_gppr_mat_generate(&d, 8u, 8u, &maps) == GV3_GPPR_MAT_INVALID)
        h_pass("wetness_oversize");
    else
        h_fail("wetness_oversize");

    kinds[0] = GV3_GPPR_KIND_STONE;
    kinds[1] = GV3_GPPR_KIND_MOSS;
    kinds[2] = GV3_GPPR_KIND_SAND;
    kinds[3] = GV3_GPPR_KIND_WET_STONE;
    kinds[4] = GV3_GPPR_KIND_WATER_SURFACE;
    seeds[0] = 17u;
    seeds[1] = 91u;

    for (i = 0; i < 5u; i++) {
        if (!run_kind_seed(kinds[i], seeds[0], sha_a[i], 1))
            h_fail(gv3_gppr_mat_kind_name(kinds[i]));
        if (!run_kind_seed(kinds[i], seeds[1], sha_b[i], 1))
            h_fail(gv3_gppr_mat_kind_name(kinds[i]));
        if (!sha_eq(sha_a[i], sha_b[i])) {
            char tag[64];
            u32 n = 0;
            tag[0] = 0;
            h_cat(tag, sizeof tag, &n, gv3_gppr_mat_kind_name(kinds[i]));
            h_cat(tag, sizeof tag, &n, "_seed_differs");
            h_pass(tag);
        } else {
            char tag[64];
            u32 n = 0;
            tag[0] = 0;
            h_cat(tag, sizeof tag, &n, gv3_gppr_mat_kind_name(kinds[i]));
            h_cat(tag, sizeof tag, &n, "_seed_differs");
            h_fail(tag);
        }
    }

    gv3_gppr_mat_maps_zero(&dry);
    gv3_gppr_mat_maps_zero(&wetm);
    if (gv3_gppr_mat_desc_default(GV3_GPPR_KIND_STONE, 17u, &d) != GV3_GPPR_MAT_OK)
        h_fail("desc_wetness");
    d.wetness = 0;
    if (gv3_gppr_mat_generate(&d, 64u, 64u, &dry) != GV3_GPPR_MAT_OK)
        h_fail("gen_dry");
    d.wetness = 220u;
    if (gv3_gppr_mat_generate(&d, 64u, 64u, &wetm) != GV3_GPPR_MAT_OK)
        h_fail("gen_wet");
    dry_alb = mean_albedo(&dry.albedo);
    wet_alb = mean_albedo(&wetm.albedo);
    dry_rgh = mean_gray(&dry.roughness);
    wet_rgh = mean_gray(&wetm.roughness);
    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_cat_u32(t, sizeof t, &n, dry_alb);
        h_line("DRY_ALBEDO_MEAN", t);
        n = 0;
        t[0] = 0;
        h_cat_u32(t, sizeof t, &n, wet_alb);
        h_line("WET_ALBEDO_MEAN", t);
        n = 0;
        t[0] = 0;
        h_cat_u32(t, sizeof t, &n, dry_rgh);
        h_line("DRY_ROUGH_MEAN", t);
        n = 0;
        t[0] = 0;
        h_cat_u32(t, sizeof t, &n, wet_rgh);
        h_line("WET_ROUGH_MEAN", t);
    }
    if (wet_alb < dry_alb)
        h_pass("wetness_darkens_albedo");
    else
        h_fail("wetness_darkens_albedo");
    if (wet_rgh < dry_rgh)
        h_pass("wetness_lowers_roughness");
    else
        h_fail("wetness_lowers_roughness");
    gv3_gppr_mat_maps_destroy(&dry);
    gv3_gppr_mat_maps_destroy(&wetm);

    {
        char t[16];
        u32 n = 0;
        t[0] = 0;
        h_cat_u32(t, sizeof t, &n, g_fail);
        h_line("FAIL_COUNT", t);
    }
    if (!g_fail)
        h_emit("HARNESS=PASS\r\n");
    else
        h_emit("HARNESS=FAIL\r\n");
    if (!h_write(report, g_log, g_logn))
        return 1;
    return g_fail ? 1 : 0;
}

void mainCRTStartup(void)
{
    ExitProcess((UINT)harness_run());
}
