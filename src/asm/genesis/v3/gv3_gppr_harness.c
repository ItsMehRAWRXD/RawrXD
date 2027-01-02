/* Isolated Kernel32 harness for GPPR world-seed generate/render/cache-key.
   Does not claim Mind/GPWR product wiring.
*/
#include "gv3_gppr.h"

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

static char g_log[8192];
static u32 g_logn;
static u32 g_fail;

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
    h_cat("\n");
}

static void check(int ok, const char *name)
{
    h_cat(ok ? "PASS " : "FAIL ");
    h_cat(name);
    h_nl();
    if (!ok)
        g_fail++;
}

static int write_log(const char *path)
{
    HANDLE h;
    DWORD wr = 0;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    WriteFile(h, g_log, g_logn, &wr, 0);
    CloseHandle(h);
    return wr == g_logn;
}

void gppr_harness_entry(void)
{
    GpprWorld world;
    GpprCam cam;
    GpprFb fb, fb2;
    char key[GPPR_CACHE_KEY];
    char key2[GPPR_CACHE_KEY];
    char dir[GPPR_CACHE_DIR_MAX];
    u32 hit = 0;
    u8 sha_a[32], sha_b[32];
    u32 i, W = 160, H = 96, seed = 42;
    int same;

    g_logn = 0;
    g_fail = 0;
    g_log[0] = 0;
    h_cat("GPPR_HARNESS\n");

    check(gv3_gppr_init() == GPPR_OK, "init");
    check(gv3_gppr_bind_cache("E:\\rawrxd_build_tmp\\gppr\\render\\cache") == GPPR_OK, "bind_cache");
    check(gv3_gppr_bind_cache("C:\\Windows\\Temp") != GPPR_OK, "reject_foreign_cache");
    check(gv3_gppr_cache_dir(dir, sizeof dir) == GPPR_OK, "cache_dir");
    check(gv3_gppr_gpu_required() == 0, "gpu_not_required");
    check(gv3_gppr_unrestricted_3d_claimed() == 0, "no_unrestricted_3d_claim");
    check(gv3_gppr_reference_quality_claimed() == 0, "no_reference_quality_claim");

    check(gv3_gppr_generate(seed, &world) == GPPR_OK, "generate");
    check(world.ncol >= 1 && world.water_y > 0 && world.fingerprint != 0, "world_populated");

    check(gv3_gppr_default_cam(&cam, W, H) == GPPR_OK, "cam");
    check(gv3_gppr_cache_key(seed, GPPR_MODE_PREDICTIVE, &cam, W, H, GPPR_FX_DEFAULT, key,
                             sizeof key) == GPPR_OK,
          "cache_key");
    check(gv3_gppr_cache_key(seed, GPPR_MODE_PREDICTIVE, &cam, W, H, GPPR_FX_DEFAULT, key2,
                             sizeof key2) == GPPR_OK,
          "cache_key_repeat");
    same = 1;
    for (i = 0; key[i] || key2[i]; i++) {
        if (key[i] != key2[i])
            same = 0;
    }
    check(same, "cache_key_deterministic");
    h_cat("CACHE_KEY=");
    h_cat(key);
    h_nl();

    {
        u32 zi;
        u8 *zp = (u8 *)&fb;
        for (zi = 0; zi < (u32)sizeof fb; zi++)
            zp[zi] = 0;
        zp = (u8 *)&fb2;
        for (zi = 0; zi < (u32)sizeof fb2; zi++)
            zp[zi] = 0;
    }
    check(gv3_gppr_render_cached(seed, GPPR_MODE_PREDICTIVE, &cam, W, H, &fb, &hit) == GPPR_OK,
          "render_cached_first");
    h_cat("CACHE_HIT_FIRST=");
    h_u32(hit);
    h_nl();
    check(gv3_gppr_write_bmp("E:\\rawrxd_build_tmp\\gppr\\render\\gppr_predictive.bmp", &fb) == GPPR_OK,
          "write_gppr_pred");
    check(gv3_gppr_frame_sha256(&fb, sha_a) == GPPR_OK, "sha_first");

    check(gv3_gppr_render_cached(seed, GPPR_MODE_PREDICTIVE, &cam, W, H, &fb2, &hit) == GPPR_OK,
          "render_cached_second");
    h_cat("CACHE_HIT_SECOND=");
    h_u32(hit);
    h_nl();
    check(hit == 1, "predictive_cache_hit");
    check(gv3_gppr_frame_sha256(&fb2, sha_b) == GPPR_OK, "sha_second");
    same = 1;
    for (i = 0; i < 32; i++) {
        if (sha_a[i] != sha_b[i])
            same = 0;
    }
    check(same, "cached_frame_hash_match");

    gv3_gppr_fb_destroy(&fb);
    gv3_gppr_fb_destroy(&fb2);
    {
        u32 zi;
        u8 *zp = (u8 *)&fb;
        for (zi = 0; zi < (u32)sizeof fb; zi++)
            zp[zi] = 0;
    }
    check(gv3_gppr_render(seed, GPPR_MODE_REALTIME, &cam, W, H, &fb) == GPPR_OK, "render_realtime");
    check(gv3_gppr_write_ppm("E:\\rawrxd_build_tmp\\gppr\\render\\gppr_realtime.ppm", &fb) == GPPR_OK,
          "write_gppr_real_ppm");

    h_cat("FAIL_COUNT=");
    h_u32(g_fail);
    h_nl();
    h_cat("PROMOTE=0 CERTIFIED=0 RELEASE=HELD\n");
    write_log("E:\\rawrxd_build_tmp\\gppr\\render\\gppr_harness_out.txt");
    gv3_gppr_fb_destroy(&fb);
    ExitProcess(g_fail ? 1u : 0u);
}
