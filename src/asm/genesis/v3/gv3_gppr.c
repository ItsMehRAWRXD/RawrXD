/* GPPR world-seed generate/render/cache-key. Kernel32 only, no CRT.
   Cache writes only under E:\rawrxd_build_tmp\gppr\render\cache.
*/
#include "gv3_gppr.h"

static u32 g_ready;
static char g_cache[GPPR_CACHE_DIR_MAX];

static void zmem(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void zcopy(char *d, const char *s, u32 cap)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static u32 zlen(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char clower(char c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c - 'A' + 'a');
    if (c == '/')
        return '\\';
    return c;
}

static int path_prefix(const char *path, const char *prefix)
{
    u32 i;
    if (!path || !prefix)
        return 0;
    for (i = 0; prefix[i]; i++) {
        if (!path[i] || clower(path[i]) != clower(prefix[i]))
            return 0;
    }
    return path[i] == 0 || path[i] == '\\' || path[i] == '/';
}

static int cache_allowed(const char *dir)
{
    return path_prefix(dir, "E:\\rawrxd_build_tmp\\gppr\\render\\cache");
}

static void hex64(u64 v, char *out)
{
    static const char d[] = "0123456789abcdef";
    u32 i;
    for (i = 0; i < 16; i++)
        out[i] = d[(v >> (60 - 4 * i)) & 15u];
    out[16] = 0;
}

int gv3_gppr_init(void)
{
    g_ready = 1;
    if (!g_cache[0])
        zcopy(g_cache, "E:\\rawrxd_build_tmp\\gppr\\render\\cache", GPPR_CACHE_DIR_MAX);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\gppr", 0);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\gppr\\render", 0);
    CreateDirectoryA(g_cache, 0);
    return GPPR_OK;
}

int gv3_gppr_bind_cache(const char *cache_dir)
{
    if (!cache_dir || !cache_allowed(cache_dir))
        return GPPR_INVALID;
    if (zlen(cache_dir) >= GPPR_CACHE_DIR_MAX)
        return GPPR_CAPACITY;
    zcopy(g_cache, cache_dir, GPPR_CACHE_DIR_MAX);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\gppr", 0);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\gppr\\render", 0);
    CreateDirectoryA(g_cache, 0);
    g_ready = 1;
    return GPPR_OK;
}

int gv3_gppr_cache_dir(char *out, u32 cap)
{
    if (!out || !cap)
        return GPPR_INVALID;
    if (!g_ready)
        gv3_gppr_init();
    zcopy(out, g_cache, cap);
    return GPPR_OK;
}

int gv3_gppr_generate(u32 seed, GpprWorld *world)
{
    if (!g_ready)
        gv3_gppr_init();
    return gv3_gppr_world_generate(seed, world);
}

int gv3_gppr_cache_key(u32 seed, u32 mode, const GpprCam *cam, u32 w, u32 h, u32 fx, char *out,
                       u32 cap)
{
    u64 k;
    char hex[17];
    u32 i;
    const char *p;
    if (!out || cap < 24 || !cam)
        return GPPR_INVALID;
    if (!gv3_gppr_mode_supported(mode) || !gv3_gppr_fx_supported(fx))
        return GPPR_UNSUPPORTED;
    k = 14695981039346656037ull;
    k ^= seed;
    k *= 1099511628211ull;
    k ^= mode;
    k *= 1099511628211ull;
    k ^= fx;
    k *= 1099511628211ull;
    k ^= w;
    k *= 1099511628211ull;
    k ^= h;
    k *= 1099511628211ull;
    k ^= (u64)cam->ox;
    k *= 1099511628211ull;
    k ^= (u64)cam->oy;
    k *= 1099511628211ull;
    k ^= (u64)cam->oz;
    k *= 1099511628211ull;
    k ^= (u64)cam->focal;
    k *= 1099511628211ull;
    k ^= (u64)cam->cx;
    k *= 1099511628211ull;
    k ^= (u64)cam->cy;
    k *= 1099511628211ull;
    hex64(k, hex);
    p = "gppr_";
    i = 0;
    while (*p && i + 1u < cap)
        out[i++] = *p++;
    p = hex;
    while (*p && i + 1u < cap)
        out[i++] = *p++;
    out[i] = 0;
    return GPPR_OK;
}

int gv3_gppr_render_fx(u32 seed, u32 mode, u32 fx, const GpprCam *cam, u32 w, u32 h, GpprFb *fb)
{
    GpprRenderReq req;
    GpprCam local;
    if (!fb)
        return GPPR_INVALID;
    if (!g_ready)
        gv3_gppr_init();
    if (!cam) {
        if (gv3_gppr_default_cam(&local, w, h) != GPPR_OK)
            return GPPR_INVALID;
        cam = &local;
    }
    req.seed = seed;
    req.mode = mode;
    req.fx = fx;
    req.w = w;
    req.h = h;
    req.cam = *cam;
    if (!fb->px) {
        int rc = gv3_gppr_fb_create(fb, w, h);
        if (rc != GPPR_OK)
            return rc;
    }
    return gv3_gppr_render_scene(fb, &req);
}

int gv3_gppr_render(u32 seed, u32 mode, const GpprCam *cam, u32 w, u32 h, GpprFb *fb)
{
    return gv3_gppr_render_fx(seed, mode, GPPR_FX_DEFAULT, cam, w, h, fb);
}

static int join_path(char *out, u32 cap, const char *dir, const char *key, const char *ext)
{
    u32 n = 0;
    if (!out || !dir || !key || !ext || cap < 8)
        return 0;
    while (*dir) {
        if (n + 1u >= cap)
            return 0;
        out[n++] = *dir++;
    }
    if (n && out[n - 1u] != '\\') {
        if (n + 1u >= cap)
            return 0;
        out[n++] = '\\';
    }
    while (*key) {
        if (n + 1u >= cap)
            return 0;
        out[n++] = *key++;
    }
    while (*ext) {
        if (n + 1u >= cap)
            return 0;
        out[n++] = *ext++;
    }
    out[n] = 0;
    return 1;
}

int gv3_gppr_render_cached(u32 seed, u32 mode, const GpprCam *cam, u32 w, u32 h, GpprFb *fb,
                           u32 *cache_hit)
{
    char key[GPPR_CACHE_KEY];
    char path[GPPR_PATH];
    GpprCam local;
    GpprFb loaded;
    int rc;
    if (cache_hit)
        *cache_hit = 0;
    if (!fb)
        return GPPR_INVALID;
    if (!g_ready)
        gv3_gppr_init();
    if (!cam) {
        if (gv3_gppr_default_cam(&local, w, h) != GPPR_OK)
            return GPPR_INVALID;
        cam = &local;
    }
    rc = gv3_gppr_cache_key(seed, mode, cam, w, h, GPPR_FX_DEFAULT, key, sizeof key);
    if (rc != GPPR_OK)
        return rc;
    if (mode == GPPR_MODE_PREDICTIVE) {
        if (!join_path(path, sizeof path, g_cache, key, ".bmp"))
            return GPPR_CAPACITY;
        zmem(&loaded, (u32)sizeof loaded);
        if (gv3_gppr_read_bmp(path, &loaded) == GPPR_OK) {
            if (loaded.w == w && loaded.h == h) {
                if (fb->px)
                    gv3_gppr_fb_destroy(fb);
                *fb = loaded;
                if (cache_hit)
                    *cache_hit = 1;
                return GPPR_OK;
            }
            gv3_gppr_fb_destroy(&loaded);
        }
    }
    rc = gv3_gppr_render(seed, mode, cam, w, h, fb);
    if (rc != GPPR_OK)
        return rc;
    if (mode == GPPR_MODE_PREDICTIVE) {
        if (!join_path(path, sizeof path, g_cache, key, ".bmp"))
            return GPPR_CAPACITY;
        rc = gv3_gppr_write_bmp(path, fb);
        if (rc != GPPR_OK)
            return rc;
        if (!join_path(path, sizeof path, g_cache, key, ".ppm"))
            return GPPR_CAPACITY;
        rc = gv3_gppr_write_ppm(path, fb);
        if (rc != GPPR_OK)
            return rc;
    }
    return GPPR_OK;
}

int gv3_gppr_gpu_required(void)
{
    return 0;
}

int gv3_gppr_unrestricted_3d_claimed(void)
{
    return 0;
}

int gv3_gppr_reference_quality_claimed(void)
{
    return 0;
}
