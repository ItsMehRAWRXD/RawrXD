/* Isolated Kernel32 harness for the GPPR software renderer.
   Writes BMP/PPM, hashes, and control-vs-effect measurements.
   Does not claim reference-image quality or product-path wiring.
*/
#include "gv3_gppr_render.h"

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

static char g_log[16384];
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

static void h_hex(const u8 *p, u32 n)
{
    static const char d[] = "0123456789abcdef";
    char t[3];
    t[2] = 0;
    while (n--) {
        t[0] = d[*p >> 4];
        t[1] = d[*p & 15];
        h_cat(t);
        p++;
    }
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

static void report_frame(const char *tag, const GpprFb *fb, u32 mode)
{
    u8 sha[32];
    h_cat(tag);
    h_cat(" WIDTH=");
    h_u32(fb->w);
    h_cat(" HEIGHT=");
    h_u32(fb->h);
    h_cat(" MODE=");
    h_u32(mode);
    h_cat(" SHA256=");
    if (gv3_gppr_frame_sha256(fb, sha) == GPPR_OK)
        h_hex(sha, 32);
    h_nl();
}

void gppr_render_harness_entry(void)
{
    GpprFb pred, pred2, real, nowater, noshadow, nofog;
    GpprRenderReq req;
    GpprCam cam;
    Gv3LightScene lsc;
    Gv3LightBuf lb;
    u32 nd, sa, i;
    u8 sha_a[32], sha_b[32];
    int rc;
    u32 W = 192;
    u32 H = 120;
    u32 seed = 42;

    g_logn = 0;
    g_fail = 0;
    g_log[0] = 0;
    h_cat("GPPR_RENDER_HARNESS\n");
    CreateDirectoryA("E:\\rawrxd_build_tmp\\gppr", 0);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\gppr\\render", 0);

    rc = gv3_gppr_default_cam(&cam, W, H);
    check(rc == GPPR_OK, "default_cam");

    /* Reuse existing integer lighting module without rewriting it. */
    {
        u32 zi;
        u8 *zp = (u8 *)&lsc;
        for (zi = 0; zi < (u32)sizeof lsc; zi++)
            zp[zi] = 0;
        zp = (u8 *)&lb;
        for (zi = 0; zi < (u32)sizeof lb; zi++)
            zp[zi] = 0;
    }
    lsc.cam.ox = 0;
    lsc.cam.oy = 40;
    lsc.cam.oz = -80;
    lsc.cam.focal = 120;
    lsc.cam.cx = 48;
    lsc.cam.cy = 32;
    lsc.rig.amb = 36;
    lsc.rig.lx = 82;
    lsc.rig.ly = 30;
    lsc.rig.lz = -24;
    lsc.rig.dir = 220;
    lsc.rig.lr = 255;
    lsc.rig.lg = 236;
    lsc.rig.lb = 204;
    lsc.rig.shadow = GV3_LIGHT_SHADOW_HARD;
    lsc.ground = GV3_LIGHT_GROUND_ON;
    lsc.gy = 0;
    lsc.gr = 90;
    lsc.gg = 110;
    lsc.gb = 70;
    lsc.bg_r = 70;
    lsc.bg_g = 120;
    lsc.bg_b = 190;
    lsc.nshape = 1;
    lsc.shape[0].kind = GV3_LIGHT_SHAPE_BOX;
    lsc.shape[0].x = -12;
    lsc.shape[0].y = 0;
    lsc.shape[0].z = 40;
    lsc.shape[0].x1 = 12;
    lsc.shape[0].y1 = 48;
    lsc.shape[0].z1 = 60;
    lsc.shape[0].ar = 160;
    lsc.shape[0].ag = 148;
    lsc.shape[0].ab = 128;
    check(gv3_light_validate_rig(&lsc.rig) == GV3_LIGHT_OK, "reuse_light_validate_rig");
    check(gv3_light_create(&lb, 96, 64) == GV3_LIGHT_OK, "reuse_light_create");
    check(gv3_light_render(&lb, &lsc) == GV3_LIGHT_OK, "reuse_light_render");
    gv3_light_destroy(&lb);

    req.seed = seed;
    req.mode = GPPR_MODE_PREDICTIVE;
    req.fx = GPPR_FX_DEFAULT;
    req.w = W;
    req.h = H;
    req.cam = cam;

    check(gv3_gppr_fb_create(&pred, W, H) == GPPR_OK, "fb_pred");
    check(gv3_gppr_render_scene(&pred, &req) == GPPR_OK, "render_predictive");
    check(gv3_gppr_write_bmp("E:\\rawrxd_build_tmp\\gppr\\render\\predictive.bmp", &pred) == GPPR_OK,
          "write_pred_bmp");
    check(gv3_gppr_write_ppm("E:\\rawrxd_build_tmp\\gppr\\render\\predictive.ppm", &pred) == GPPR_OK,
          "write_pred_ppm");
    report_frame("PREDICTIVE", &pred, GPPR_MODE_PREDICTIVE);

    check(gv3_gppr_fb_create(&pred2, W, H) == GPPR_OK, "fb_pred2");
    check(gv3_gppr_render_scene(&pred2, &req) == GPPR_OK, "render_predictive_repeat");
    check(gv3_gppr_frame_sha256(&pred, sha_a) == GPPR_OK, "sha_pred");
    check(gv3_gppr_frame_sha256(&pred2, sha_b) == GPPR_OK, "sha_pred2");
    {
        int same = 1;
        for (i = 0; i < 32; i++) {
            if (sha_a[i] != sha_b[i])
                same = 0;
        }
        check(same, "deterministic_predictive_hash");
    }

    req.mode = GPPR_MODE_REALTIME;
    check(gv3_gppr_fb_create(&real, W, H) == GPPR_OK, "fb_real");
    check(gv3_gppr_render_scene(&real, &req) == GPPR_OK, "render_realtime");
    check(gv3_gppr_write_bmp("E:\\rawrxd_build_tmp\\gppr\\render\\realtime.bmp", &real) == GPPR_OK,
          "write_real_bmp");
    check(gv3_gppr_write_ppm("E:\\rawrxd_build_tmp\\gppr\\render\\realtime.ppm", &real) == GPPR_OK,
          "write_real_ppm");
    report_frame("REALTIME", &real, GPPR_MODE_REALTIME);

    req.mode = GPPR_MODE_PREDICTIVE;
    req.fx = GPPR_FX_SHADOW | GPPR_FX_FOG;
    check(gv3_gppr_fb_create(&nowater, W, H) == GPPR_OK, "fb_nowater");
    check(gv3_gppr_render_scene(&nowater, &req) == GPPR_OK, "render_nowater");
    check(gv3_gppr_write_bmp("E:\\rawrxd_build_tmp\\gppr\\render\\control_nowater.bmp", &nowater) ==
              GPPR_OK,
          "write_nowater");
    check(gv3_gppr_pixel_diff(&pred, &nowater, &nd, &sa) == GPPR_OK, "diff_water");
    h_cat("WATER_DIFF_PIXELS=");
    h_u32(nd);
    h_cat(" WATER_SUMABS=");
    h_u32(sa);
    h_cat(" WATER_PIXELS_DIFFER=");
    h_u32(nd ? 1u : 0u);
    h_nl();
    check(nd > 0, "water_effect_measurable");

    req.fx = GPPR_FX_WATER | GPPR_FX_FOG;
    check(gv3_gppr_fb_create(&noshadow, W, H) == GPPR_OK, "fb_noshadow");
    check(gv3_gppr_render_scene(&noshadow, &req) == GPPR_OK, "render_noshadow");
    check(gv3_gppr_write_bmp("E:\\rawrxd_build_tmp\\gppr\\render\\control_noshadow.bmp", &noshadow) ==
              GPPR_OK,
          "write_noshadow");
    check(gv3_gppr_pixel_diff(&pred, &noshadow, &nd, &sa) == GPPR_OK, "diff_shadow");
    h_cat("SHADOW_DIFF_PIXELS=");
    h_u32(nd);
    h_cat(" SHADOW_SUMABS=");
    h_u32(sa);
    h_cat(" SHADOW_PIXELS_DIFFER=");
    h_u32(nd ? 1u : 0u);
    h_nl();
    check(nd > 0, "shadow_effect_measurable");

    req.fx = GPPR_FX_WATER | GPPR_FX_SHADOW;
    check(gv3_gppr_fb_create(&nofog, W, H) == GPPR_OK, "fb_nofog");
    check(gv3_gppr_render_scene(&nofog, &req) == GPPR_OK, "render_nofog");
    check(gv3_gppr_write_bmp("E:\\rawrxd_build_tmp\\gppr\\render\\control_nofog.bmp", &nofog) == GPPR_OK,
          "write_nofog");
    check(gv3_gppr_pixel_diff(&pred, &nofog, &nd, &sa) == GPPR_OK, "diff_fog");
    h_cat("FOG_DIFF_PIXELS=");
    h_u32(nd);
    h_cat(" FOG_SUMABS=");
    h_u32(sa);
    h_cat(" FOG_PIXELS_DIFFER=");
    h_u32(nd ? 1u : 0u);
    h_nl();
    check(nd > 0, "fog_effect_measurable");

    h_cat("FAIL_COUNT=");
    h_u32(g_fail);
    h_nl();
    h_cat("PROMOTE=0 CERTIFIED=0 RELEASE=HELD\n");
    write_log("E:\\rawrxd_build_tmp\\gppr\\render\\render_harness_out.txt");

    gv3_gppr_fb_destroy(&pred);
    gv3_gppr_fb_destroy(&pred2);
    gv3_gppr_fb_destroy(&real);
    gv3_gppr_fb_destroy(&nowater);
    gv3_gppr_fb_destroy(&noshadow);
    gv3_gppr_fb_destroy(&nofog);
    ExitProcess(g_fail ? 1u : 0u);
}
