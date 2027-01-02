/* Isolated Kernel32 BD06 multimodal ingestion harness. No CRT. */
#include "gv3_bd_mm.h"
#include "gv3_mm_image.h"
#include "gv3_mm_audio.h"
#include "gv3_mm_video.h"
#include "gv3_gpwr.h"
#include "gv3_gppr.h"
#include "gv3_dm.h"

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

void *gv_alloc(u64 n)
{
    return VirtualAlloc(0, n ? n : 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

void gv_free(void *p)
{
    if (p)
        VirtualFree(p, 0, MEM_RELEASE);
}

void gv_copy(void *d, const void *s, u64 n)
{
    memcpy(d, s, n);
}

void gv_zero(void *d, u64 n)
{
    memset(d, 0, n);
}

int gv_isspace(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

void gv_putn(const char *s, u32 n)
{
    DWORD w;
    if (s && n)
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, n, &w, 0);
}

u32 gv3_crc32_masm(const void *p, u64 n)
{
    const u8 *b = (const u8 *)p;
    u32 crc = 0xFFFFFFFFu;
    u64 i;
    u32 k;
    if (!b && n)
        return 0;
    for (i = 0; i < n; i++) {
        crc ^= b[i];
        for (k = 0; k < 8u; k++)
            crc = (crc >> 1) ^ (0xEDB88320u & (u32)-(int)(crc & 1u));
    }
    return crc ^ 0xFFFFFFFFu;
}

u64 gv3_isqrt_u64(u64 n)
{
    u64 x, y;
    if (!n)
        return 0;
    x = n;
    y = (x + 1ull) >> 1;
    while (y < x) {
        x = y;
        y = (x + n / x) >> 1;
    }
    return x;
}

static const char *OUT_DIR = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd06";
static const char *HEAD = "80226b7fdbdbe1c4a868308617a2c31d29a22e40";
static u32 g_fail;
static u32 g_checks;
static char g_log[24576];
static u32 g_logn;
static char g_receipt[12288];
static u32 g_rn;

static void h_cat(char *dst, u32 cap, u32 *n, const char *s)
{
    if (!dst || !n || !s)
        return;
    while (*s && *n + 1u < cap)
        dst[(*n)++] = *s++;
    dst[*n] = 0;
}

static void h_u32(char *dst, u32 cap, u32 *n, u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    do {
        t[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v && i);
    h_cat(dst, cap, n, t + i);
}

static void h_i64(char *dst, u32 cap, u32 *n, i64 v)
{
    if (v < 0) {
        h_cat(dst, cap, n, "-");
        h_u32(dst, cap, n, (u32)(-v));
    } else {
        h_u32(dst, cap, n, (u32)v);
    }
}

static void log_s(const char *s)
{
    h_cat(g_log, sizeof g_log, &g_logn, s);
}

static void rec_s(const char *s)
{
    h_cat(g_receipt, sizeof g_receipt, &g_rn, s);
}

static void rec_u(u32 v)
{
    h_u32(g_receipt, sizeof g_receipt, &g_rn, v);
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

static int h_join(char *out, u32 cap, const char *a, const char *b)
{
    u32 n = 0;
    if (!out || !cap)
        return 0;
    out[0] = 0;
    h_cat(out, cap, &n, a ? a : "");
    if (n && out[n - 1u] != '\\')
        h_cat(out, cap, &n, "\\");
    h_cat(out, cap, &n, b ? b : "");
    return out[0] != 0;
}

static int h_write(const char *path, const void *data, u32 n)
{
    HANDLE h;
    DWORD wr = 0;
    if (!path || !data || !n)
        return 0;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!WriteFile(h, data, n, &wr, 0) || wr != n) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int h_read(const char *path, u8 *out, u32 cap, u32 *n)
{
    HANDLE h;
    LARGE_INTEGER sz;
    DWORD got = 0;
    if (!path || !out || !n)
        return 0;
    *n = 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > cap) {
        CloseHandle(h);
        return 0;
    }
    if (!ReadFile(h, out, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    *n = got;
    return 1;
}

static void h_hex(char *out, const u8 *p, u32 n)
{
    static const char *d = "0123456789abcdef";
    u32 i;
    if (!out)
        return;
    for (i = 0; i < n; i++) {
        out[i * 2u] = d[p[i] >> 4];
        out[i * 2u + 1u] = d[p[i] & 15u];
    }
    out[n * 2u] = 0;
}

static int h_sha_file(const char *path, u8 out[32])
{
    HANDLE h;
    LARGE_INTEGER sz;
    DWORD got = 0;
    u8 *mem;
    if (!path || !out)
        return 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 16777216) {
        CloseHandle(h);
        return 0;
    }
    mem = (u8 *)VirtualAlloc(0, (SIZE_T)sz.QuadPart, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        CloseHandle(h);
        return 0;
    }
    if (!ReadFile(h, mem, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart) {
        VirtualFree(mem, 0, MEM_RELEASE);
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    gv_sha(mem, got, out);
    VirtualFree(mem, 0, MEM_RELEASE);
    return 1;
}

static void check(int ok, const char *name)
{
    g_checks++;
    if (ok) {
        log_s("PASS ");
        log_s(name);
        log_s("\r\n");
    } else {
        g_fail++;
        log_s("FAIL ");
        log_s(name);
        log_s("\r\n");
    }
}

static void put_u16(u8 *p, u32 v)
{
    p[0] = (u8)(v & 255u);
    p[1] = (u8)((v >> 8) & 255u);
}

static void put_u32le(u8 *p, u32 v)
{
    p[0] = (u8)(v & 255u);
    p[1] = (u8)((v >> 8) & 255u);
    p[2] = (u8)((v >> 16) & 255u);
    p[3] = (u8)((v >> 24) & 255u);
}

static int write_bmp24(const char *path, u32 w, u32 h, const u8 *rgb)
{
    u8 hdr[54];
    u8 *row;
    u32 stride, pad, y, x, i;
    HANDLE hf;
    DWORD wr;
    if (!path || !rgb || !w || !h)
        return 0;
    stride = (w * 3u + 3u) & ~3u;
    pad = stride - w * 3u;
    row = (u8 *)VirtualAlloc(0, stride, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!row)
        return 0;
    for (i = 0; i < 54u; i++)
        hdr[i] = 0;
    hdr[0] = 'B';
    hdr[1] = 'M';
    put_u32le(hdr + 2, 54u + stride * h);
    put_u32le(hdr + 10, 54);
    put_u32le(hdr + 14, 40);
    put_u32le(hdr + 18, w);
    put_u32le(hdr + 22, h);
    put_u16(hdr + 26, 1);
    put_u16(hdr + 28, 24);
    put_u32le(hdr + 34, stride * h);
    hf = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (hf == INVALID_HANDLE_VALUE) {
        VirtualFree(row, 0, MEM_RELEASE);
        return 0;
    }
    if (!WriteFile(hf, hdr, 54, &wr, 0) || wr != 54) {
        CloseHandle(hf);
        VirtualFree(row, 0, MEM_RELEASE);
        return 0;
    }
    for (y = 0; y < h; y++) {
        u32 srcy = h - 1u - y;
        const u8 *src = rgb + srcy * w * 3u;
        for (x = 0; x < w; x++) {
            row[x * 3u] = src[x * 3u + 2u];
            row[x * 3u + 1u] = src[x * 3u + 1u];
            row[x * 3u + 2u] = src[x * 3u];
        }
        for (x = 0; x < pad; x++)
            row[w * 3u + x] = 0;
        if (!WriteFile(hf, row, stride, &wr, 0) || wr != stride) {
            CloseHandle(hf);
            VirtualFree(row, 0, MEM_RELEASE);
            return 0;
        }
    }
    CloseHandle(hf);
    VirtualFree(row, 0, MEM_RELEASE);
    return 1;
}

static int write_bmp32(const char *path)
{
    u8 buf[70];
    u32 i;
    for (i = 0; i < 70u; i++)
        buf[i] = 0;
    buf[0] = 'B';
    buf[1] = 'M';
    put_u32le(buf + 2, 70);
    put_u32le(buf + 10, 54);
    put_u32le(buf + 14, 40);
    put_u32le(buf + 18, 2);
    put_u32le(buf + 22, 2);
    put_u16(buf + 26, 1);
    put_u16(buf + 28, 32);
    put_u32le(buf + 34, 16);
    return h_write(path, buf, 70);
}

static void fill_two_blobs(u8 *rgb, u32 w, u32 h)
{
    u32 x, y;
    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            u32 i = (y * w + x) * 3u;
            rgb[i] = 16;
            rgb[i + 1] = 16;
            rgb[i + 2] = 24;
            if (x >= 4u && x <= 11u && y >= 4u && y <= 11u) {
                rgb[i] = 220;
                rgb[i + 1] = 32;
                rgb[i + 2] = 32;
            }
            if (x + 12u >= w && x + 5u < w && y >= 4u && y <= 11u) {
                rgb[i] = 32;
                rgb[i + 1] = 32;
                rgb[i + 2] = 220;
            }
        }
    }
}

static int pack_video(const char *path, const char *const *frames, u32 nframes)
{
    u8 *mem;
    u32 total = 8, i, n, off;
    u8 tmp[65536];
    if (!path || !frames || !nframes)
        return 0;
    for (i = 0; i < nframes; i++) {
        if (!h_read(frames[i], tmp, sizeof tmp, &n))
            return 0;
        total += 4u + n;
    }
    mem = (u8 *)VirtualAlloc(0, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem)
        return 0;
    mem[0] = 'G';
    mem[1] = 'V';
    mem[2] = '3';
    mem[3] = 'V';
    put_u32le(mem + 4, nframes);
    off = 8;
    for (i = 0; i < nframes; i++) {
        if (!h_read(frames[i], tmp, sizeof tmp, &n)) {
            VirtualFree(mem, 0, MEM_RELEASE);
            return 0;
        }
        put_u32le(mem + off, n);
        off += 4u;
        memcpy(mem + off, tmp, n);
        off += n;
    }
    i = (u32)h_write(path, mem, total);
    VirtualFree(mem, 0, MEM_RELEASE);
    return (int)i;
}

void bd_mm_entry(void)
{
    char path[GV3_BD_MM_PATH];
    char cache[GV3_BD_MM_PATH];
    char hex[72];
    u8 rgb[32 * 32 * 3];
    u8 sha[32];
    u8 mp4[16];
    Gv3BdMmRec rec, rec2;
    Gv3MmWave wave;
    Gv3MmVideo vid;
    DmWorld world;
    GpwrCache gcache;
    char obj[GPWR_MESH_MAX];
    const char *fp[4];
    char f0[GV3_BD_MM_PATH], f1[GV3_BD_MM_PATH], f2[GV3_BD_MM_PATH], f3[GV3_BD_MM_PATH];
    u32 i;
    HANDLE outh;
    DWORD wr;

    CreateDirectoryA("E:\\rawrxd_build_tmp", 0);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\bigdaddyg2", 0);
    CreateDirectoryA(OUT_DIR, 0);

    log_s("BD06 MULTIMODAL INGEST HARNESS\r\n");
    check(gv3_bd_mm_photoreal_claimed() == 0, "no_photoreal_claim");
    check(gv3_bd_mm_unrestricted_vision_claimed() == 0, "no_unrestricted_vision_claim");
    check(gv3_bd_mm_unrestricted_3d_claimed() == 0, "no_unrestricted_3d_claim");
    check(gv3_bd_mm_ingest_mem(0, 0, &rec) == GV3_BD_MM_INVALID, "fail_closed_null");

    fill_two_blobs(rgb, 32, 32);
    h_join(path, sizeof path, OUT_DIR, "fix_two_blobs.bmp");
    check(write_bmp24(path, 32, 32, rgb), "write_bmp24_fixture");
    check(gv3_bd_mm_ingest_file(path, &rec) == GV3_BD_MM_OK, "ingest_bmp24");
    check(rec.kind == GV3_BD_MM_KIND_IMAGE && rec.media_kind == GV3_MK_BMP, "bmp_kind");
    check(rec.width == 32 && rec.height == 32 && rec.bpp == 24 && rec.measured, "bmp_dims");
    check(rec.n_red > 0 && rec.n_blue > 0, "bmp_mm_features");
    check(rec.label[0] != 0, "bmp_label");
    check(gv3_bd_mm_ingest_gppr_bmp_file(path, &rec2) == GV3_BD_MM_OK, "gppr_read_bmp");
    check(rec2.width == 32 && rec2.height == 32 && rec2.measured, "gppr_bmp_dims");

    fill_two_blobs(rgb, 5, 3);
    h_join(path, sizeof path, OUT_DIR, "fix_odd.bmp");
    check(write_bmp24(path, 5, 3, rgb), "write_odd_bmp");
    check(gv3_bd_mm_ingest_file(path, &rec) == GV3_BD_MM_OK && rec.width == 5 && rec.height == 3,
          "ingest_odd_stride_bmp");

    h_join(path, sizeof path, OUT_DIR, "fix_32bpp.bmp");
    check(write_bmp32(path), "write_32bpp_fixture");
    check(gv3_bd_mm_ingest_file(path, &rec) == GV3_BD_MM_UNSUPPORTED, "reject_32bpp_bmp");
    check(gv3_bd_mm_ingest_gppr_bmp_file(path, &rec) == GV3_BD_MM_UNSUPPORTED, "gppr_reject_32bpp");

    {
        Gv3MmRaster ras;
        gv3_mm_img_clear(&ras);
        check(gv3_mm_img_synth_two_blobs(&ras, 32, 32) == GV3_MM_IMG_OK, "mm_synth_blobs");
        h_join(path, sizeof path, OUT_DIR, "fix_two_blobs.ppm");
        check(gv3_mm_img_save_ppm_file(&ras, path) == GV3_MM_IMG_OK, "write_ppm_fixture");
        check(gv3_bd_mm_ingest_file(path, &rec) == GV3_BD_MM_OK && rec.media_kind == GV3_MK_PPM,
              "ingest_ppm");
        gv3_mm_img_destroy(&ras);
    }

    gv3_mm_aud_clear(&wave);
    check(gv3_mm_aud_synth_burst(&wave, 400, 80, 40, 4000) == GV3_MM_AUD_OK, "mm_synth_burst");
    h_join(path, sizeof path, OUT_DIR, "fix_burst.wav");
    check(gv3_mm_aud_save_wav_file(&wave, path) == GV3_MM_AUD_OK, "write_wav_fixture");
    check(gv3_bd_mm_ingest_file(path, &rec) == GV3_BD_MM_OK, "ingest_wav");
    check(rec.kind == GV3_BD_MM_KIND_AUDIO && rec.rate == 8000 && rec.samples == 400, "wav_fields");
    check(rec.peak >= 4000 && rec.onset_found && rec.onset == 80, "wav_onset");
    gv3_mm_aud_destroy(&wave);

    gv3_mm_vid_clear(&vid);
    check(gv3_mm_vid_synth_moving_blob(&vid, 4, 32, 32) == GV3_MM_VID_OK, "mm_synth_video");
    h_join(f0, sizeof f0, OUT_DIR, "frame0.ppm");
    h_join(f1, sizeof f1, OUT_DIR, "frame1.ppm");
    h_join(f2, sizeof f2, OUT_DIR, "frame2.ppm");
    h_join(f3, sizeof f3, OUT_DIR, "frame3.ppm");
    check(gv3_mm_vid_save_frame_ppm(&vid, 0, f0) == GV3_MM_VID_OK, "save_frame0");
    check(gv3_mm_vid_save_frame_ppm(&vid, 1, f1) == GV3_MM_VID_OK, "save_frame1");
    check(gv3_mm_vid_save_frame_ppm(&vid, 2, f2) == GV3_MM_VID_OK, "save_frame2");
    check(gv3_mm_vid_save_frame_ppm(&vid, 3, f3) == GV3_MM_VID_OK, "save_frame3");
    fp[0] = f0;
    fp[1] = f1;
    fp[2] = f2;
    fp[3] = f3;
    h_join(path, sizeof path, OUT_DIR, "fix_move.gv3v");
    check(pack_video(path, fp, 4), "write_gv3v_fixture");
    check(gv3_bd_mm_ingest_file(path, &rec) == GV3_BD_MM_OK, "ingest_video");
    check(rec.kind == GV3_BD_MM_KIND_VIDEO && rec.frames == 4 && rec.width == 32, "video_fields");
    check(rec.mm_feat && rec.dx > 0, "video_change_right");
    gv3_mm_vid_destroy(&vid);

    for (i = 0; i < 16u; i++)
        mp4[i] = 0;
    mp4[3] = 16;
    mp4[4] = 'f';
    mp4[5] = 't';
    mp4[6] = 'y';
    mp4[7] = 'p';
    mp4[8] = 'i';
    mp4[9] = 's';
    mp4[10] = 'o';
    mp4[11] = 'm';
    h_join(path, sizeof path, OUT_DIR, "fix_unsupported.mp4");
    check(h_write(path, mp4, 16), "write_mp4_fixture");
    check(gv3_bd_mm_ingest_file(path, &rec) == GV3_BD_MM_UNSUPPORTED, "reject_mp4");

    h_join(path, sizeof path, OUT_DIR, "fix_geom.txt");
    check(h_write(path, "geom translate 3 4 point 1 2\n", 29), "write_geom_desc");
    check(gv3_bd_mm_ingest_file(path, &rec) == GV3_BD_MM_OK, "ingest_geom_desc");
    check(rec.kind == GV3_BD_MM_KIND_GEOM && rec.geom_ox == 4 && rec.geom_oy == 6, "geom_eval");

    memset(&world, 0, sizeof world);
    world.magic = DM_MAGIC;
    world.version = DM_VER;
    world.seed = 29;
    world.nplace = 4;
    world.place[0].name[0] = 'm';
    world.place[0].name[1] = 'i';
    world.place[0].name[2] = 'l';
    world.place[0].name[3] = 'l';
    world.place[3].name[0] = 'h';
    world.place[3].name[1] = 'o';
    world.place[3].name[2] = 'l';
    world.place[3].name[3] = 'l';
    world.place[3].name[4] = 'o';
    world.place[3].name[5] = 'w';
    world.place[3].threat = 1;
    check(gv3_gpwr_init() == GPWR_OK, "gpwr_init");
    h_join(cache, sizeof cache, OUT_DIR, "gpwr_cache");
    check(gv3_gpwr_bind(cache) == GPWR_OK, "gpwr_bind");
    check(gv3_gpwr_mesh(&world, 3, obj, sizeof obj) == GPWR_OK, "gpwr_mesh_emit");
    h_join(path, sizeof path, OUT_DIR, "fix_gpwr.obj");
    check(h_write(path, obj, h_len(obj)), "write_gpwr_obj");
    check(gv3_bd_mm_ingest_file(path, &rec) == GV3_BD_MM_OK, "ingest_gpwr_obj");
    check(rec.kind == GV3_BD_MM_KIND_GEOM && rec.verts >= 8 && rec.faces >= 6, "gpwr_obj_counts");
    check(gv3_gpwr_save(0) == GPWR_OK, "gpwr_save");
    memset(&gcache, 0, sizeof gcache);
    check(gv3_gpwr_load(&gcache) == GPWR_OK && gcache.magic == GPWR_MAGIC, "gpwr_load");

    check(gv3_bd_mm_ingest_gppr_mesh(12648430u, &rec) == GV3_BD_MM_OK, "ingest_gppr_mesh");
    check(rec.kind == GV3_BD_MM_KIND_GEOM && rec.verts > 0 && rec.faces > 0, "gppr_mesh_counts");
    check(gv3_bd_mm_ingest_gppr_mesh(12648430u, &rec2) == GV3_BD_MM_OK, "ingest_gppr_mesh_repeat");
    check(gv_same(rec.sha256, rec2.sha256, 32), "gppr_mesh_hash_stable");

    log_s("CHECKS=");
    h_u32(g_log, sizeof g_log, &g_logn, g_checks);
    log_s("\r\nFAILS=");
    h_u32(g_log, sizeof g_log, &g_logn, g_fail);
    log_s("\r\n");

    rec_s("TASK_ID=BD06\r\n");
    rec_s("OWNER=BD06 Multimodal ingestion\r\n");
    rec_s("ROLE=BACKGROUND_WORKER\r\n");
    rec_s("REPO=F:\\rawrxd\r\n");
    rec_s("BRANCH=codex/genesis-native-push\r\n");
    rec_s("HEAD=");
    rec_s(HEAD);
    rec_s("\r\nMOTD_ACK=1\r\n");
    rec_s("EXECUTION_MODE=BACKGROUND_WORKER\r\n");
    rec_s("FILES=\r\n");
    rec_s("  F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_mm.h\r\n");
    rec_s("  F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_mm.c\r\n");
    rec_s("  F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_mm_harness.c\r\n");
    rec_s("REUSED=gv3_media.c,gv3_vision_ir.c,gv3_mm_image.c,gv3_mm_audio.c,gv3_mm_video.c,gv3_mm_xfer.c,gv3_gpwr.c,gv3_gppr.c,gv3_gppr_read_bmp,gv3_gppr_geom_call\r\n");
    rec_s("SOURCE_FILES=READ_ONLY\r\n");
    rec_s("COMPILE_COMMAND=cl /nologo /W3 /GS- /Gs1000000 /Zl /O2 /DGV3_RT_HAS_MEM ... /link /NODEFAULTLIB /ENTRY:bd_mm_entry /SUBSYSTEM:CONSOLE /STACK:2097152,2097152 kernel32.lib\r\n");
    rec_s("HARNESS_RESULT=");
    rec_s(g_fail ? "FAIL" : "PASS");
    rec_s("\r\nCHECKS=");
    rec_u(g_checks);
    rec_s("\r\nFAILS=");
    rec_u(g_fail);
    rec_s("\r\nPHOTOREAL_CLAIMED=0\r\nUNRESTRICTED_VISION_CLAIMED=0\r\n");
    rec_s("ISOLATED_PASS_IS_NOT_MIND_COMPLETION=1\r\n");
    rec_s("CMAKE_MIND_WIRING=NOT_RUN\r\n");
    rec_s("COMMIT=0\r\nPUSH=0\r\nPROMOTE=0\r\nCERTIFIED=0\r\nRELEASE=HELD\r\nTIP_CLIMB=HOLD\r\n");

    if (h_sha_file("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_mm.h", sha)) {
        h_hex(hex, sha, 32);
        rec_s("SHA256_gv3_bd_mm.h=");
        rec_s(hex);
        rec_s("\r\n");
    }
    if (h_sha_file("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_mm.c", sha)) {
        h_hex(hex, sha, 32);
        rec_s("SHA256_gv3_bd_mm.c=");
        rec_s(hex);
        rec_s("\r\n");
    }
    if (h_sha_file("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_mm_harness.c", sha)) {
        h_hex(hex, sha, 32);
        rec_s("SHA256_gv3_bd_mm_harness.c=");
        rec_s(hex);
        rec_s("\r\n");
    }
    h_join(path, sizeof path, OUT_DIR, "gv3_bd_mm_harness.exe");
    if (h_sha_file(path, sha)) {
        h_hex(hex, sha, 32);
        rec_s("SHA256_gv3_bd_mm_harness.exe=");
        rec_s(hex);
        rec_s("\r\n");
    }
    h_join(path, sizeof path, OUT_DIR, "fix_two_blobs.bmp");
    if (h_sha_file(path, sha)) {
        h_hex(hex, sha, 32);
        rec_s("SHA256_fix_two_blobs.bmp=");
        rec_s(hex);
        rec_s("\r\n");
    }
    h_join(path, sizeof path, OUT_DIR, "fix_burst.wav");
    if (h_sha_file(path, sha)) {
        h_hex(hex, sha, 32);
        rec_s("SHA256_fix_burst.wav=");
        rec_s(hex);
        rec_s("\r\n");
    }
    h_join(path, sizeof path, OUT_DIR, "fix_move.gv3v");
    if (h_sha_file(path, sha)) {
        h_hex(hex, sha, 32);
        rec_s("SHA256_fix_move.gv3v=");
        rec_s(hex);
        rec_s("\r\n");
    }
    h_join(path, sizeof path, OUT_DIR, "fix_gpwr.obj");
    if (h_sha_file(path, sha)) {
        h_hex(hex, sha, 32);
        rec_s("SHA256_fix_gpwr.obj=");
        rec_s(hex);
        rec_s("\r\n");
    }

    rec_s("OUTCOMES=\r\n");
    rec_s(g_log);
    rec_s("BLOCKERS=");
    rec_s(g_fail ? "HARNESS_FAIL" : "NONE_FOR_ISOLATED_INGEST");
    rec_s("\r\nNEXT_PARENT_ACTION=CMake and Mind wiring of gv3_bd_mm after receipts\r\n");

    h_join(path, sizeof path, OUT_DIR, "RECEIPT.txt");
    h_write(path, g_receipt, g_rn);
    h_join(path, sizeof path, OUT_DIR, "harness_out.txt");
    h_write(path, g_log, g_logn);

    outh = GetStdHandle(STD_OUTPUT_HANDLE);
    WriteFile(outh, g_log, g_logn, &wr, 0);
    ExitProcess(g_fail ? 1u : 0u);
}
