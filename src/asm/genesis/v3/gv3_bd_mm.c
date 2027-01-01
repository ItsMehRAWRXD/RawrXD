/* Bounded native multimodal ingestion. Kernel32 only, no CRT.
   Reuses gv3_media, gv3_mm_*, gv3_vision_ir, GPWR and GPPR readers.
   Not photoreal. Not unrestricted vision.
*/
#include "gv3_bd_mm.h"
#include "gv3_mm_image.h"
#include "gv3_mm_audio.h"
#include "gv3_mm_video.h"
#include "gv3_mm_xfer.h"
#include "gv3_vision_ir.h"
#include "gv3_gpwr.h"
#include "gv3_gppr.h"
#include "gv3_gppr_geom_call.h"

static void bd_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void bd_copy(void *d, const void *s, u64 n)
{
    u8 *a = (u8 *)d;
    const u8 *b = (const u8 *)s;
    while (n--)
        *a++ = *b++;
}

static u32 bd_rd16(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8);
}

static u32 bd_rd32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u32 bd_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void bd_copy_str(char *d, u32 cap, const char *s)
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

static u64 bd_fnv(const u8 *p, u32 n)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!p)
        return 0;
    for (i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}

static int bd_starts(const u8 *in, u32 n, const char *s)
{
    u32 i;
    if (!in || !s)
        return 0;
    for (i = 0; s[i]; i++) {
        if (i >= n || in[i] != (u8)s[i])
            return 0;
    }
    return 1;
}

static int bd_has(const u8 *in, u32 n, const char *s)
{
    u32 i, k, m;
    if (!in || !s)
        return 0;
    m = bd_len(s);
    if (!m || m > n)
        return 0;
    for (i = 0; i + m <= n; i++) {
        for (k = 0; k < m; k++) {
            if (in[i + k] != (u8)s[k])
                break;
        }
        if (k == m)
            return 1;
    }
    return 0;
}

static int bd_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (!out || v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static void bd_fill_hash(const u8 *in, u32 n, Gv3BdMmRec *out)
{
    gv_sha(in, n, out->sha256);
    out->fnv = bd_fnv(in, n);
}

static int bd_read_file(const char *path, u8 **buf, u32 *n)
{
    HANDLE h;
    LARGE_INTEGER sz;
    DWORD got = 0;
    u8 *mem;
    if (!path || !path[0] || !buf || !n)
        return GV3_BD_MM_INVALID;
    *buf = 0;
    *n = 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_BD_MM_IO;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) {
        CloseHandle(h);
        return GV3_BD_MM_INVALID;
    }
    if (sz.QuadPart > (LONGLONG)GV3_BD_MM_MAX_FILE) {
        CloseHandle(h);
        return GV3_BD_MM_CAPACITY;
    }
    mem = (u8 *)VirtualAlloc(0, (SIZE_T)sz.QuadPart, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        CloseHandle(h);
        return GV3_BD_MM_OOM;
    }
    if (!ReadFile(h, mem, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart) {
        VirtualFree(mem, 0, MEM_RELEASE);
        CloseHandle(h);
        return GV3_BD_MM_IO;
    }
    CloseHandle(h);
    *buf = mem;
    *n = got;
    return GV3_BD_MM_OK;
}

static int bd_wav_pcm(const u8 *in, u32 n, const u8 **pcm, u32 *pcm_n, u32 *ch, u32 *rate, u32 *bits)
{
    u32 off = 12, fmt = 0, data = 0, data_sz = 0, audio = 0, block;
    if (!in || !pcm || !pcm_n || !ch || !rate || !bits || n < 12)
        return 0;
    if (in[0] != 'R' || in[1] != 'I' || in[2] != 'F' || in[3] != 'F')
        return 0;
    if (in[8] != 'W' || in[9] != 'A' || in[10] != 'V' || in[11] != 'E')
        return 0;
    while (off + 8u <= n) {
        u32 sz = bd_rd32(in + off + 4);
        if (sz > n || off + 8u + sz > n)
            return 0;
        if (in[off] == 'f' && in[off + 1] == 'm' && in[off + 2] == 't' && in[off + 3] == ' ') {
            if (sz < 16)
                return 0;
            audio = bd_rd16(in + off + 8);
            *ch = bd_rd16(in + off + 10);
            *rate = bd_rd32(in + off + 12);
            *bits = bd_rd16(in + off + 22);
            fmt = 1;
        } else if (in[off] == 'd' && in[off + 1] == 'a' && in[off + 2] == 't' && in[off + 3] == 'a') {
            data = off + 8u;
            data_sz = sz;
        }
        off += 8u + sz + (sz & 1u);
        if (off < 8u)
            return 0;
    }
    if (!fmt || !data || audio != 1 || !*ch || !*rate || (*bits != 8 && *bits != 16))
        return 0;
    block = (*bits / 8u) * *ch;
    if (!block || !data_sz || (data_sz % block))
        return 0;
    *pcm = in + data;
    *pcm_n = data_sz;
    return 1;
}

static int bd_mm_image_feat(const u8 *rgb, u32 w, u32 h, Gv3BdMmRec *out)
{
    Gv3MmRaster ras;
    Gv3MmImgFeat feat;
    Gv3MmXferRec rec;
    u32 bytes;
    int rc;
    if (!rgb || !out)
        return GV3_BD_MM_INVALID;
    if (w > GV3_MM_IMG_MAX_DIM || h > GV3_MM_IMG_MAX_DIM)
        return GV3_BD_MM_OK;
    if (!bd_mul_ok(w * h, 3u, &bytes))
        return GV3_BD_MM_CAPACITY;
    bd_zero(&ras, sizeof ras);
    rc = gv3_mm_img_bind(&ras, (u8 *)rgb, w, h, bytes);
    if (rc != GV3_MM_IMG_OK)
        return GV3_BD_MM_OK;
    rc = gv3_mm_img_extract(&ras, &feat);
    if (rc != GV3_MM_IMG_OK)
        return GV3_BD_MM_OK;
    out->mm_feat = 1;
    out->n_red = feat.n_red;
    out->n_blue = feat.n_blue;
    if (gv3_mm_img_label(&feat, out->label, GV3_BD_MM_LABEL) != GV3_MM_IMG_OK)
        out->label[0] = 0;
    if (gv3_mm_xf_from_image(&feat, &rec) == GV3_MM_XF_OK && rec.valid)
        bd_copy_str(out->label, GV3_BD_MM_LABEL, rec.label);
    return GV3_BD_MM_OK;
}

static int bd_decode_image(const u8 *in, u32 n, u8 **rgb_out, u32 *w, u32 *h, u32 *media_kind)
{
    u32 kind, pix, bytes;
    u8 *rgb;
    if (!in || !n || !rgb_out || !w || !h || !media_kind)
        return GV3_BD_MM_INVALID;
    *rgb_out = 0;
    kind = (u32)gv3_media_kind(in, n);
    if (kind == GV3_MK_BMP) {
        if (n < 54)
            return GV3_BD_MM_INVALID;
        if (bd_rd16(in + 28) != 24u)
            return GV3_BD_MM_UNSUPPORTED;
        *media_kind = GV3_MK_BMP;
    } else if (kind == GV3_MK_PPM) {
        *media_kind = GV3_MK_PPM;
    } else if (kind == GV3_MK_PNG) {
        *media_kind = GV3_MK_PNG;
    } else if (kind == GV3_MK_JPEG) {
        *media_kind = GV3_MK_JPEG;
    } else {
        return GV3_BD_MM_UNSUPPORTED;
    }
    rgb = (u8 *)VirtualAlloc(0, (SIZE_T)GV3_BD_MM_MAX_PIXELS * 3u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rgb)
        return GV3_BD_MM_OOM;
    if (!gv3_image_decode(in, n, rgb, GV3_BD_MM_MAX_PIXELS * 3u, w, h)) {
        VirtualFree(rgb, 0, MEM_RELEASE);
        return GV3_BD_MM_REJECT;
    }
    if (!*w || !*h || *w > GV3_BD_MM_MAX_DIM || *h > GV3_BD_MM_MAX_DIM) {
        VirtualFree(rgb, 0, MEM_RELEASE);
        return GV3_BD_MM_CAPACITY;
    }
    if (!bd_mul_ok(*w, *h, &pix) || pix > GV3_BD_MM_MAX_PIXELS || !bd_mul_ok(pix, 3u, &bytes)) {
        VirtualFree(rgb, 0, MEM_RELEASE);
        return GV3_BD_MM_CAPACITY;
    }
    *rgb_out = rgb;
    return GV3_BD_MM_OK;
}

int gv3_bd_mm_clear(Gv3BdMmRec *rec)
{
    if (!rec)
        return GV3_BD_MM_INVALID;
    bd_zero(rec, sizeof *rec);
    return GV3_BD_MM_OK;
}

int gv3_bd_mm_kind_mem(const u8 *in, u32 n)
{
    u32 mk;
    if (!in || !n)
        return GV3_BD_MM_KIND_NONE;
    mk = (u32)gv3_media_kind(in, n);
    if (mk == GV3_MK_PNG || mk == GV3_MK_JPEG || mk == GV3_MK_BMP || mk == GV3_MK_PPM)
        return GV3_BD_MM_KIND_IMAGE;
    if (mk == GV3_MK_WAV)
        return GV3_BD_MM_KIND_AUDIO;
    if (n >= 4 && in[0] == 'G' && in[1] == 'V' && in[2] == '3' && in[3] == 'V')
        return GV3_BD_MM_KIND_VIDEO;
    if (n >= 8 && in[4] == 'f' && in[5] == 't' && in[6] == 'y' && in[7] == 'p')
        return GV3_BD_MM_KIND_NONE;
    if (n >= 12 && in[0] == 'R' && in[1] == 'I' && in[2] == 'F' && in[3] == 'F' &&
        in[8] == 'A' && in[9] == 'V' && in[10] == 'I')
        return GV3_BD_MM_KIND_NONE;
    if (bd_starts(in, n, "geom") || bd_starts(in, n, "geometry") || bd_has(in, n, "affine") ||
        bd_starts(in, n, "#") || bd_starts(in, n, "v ") || bd_has(in, n, "\nv ") || bd_has(in, n, "\nf "))
        return GV3_BD_MM_KIND_GEOM;
    return GV3_BD_MM_KIND_NONE;
}

int gv3_bd_mm_ingest_image_mem(const u8 *in, u32 n, Gv3BdMmRec *out)
{
    u8 *rgb = 0;
    u32 w = 0, h = 0, media_kind = 0;
    int rc;
    if (!out)
        return GV3_BD_MM_INVALID;
    gv3_bd_mm_clear(out);
    if (!in || !n)
        return GV3_BD_MM_INVALID;
    if (n > GV3_BD_MM_MAX_FILE)
        return GV3_BD_MM_CAPACITY;
    rc = bd_decode_image(in, n, &rgb, &w, &h, &media_kind);
    if (rc != GV3_BD_MM_OK)
        return rc;
    if (!gv3_image_stats(rgb, w, h, &out->sem) || !gv3_vision_objects_rgb(rgb, w, h, &out->objects)) {
        VirtualFree(rgb, 0, MEM_RELEASE);
        return GV3_BD_MM_REJECT;
    }
    out->kind = GV3_BD_MM_KIND_IMAGE;
    out->media_kind = media_kind;
    out->width = w;
    out->height = h;
    out->bpp = 24;
    out->mean_luma = out->sem.mean_luma;
    out->edges = out->sem.edges;
    out->unique = out->sem.unique;
    out->sem.kind = media_kind;
    out->sem.objects = out->objects;
    out->sem.measured = 1;
    bd_mm_image_feat(rgb, w, h, out);
    bd_fill_hash(in, n, out);
    bd_copy(out->sem.sha256, out->sha256, 32);
    out->measured = 1;
    VirtualFree(rgb, 0, MEM_RELEASE);
    return GV3_BD_MM_OK;
}

int gv3_bd_mm_ingest_audio_mem(const u8 *in, u32 n, Gv3BdMmRec *out)
{
    const u8 *pcm = 0;
    u32 pcm_n = 0, ch = 0, rate = 0, bits = 0, i, samples;
    Gv3MmWave wave;
    Gv3MmAudEvent ev;
    if (!out)
        return GV3_BD_MM_INVALID;
    gv3_bd_mm_clear(out);
    if (!in || !n)
        return GV3_BD_MM_INVALID;
    if (n > GV3_BD_MM_MAX_FILE)
        return GV3_BD_MM_CAPACITY;
    if ((u32)gv3_media_kind(in, n) != GV3_MK_WAV)
        return GV3_BD_MM_UNSUPPORTED;
    if (!gv3_wav_stats(in, n, &out->sem) || !out->sem.measured)
        return GV3_BD_MM_REJECT;
    if (!bd_wav_pcm(in, n, &pcm, &pcm_n, &ch, &rate, &bits))
        return GV3_BD_MM_REJECT;
    out->kind = GV3_BD_MM_KIND_AUDIO;
    out->media_kind = GV3_MK_WAV;
    out->rate = out->sem.rate;
    out->channels = out->sem.channels;
    out->bits = out->sem.bits;
    out->samples = out->sem.samples;
    out->duration_ms = out->sem.duration_ms;
    out->rms = out->sem.rms;
    out->peak = out->sem.peak;
    out->zc = out->sem.zc;
    out->mean_abs = out->sem.mean_abs;
    if (rate == GV3_MM_AUD_RATE && ch == GV3_MM_AUD_CHANNELS && bits == GV3_MM_AUD_BITS) {
        samples = pcm_n / 2u;
        if (samples && samples <= GV3_MM_AUD_MAX_SAMPLES) {
            bd_zero(&wave, sizeof wave);
            if (gv3_mm_aud_create(&wave, samples, rate) == GV3_MM_AUD_OK) {
                for (i = 0; i < samples; i++) {
                    i16 s = (i16)(short)bd_rd16(pcm + i * 2u);
                    gv3_mm_aud_set(&wave, i, s);
                }
                if (gv3_mm_aud_recover_event(&wave, 500u, &ev) == GV3_MM_AUD_OK) {
                    out->onset_found = ev.found_onset;
                    out->onset = ev.onset;
                    out->mm_feat = 1;
                }
                gv3_mm_aud_destroy(&wave);
            }
        }
    }
    bd_fill_hash(in, n, out);
    out->measured = 1;
    return GV3_BD_MM_OK;
}

int gv3_bd_mm_ingest_video_mem(const u8 *in, u32 n, Gv3BdMmRec *out)
{
    u32 nframes, off, i, w = 0, h = 0, nbytes;
    Gv3BdMmRec frame;
    Gv3MmVideo vid;
    Gv3MmVidChange chg;
    u8 *rgb = 0;
    u32 fw = 0, fh = 0, mk = 0;
    int rc, mm_ok = 1;
    if (!out)
        return GV3_BD_MM_INVALID;
    gv3_bd_mm_clear(out);
    if (!in || n < 8)
        return GV3_BD_MM_INVALID;
    if (n > GV3_BD_MM_MAX_FILE)
        return GV3_BD_MM_CAPACITY;
    if (!(in[0] == 'G' && in[1] == 'V' && in[2] == '3' && in[3] == 'V'))
        return GV3_BD_MM_UNSUPPORTED;
    nframes = bd_rd32(in + 4);
    if (!nframes)
        return GV3_BD_MM_INVALID;
    if (nframes > GV3_BD_MM_MAX_FRAMES)
        return GV3_BD_MM_CAPACITY;
    off = 8;
    bd_zero(&vid, sizeof vid);
    for (i = 0; i < nframes; i++) {
        if (off + 4u > n)
            return GV3_BD_MM_INVALID;
        nbytes = bd_rd32(in + off);
        off += 4u;
        if (!nbytes || off + nbytes > n)
            return GV3_BD_MM_INVALID;
        rc = gv3_bd_mm_ingest_image_mem(in + off, nbytes, &frame);
        if (rc != GV3_BD_MM_OK) {
            if (vid.nframes)
                gv3_mm_vid_destroy(&vid);
            return rc;
        }
        if (!i) {
            w = frame.width;
            h = frame.height;
        } else if (frame.width != w || frame.height != h) {
            if (vid.nframes)
                gv3_mm_vid_destroy(&vid);
            return GV3_BD_MM_INVALID;
        }
        if (mm_ok && w <= GV3_MM_IMG_MAX_DIM && h <= GV3_MM_IMG_MAX_DIM) {
            if (!i) {
                if (gv3_mm_vid_create(&vid, nframes, w, h) != GV3_MM_VID_OK)
                    mm_ok = 0;
            }
            if (mm_ok) {
                rc = bd_decode_image(in + off, nbytes, &rgb, &fw, &fh, &mk);
                if (rc != GV3_BD_MM_OK) {
                    mm_ok = 0;
                } else {
                    u32 y, x;
                    for (y = 0; y < h && mm_ok; y++) {
                        for (x = 0; x < w; x++) {
                            u32 p = (y * w + x) * 3u;
                            if (gv3_mm_img_set(&vid.frames[i], x, y, rgb[p], rgb[p + 1], rgb[p + 2]) !=
                                GV3_MM_IMG_OK) {
                                mm_ok = 0;
                                break;
                            }
                        }
                    }
                    VirtualFree(rgb, 0, MEM_RELEASE);
                    rgb = 0;
                }
            }
        } else {
            mm_ok = 0;
        }
        off += nbytes;
    }
    if (off != n) {
        if (vid.nframes)
            gv3_mm_vid_destroy(&vid);
        return GV3_BD_MM_INVALID;
    }
    out->kind = GV3_BD_MM_KIND_VIDEO;
    out->frames = nframes;
    out->width = w;
    out->height = h;
    out->bpp = 24;
    if (mm_ok && nframes >= 2u) {
        if (gv3_mm_vid_recover_change(&vid, &chg) == GV3_MM_VID_OK) {
            out->change_found = chg.changed;
            out->dx = chg.dx;
            out->dy = chg.dy;
            out->mm_feat = 1;
        }
        gv3_mm_vid_destroy(&vid);
    } else if (vid.nframes) {
        gv3_mm_vid_destroy(&vid);
    }
    bd_fill_hash(in, n, out);
    out->measured = 1;
    return GV3_BD_MM_OK;
}

int gv3_bd_mm_ingest_geom_mem(const u8 *in, u32 n, Gv3BdMmRec *out)
{
    u32 i, verts = 0, faces = 0;
    i64 ox = 0, oy = 0;
    char *text;
    int rc;
    if (!out)
        return GV3_BD_MM_INVALID;
    gv3_bd_mm_clear(out);
    if (!in || !n)
        return GV3_BD_MM_INVALID;
    if (n > GV3_BD_MM_MAX_FILE)
        return GV3_BD_MM_CAPACITY;
    text = (char *)VirtualAlloc(0, n + 1u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!text)
        return GV3_BD_MM_OOM;
    bd_copy(text, in, n);
    text[n] = 0;
    rc = gv3_geom_eval_desc(text, &ox, &oy);
    if (rc == GV3_VIS_OK) {
        out->kind = GV3_BD_MM_KIND_GEOM;
        out->geom_ox = ox;
        out->geom_oy = oy;
        out->mm_feat = 1;
        bd_copy_str(out->label, GV3_BD_MM_LABEL, "geom_desc");
        bd_fill_hash(in, n, out);
        out->measured = 1;
        VirtualFree(text, 0, MEM_RELEASE);
        return GV3_BD_MM_OK;
    }
    i = 0;
    while (i < n) {
        u32 line = i;
        while (i < n && in[i] != '\n')
            i++;
        if (line + 1u < n && in[line] == 'v' && (in[line + 1] == ' ' || in[line + 1] == '\t'))
            verts++;
        if (line + 1u < n && in[line] == 'f' && (in[line + 1] == ' ' || in[line + 1] == '\t'))
            faces++;
        if (verts > GV3_BD_MM_MAX_VERTS || faces > GV3_BD_MM_MAX_FACES) {
            VirtualFree(text, 0, MEM_RELEASE);
            return GV3_BD_MM_CAPACITY;
        }
        if (i < n && in[i] == '\n')
            i++;
    }
    VirtualFree(text, 0, MEM_RELEASE);
    if (!verts || !faces)
        return GV3_BD_MM_REJECT;
    out->kind = GV3_BD_MM_KIND_GEOM;
    out->verts = verts;
    out->faces = faces;
    bd_copy_str(out->label, GV3_BD_MM_LABEL, "obj_mesh");
    bd_fill_hash(in, n, out);
    out->measured = 1;
    return GV3_BD_MM_OK;
}

int gv3_bd_mm_ingest_mem(const u8 *in, u32 n, Gv3BdMmRec *out)
{
    int kind;
    if (!out)
        return GV3_BD_MM_INVALID;
    gv3_bd_mm_clear(out);
    if (!in || !n)
        return GV3_BD_MM_INVALID;
    kind = gv3_bd_mm_kind_mem(in, n);
    if (kind == GV3_BD_MM_KIND_IMAGE)
        return gv3_bd_mm_ingest_image_mem(in, n, out);
    if (kind == GV3_BD_MM_KIND_AUDIO)
        return gv3_bd_mm_ingest_audio_mem(in, n, out);
    if (kind == GV3_BD_MM_KIND_VIDEO)
        return gv3_bd_mm_ingest_video_mem(in, n, out);
    if (kind == GV3_BD_MM_KIND_GEOM)
        return gv3_bd_mm_ingest_geom_mem(in, n, out);
    if (n >= 8 && in[4] == 'f' && in[5] == 't' && in[6] == 'y' && in[7] == 'p')
        return GV3_BD_MM_UNSUPPORTED;
    if (n >= 12 && in[0] == 'R' && in[1] == 'I' && in[2] == 'F' && in[3] == 'F' &&
        in[8] == 'A' && in[9] == 'V' && in[10] == 'I')
        return GV3_BD_MM_UNSUPPORTED;
    if (n >= 2 && in[0] == 'B' && in[1] == 'M')
        return gv3_bd_mm_ingest_image_mem(in, n, out);
    return GV3_BD_MM_UNSUPPORTED;
}

int gv3_bd_mm_ingest_file(const char *path, Gv3BdMmRec *out)
{
    u8 *buf = 0;
    u32 n = 0;
    int rc;
    if (!out)
        return GV3_BD_MM_INVALID;
    gv3_bd_mm_clear(out);
    rc = bd_read_file(path, &buf, &n);
    if (rc != GV3_BD_MM_OK)
        return rc;
    rc = gv3_bd_mm_ingest_mem(buf, n, out);
    VirtualFree(buf, 0, MEM_RELEASE);
    return rc;
}

int gv3_bd_mm_ingest_gppr_bmp_file(const char *path, Gv3BdMmRec *out)
{
    GpprFb fb;
    int rc;
    if (!out)
        return GV3_BD_MM_INVALID;
    gv3_bd_mm_clear(out);
    if (!path || !path[0])
        return GV3_BD_MM_INVALID;
    bd_zero(&fb, sizeof fb);
    rc = gv3_gppr_read_bmp(path, &fb);
    if (rc == GPPR_UNSUPPORTED)
        return GV3_BD_MM_UNSUPPORTED;
    if (rc == GPPR_CAPACITY)
        return GV3_BD_MM_CAPACITY;
    if (rc != GPPR_OK)
        return GV3_BD_MM_IO;
    if (!fb.w || !fb.h || fb.w > GV3_BD_MM_MAX_DIM || fb.h > GV3_BD_MM_MAX_DIM) {
        gv3_gppr_fb_destroy(&fb);
        return GV3_BD_MM_CAPACITY;
    }
    if (!gv3_image_stats(fb.px, fb.w, fb.h, &out->sem) ||
        !gv3_vision_objects_rgb(fb.px, fb.w, fb.h, &out->objects)) {
        gv3_gppr_fb_destroy(&fb);
        return GV3_BD_MM_REJECT;
    }
    out->kind = GV3_BD_MM_KIND_IMAGE;
    out->media_kind = GV3_MK_BMP;
    out->width = fb.w;
    out->height = fb.h;
    out->bpp = 24;
    out->mean_luma = out->sem.mean_luma;
    out->edges = out->sem.edges;
    out->unique = out->sem.unique;
    out->sem.kind = GV3_MK_BMP;
    out->sem.objects = out->objects;
    out->sem.measured = 1;
    bd_mm_image_feat(fb.px, fb.w, fb.h, out);
    bd_fill_hash(fb.px, fb.bytes, out);
    bd_copy(out->sem.sha256, out->sha256, 32);
    out->measured = 1;
    gv3_gppr_fb_destroy(&fb);
    return GV3_BD_MM_OK;
}

int gv3_bd_mm_ingest_gppr_mesh(u32 seed, Gv3BdMmRec *out)
{
    char hex[80];
    u32 nv = 0, nt = 0, np = 0, ni = 0, biome = 0;
    u32 i, nhex;
    if (!out)
        return GV3_BD_MM_INVALID;
    gv3_bd_mm_clear(out);
    bd_zero(hex, sizeof hex);
    if (gv3_gppr_geom_call_generate(seed, hex, sizeof hex, &nv, &nt, &np, &ni, &biome) != 1)
        return GV3_BD_MM_REJECT;
    if (!nv || !nt)
        return GV3_BD_MM_REJECT;
    if (nv > GV3_BD_MM_MAX_VERTS || nt > GV3_BD_MM_MAX_FACES)
        return GV3_BD_MM_CAPACITY;
    nhex = bd_len(hex);
    if (nhex != 64u)
        return GV3_BD_MM_REJECT;
    for (i = 0; i < 32u; i++) {
        u32 hi, lo;
        char a = hex[i * 2u];
        char b = hex[i * 2u + 1u];
        hi = (a >= '0' && a <= '9') ? (u32)(a - '0') : (a >= 'a' && a <= 'f') ? (u32)(a - 'a' + 10) :
             (a >= 'A' && a <= 'F') ? (u32)(a - 'A' + 10) : 256u;
        lo = (b >= '0' && b <= '9') ? (u32)(b - '0') : (b >= 'a' && b <= 'f') ? (u32)(b - 'a' + 10) :
             (b >= 'A' && b <= 'F') ? (u32)(b - 'A' + 10) : 256u;
        if (hi > 15u || lo > 15u)
            return GV3_BD_MM_REJECT;
        out->sha256[i] = (u8)((hi << 4) | lo);
    }
    out->kind = GV3_BD_MM_KIND_GEOM;
    out->verts = nv;
    out->faces = nt;
    out->frames = np;
    out->samples = ni;
    out->unique = biome;
    out->fnv = ((u64)nv << 32) | nt;
    bd_copy_str(out->label, GV3_BD_MM_LABEL, "gppr_mesh");
    out->measured = 1;
    return GV3_BD_MM_OK;
}

int gv3_bd_mm_photoreal_claimed(void)
{
    return 0;
}

int gv3_bd_mm_unrestricted_vision_claimed(void)
{
    return 0;
}

int gv3_bd_mm_unrestricted_3d_claimed(void)
{
    return gv3_gpwr_unrestricted_3d_claimed() || gv3_gppr_unrestricted_3d_claimed();
}
