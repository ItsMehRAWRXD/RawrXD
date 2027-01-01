/* Bounded multimodal video sequence and temporal change recovery.
   Kernel32 only, no CRT. Integer proxies only. Not photorealistic.
*/
#include "gv3_mm_video.h"

static void vid_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static int vid_is_red(u32 r, u32 g, u32 b)
{
    return r >= 180u && g <= 80u && b <= 80u;
}

int gv3_mm_vid_clear(Gv3MmVideo *v)
{
    u32 i;
    if (!v)
        return GV3_MM_VID_INVALID;
    for (i = 0; i < GV3_MM_VID_MAX_FRAMES; i++)
        gv3_mm_img_destroy(&v->frames[i]);
    vid_zero(v, sizeof *v);
    return GV3_MM_VID_OK;
}

void gv3_mm_vid_destroy(Gv3MmVideo *v)
{
    if (!v)
        return;
    gv3_mm_vid_clear(v);
}

int gv3_mm_vid_create(Gv3MmVideo *v, u32 nframes, u32 w, u32 h)
{
    u32 i;
    int rc;
    if (!v)
        return GV3_MM_VID_INVALID;
    gv3_mm_vid_destroy(v);
    if (!nframes || !w || !h)
        return GV3_MM_VID_INVALID;
    if (nframes > GV3_MM_VID_MAX_FRAMES)
        return GV3_MM_VID_CAPACITY;
    if (w > GV3_MM_IMG_MAX_DIM || h > GV3_MM_IMG_MAX_DIM)
        return GV3_MM_VID_CAPACITY;
    for (i = 0; i < nframes; i++) {
        rc = gv3_mm_img_create(&v->frames[i], w, h);
        if (rc != GV3_MM_IMG_OK) {
            gv3_mm_vid_destroy(v);
            return rc == GV3_MM_IMG_OOM ? GV3_MM_VID_OOM : GV3_MM_VID_INVALID;
        }
        rc = gv3_mm_img_fill(&v->frames[i], 16u, 16u, 24u);
        if (rc != GV3_MM_IMG_OK) {
            gv3_mm_vid_destroy(v);
            return GV3_MM_VID_INVALID;
        }
    }
    v->nframes = nframes;
    v->w = w;
    v->h = h;
    return GV3_MM_VID_OK;
}

static int vid_draw_blob(Gv3MmRaster *r, u32 x0, u32 y0, u32 side)
{
    u32 x, y, x1, y1;
    if (!r || !side)
        return GV3_MM_VID_INVALID;
    if (x0 + side > r->w || y0 + side > r->h)
        return GV3_MM_VID_INVALID;
    x1 = x0 + side - 1u;
    y1 = y0 + side - 1u;
    for (y = y0; y <= y1; y++) {
        for (x = x0; x <= x1; x++) {
            if (gv3_mm_img_set(r, x, y, 220u, 32u, 32u) != GV3_MM_IMG_OK)
                return GV3_MM_VID_INVALID;
        }
    }
    return GV3_MM_VID_OK;
}

int gv3_mm_vid_synth_moving_blob(Gv3MmVideo *v, u32 nframes, u32 w, u32 h)
{
    u32 i, x0, y0, step, max_x;
    int rc;
    if (nframes < 2u)
        return GV3_MM_VID_INVALID;
    if (w < GV3_MM_VID_BLOB + 4u || h < GV3_MM_VID_BLOB + 4u)
        return GV3_MM_VID_INVALID;
    rc = gv3_mm_vid_create(v, nframes, w, h);
    if (rc != GV3_MM_VID_OK)
        return rc;
    y0 = (h - GV3_MM_VID_BLOB) / 2u;
    max_x = w - GV3_MM_VID_BLOB - 2u;
    step = (max_x > 2u) ? ((max_x - 2u) / (nframes - 1u)) : 1u;
    if (!step)
        step = 1u;
    for (i = 0; i < nframes; i++) {
        x0 = 2u + i * step;
        if (x0 > max_x)
            x0 = max_x;
        rc = vid_draw_blob(&v->frames[i], x0, y0, GV3_MM_VID_BLOB);
        if (rc != GV3_MM_VID_OK) {
            gv3_mm_vid_destroy(v);
            return rc;
        }
    }
    return GV3_MM_VID_OK;
}

int gv3_mm_vid_blob_centroid(const Gv3MmRaster *r, i64 *cx, i64 *cy, u32 *n_out)
{
    u32 x, y, red, green, blue, n;
    u64 sx, sy;
    if (!r || !cx || !cy || !n_out)
        return GV3_MM_VID_INVALID;
    *cx = 0;
    *cy = 0;
    *n_out = 0;
    n = 0;
    sx = sy = 0;
    for (y = 0; y < r->h; y++) {
        for (x = 0; x < r->w; x++) {
            if (gv3_mm_img_get(r, x, y, &red, &green, &blue) != GV3_MM_IMG_OK)
                return GV3_MM_VID_INVALID;
            if (vid_is_red(red, green, blue)) {
                n++;
                sx += x;
                sy += y;
            }
        }
    }
    if (!n)
        return GV3_MM_VID_REJECT;
    *n_out = n;
    *cx = (i64)(sx / n);
    *cy = (i64)(sy / n);
    return GV3_MM_VID_OK;
}

int gv3_mm_vid_recover_change(const Gv3MmVideo *v, Gv3MmVidChange *out)
{
    u32 n0 = 0, n1 = 0;
    int rc;
    if (!out)
        return GV3_MM_VID_INVALID;
    vid_zero(out, sizeof *out);
    if (!v || v->nframes < 2u || v->nframes > GV3_MM_VID_MAX_FRAMES)
        return GV3_MM_VID_INVALID;
    if (v->frames[0].w != v->w || v->frames[v->nframes - 1u].w != v->w)
        return GV3_MM_VID_INVALID;
    rc = gv3_mm_vid_blob_centroid(&v->frames[0], &out->cx0, &out->cy0, &n0);
    if (rc != GV3_MM_VID_OK)
        return rc;
    rc = gv3_mm_vid_blob_centroid(&v->frames[v->nframes - 1u], &out->cx1, &out->cy1, &n1);
    if (rc != GV3_MM_VID_OK)
        return rc;
    out->nframes = v->nframes;
    out->blob_found_first = 1;
    out->blob_found_last = 1;
    out->dx = out->cx1 - out->cx0;
    out->dy = out->cy1 - out->cy0;
    if (out->dx > 0)
        out->direction = GV3_MM_VID_DIR_RIGHT;
    else if (out->dx < 0)
        out->direction = GV3_MM_VID_DIR_LEFT;
    else
        out->direction = GV3_MM_VID_DIR_STILL;
    out->changed = (out->dx != 0 || out->dy != 0) ? 1u : 0u;
    return GV3_MM_VID_OK;
}

int gv3_mm_vid_save_frame_ppm(const Gv3MmVideo *v, u32 index, const char *path)
{
    int rc;
    if (!v || !path || index >= v->nframes)
        return GV3_MM_VID_INVALID;
    rc = gv3_mm_img_save_ppm_file(&v->frames[index], path);
    if (rc == GV3_MM_IMG_OK)
        return GV3_MM_VID_OK;
    if (rc == GV3_MM_IMG_OOM)
        return GV3_MM_VID_OOM;
    return GV3_MM_VID_INVALID;
}
