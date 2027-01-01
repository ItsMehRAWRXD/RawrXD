/* Original artistic style generation. Kernel32 only, no CRT. */
#include "gv3_art_style.h"

static void style_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 style_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static u32 uabs_diff(u32 a, u32 b)
{
    return a > b ? a - b : b - a;
}

static int color_ok(u32 r, u32 g, u32 bl)
{
    return r <= 255u && g <= 255u && bl <= 255u;
}

static int buf_ok(const Gv3StyleBuf *b)
{
    u32 pixels, bytes;
    if (!b || !b->px || !b->w || !b->h)
        return 0;
    if (b->w > GV3_STYLE_MAX_DIM || b->h > GV3_STYLE_MAX_DIM)
        return 0;
    if (b->bpp != GV3_STYLE_BPP_RGB)
        return 0;
    if (!style_mul_ok(b->w, b->h, &pixels) || pixels > GV3_STYLE_MAX_PIXELS)
        return 0;
    if (!style_mul_ok(pixels, b->bpp, &bytes) || bytes != b->bytes)
        return 0;
    return 1;
}

static int pix_off(const Gv3StyleBuf *b, u32 x, u32 y, u32 *off)
{
    u64 i;
    if (!b || !off || x >= b->w || y >= b->h)
        return 0;
    i = ((u64)y * (u64)b->w + (u64)x) * 3ull;
    if (i > 0xFFFFFFFFull || i + 3ull > (u64)b->bytes)
        return 0;
    *off = (u32)i;
    return 1;
}

static u32 mix_ch(u32 bg, u32 fg, u32 contrast)
{
    if (fg >= bg)
        return bg + ((fg - bg) * contrast) / 255u;
    return bg - ((bg - fg) * contrast) / 255u;
}

int gv3_style_palette_supported(u32 palette)
{
    return palette == GV3_STYLE_PAL_INK || palette == GV3_STYLE_PAL_EMBER ||
           palette == GV3_STYLE_PAL_MOSS || palette == GV3_STYLE_PAL_DUSK;
}

int gv3_style_family_supported(u32 family)
{
    return family == GV3_STYLE_FAM_LINE || family == GV3_STYLE_FAM_DISK ||
           family == GV3_STYLE_FAM_CHEVRON || family == GV3_STYLE_FAM_HATCH;
}

int gv3_style_spec_check(const Gv3ArtStyleSpec *s)
{
    if (!s)
        return GV3_STYLE_INVALID;
    if (!gv3_style_palette_supported(s->palette) || !gv3_style_family_supported(s->family))
        return GV3_STYLE_UNSUPPORTED;
    if (s->density < 1u || s->density > 255u)
        return GV3_STYLE_INVALID;
    if (s->contrast < 1u || s->contrast > 255u)
        return GV3_STYLE_INVALID;
    return GV3_STYLE_OK;
}

int gv3_style_palette_rgb(u32 palette, u32 *bg_r, u32 *bg_g, u32 *bg_b,
                          u32 *fg_r, u32 *fg_g, u32 *fg_b)
{
    if (!bg_r || !bg_g || !bg_b || !fg_r || !fg_g || !fg_b)
        return GV3_STYLE_INVALID;
    if (!gv3_style_palette_supported(palette))
        return GV3_STYLE_UNSUPPORTED;
    if (palette == GV3_STYLE_PAL_INK) {
        *bg_r = 18u;
        *bg_g = 20u;
        *bg_b = 24u;
        *fg_r = 228u;
        *fg_g = 232u;
        *fg_b = 236u;
    } else if (palette == GV3_STYLE_PAL_EMBER) {
        *bg_r = 28u;
        *bg_g = 12u;
        *bg_b = 8u;
        *fg_r = 232u;
        *fg_g = 88u;
        *fg_b = 36u;
    } else if (palette == GV3_STYLE_PAL_MOSS) {
        *bg_r = 10u;
        *bg_g = 22u;
        *bg_b = 14u;
        *fg_r = 72u;
        *fg_g = 168u;
        *fg_b = 88u;
    } else {
        *bg_r = 14u;
        *bg_g = 12u;
        *bg_b = 32u;
        *fg_r = 176u;
        *fg_g = 112u;
        *fg_b = 208u;
    }
    return GV3_STYLE_OK;
}

u32 gv3_style_cell(u32 density)
{
    if (density < 1u || density > 255u)
        return 0;
    return 8u + ((255u - density) * 24u) / 255u;
}

u32 gv3_style_stroke(u32 cell)
{
    if (cell < 8u)
        return 0;
    return 1u + cell / 8u;
}

int gv3_style_cover(const Gv3ArtStyleSpec *s, u32 x, u32 y, u32 *hit)
{
    u32 cell, stroke, ox, oy, sx, sy, cx, cy, rad, dx, dy, half, m1, m2, d1, d2;
    int rc;
    rc = gv3_style_spec_check(s);
    if (rc != GV3_STYLE_OK)
        return rc;
    if (!hit)
        return GV3_STYLE_INVALID;
    cell = gv3_style_cell(s->density);
    stroke = gv3_style_stroke(cell);
    if (!cell || !stroke || stroke >= cell)
        return GV3_STYLE_INVALID;
    ox = s->seed % cell;
    oy = (s->seed / 17u) % cell;
    sx = (x + ox) % cell;
    sy = (y + oy) % cell;
    *hit = 0;
    if (s->family == GV3_STYLE_FAM_LINE) {
        if (sx < stroke)
            *hit = 1;
        return GV3_STYLE_OK;
    }
    if (s->family == GV3_STYLE_FAM_DISK) {
        cx = cell / 2u;
        cy = cell / 2u;
        rad = cell / 3u;
        if (!rad)
            rad = 1u;
        dx = uabs_diff(sx, cx);
        dy = uabs_diff(sy, cy);
        if (dx * dx + dy * dy <= rad * rad)
            *hit = 1;
        return GV3_STYLE_OK;
    }
    if (s->family == GV3_STYLE_FAM_CHEVRON) {
        half = cell / 2u;
        m1 = sx + sy;
        m2 = (cell - 1u - sx) + sy;
        d1 = uabs_diff(m1, half);
        d2 = uabs_diff(m2, half);
        if (d1 < stroke || d2 < stroke)
            *hit = 1;
        return GV3_STYLE_OK;
    }
    if (sx < stroke || sy < stroke)
        *hit = 1;
    return GV3_STYLE_OK;
}

int gv3_style_eval_rgb(const Gv3ArtStyleSpec *s, u32 x, u32 y,
                       u32 *r, u32 *g, u32 *bl)
{
    u32 hit, bg_r, bg_g, bg_b, fg_r, fg_g, fg_b;
    int rc;
    if (!r || !g || !bl)
        return GV3_STYLE_INVALID;
    rc = gv3_style_cover(s, x, y, &hit);
    if (rc != GV3_STYLE_OK)
        return rc;
    rc = gv3_style_palette_rgb(s->palette, &bg_r, &bg_g, &bg_b, &fg_r, &fg_g, &fg_b);
    if (rc != GV3_STYLE_OK)
        return rc;
    if (hit) {
        *r = mix_ch(bg_r, fg_r, s->contrast);
        *g = mix_ch(bg_g, fg_g, s->contrast);
        *bl = mix_ch(bg_b, fg_b, s->contrast);
    } else {
        *r = bg_r;
        *g = bg_g;
        *bl = bg_b;
    }
    return GV3_STYLE_OK;
}

int gv3_style_create(Gv3StyleBuf *b, u32 w, u32 h)
{
    u32 pixels, bytes;
    void *px;
    if (!b)
        return GV3_STYLE_INVALID;
    if (b->owned && b->px)
        gv3_style_destroy(b);
    style_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_STYLE_INVALID;
    if (w > GV3_STYLE_MAX_DIM || h > GV3_STYLE_MAX_DIM)
        return GV3_STYLE_CAPACITY;
    if (!style_mul_ok(w, h, &pixels) || pixels > GV3_STYLE_MAX_PIXELS || !pixels)
        return GV3_STYLE_CAPACITY;
    if (!style_mul_ok(pixels, GV3_STYLE_BPP_RGB, &bytes) || !bytes)
        return GV3_STYLE_CAPACITY;
    px = VirtualAlloc(0, (SIZE_T)bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_STYLE_OOM;
    b->w = w;
    b->h = h;
    b->bpp = GV3_STYLE_BPP_RGB;
    b->bytes = bytes;
    b->px = (u8 *)px;
    b->owned = 1;
    style_zero(b->px, bytes);
    return GV3_STYLE_OK;
}

void gv3_style_destroy(Gv3StyleBuf *b)
{
    if (!b)
        return;
    if (b->owned && b->px)
        VirtualFree(b->px, 0, MEM_RELEASE);
    style_zero(b, sizeof *b);
}

int gv3_style_bind_rgb(Gv3StyleBuf *b, u8 *px, u32 w, u32 h, u32 nbytes)
{
    u32 pixels, bytes;
    if (!b || !px)
        return GV3_STYLE_INVALID;
    if (b->owned && b->px)
        gv3_style_destroy(b);
    style_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_STYLE_INVALID;
    if (w > GV3_STYLE_MAX_DIM || h > GV3_STYLE_MAX_DIM)
        return GV3_STYLE_CAPACITY;
    if (!style_mul_ok(w, h, &pixels) || pixels > GV3_STYLE_MAX_PIXELS)
        return GV3_STYLE_CAPACITY;
    if (!style_mul_ok(pixels, GV3_STYLE_BPP_RGB, &bytes) || bytes != nbytes)
        return GV3_STYLE_INVALID;
    b->w = w;
    b->h = h;
    b->bpp = GV3_STYLE_BPP_RGB;
    b->bytes = bytes;
    b->px = px;
    b->owned = 0;
    return GV3_STYLE_OK;
}

int gv3_style_fill_rgb(Gv3StyleBuf *b, u32 r, u32 g, u32 bl)
{
    u32 i;
    if (!buf_ok(b) || !color_ok(r, g, bl))
        return GV3_STYLE_INVALID;
    i = 0;
    while (i < b->bytes) {
        b->px[i++] = (u8)r;
        b->px[i++] = (u8)g;
        b->px[i++] = (u8)bl;
    }
    return GV3_STYLE_OK;
}

int gv3_style_pixel(const Gv3StyleBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 off;
    if (!r || !g || !bl || !buf_ok(b))
        return GV3_STYLE_INVALID;
    if (!pix_off(b, x, y, &off))
        return GV3_STYLE_INVALID;
    *r = b->px[off];
    *g = b->px[off + 1u];
    *bl = b->px[off + 2u];
    return GV3_STYLE_OK;
}

int gv3_style_set_pixel(Gv3StyleBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl)
{
    u32 off;
    if (!buf_ok(b) || !color_ok(r, g, bl))
        return GV3_STYLE_INVALID;
    if (!pix_off(b, x, y, &off))
        return GV3_STYLE_INVALID;
    b->px[off] = (u8)r;
    b->px[off + 1u] = (u8)g;
    b->px[off + 2u] = (u8)bl;
    return GV3_STYLE_OK;
}

int gv3_style_fnv64(const Gv3StyleBuf *b, u64 *out)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!out || !buf_ok(b))
        return GV3_STYLE_INVALID;
    for (i = 0; i < b->bytes; i++) {
        h ^= b->px[i];
        h *= 1099511628211ull;
    }
    *out = h;
    return GV3_STYLE_OK;
}

int gv3_style_render(Gv3StyleBuf *dest, const Gv3ArtStyleSpec *s)
{
    u32 x, y, r, g, bl;
    int rc;
    if (!buf_ok(dest))
        return GV3_STYLE_INVALID;
    rc = gv3_style_spec_check(s);
    if (rc != GV3_STYLE_OK)
        return rc;
    for (y = 0; y < dest->h; y++) {
        for (x = 0; x < dest->w; x++) {
            rc = gv3_style_eval_rgb(s, x, y, &r, &g, &bl);
            if (rc != GV3_STYLE_OK)
                return rc;
            rc = gv3_style_set_pixel(dest, x, y, r, g, bl);
            if (rc != GV3_STYLE_OK)
                return rc;
        }
    }
    return GV3_STYLE_OK;
}
