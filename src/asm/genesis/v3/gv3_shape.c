/* Original integer geometric rasterization. Kernel32 only, no CRT. */
#include "gv3_shape.h"

static void shape_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 shape_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static i64 iabs64(i64 v)
{
    return v < 0 ? -v : v;
}

static i64 imin64(i64 a, i64 b)
{
    return a < b ? a : b;
}

static i64 imax64(i64 a, i64 b)
{
    return a > b ? a : b;
}

static int coord_ok(i64 v)
{
    return iabs64(v) <= (i64)GV3_SHAPE_COORD_LIM;
}

static int color_ok(u32 r, u32 g, u32 bl)
{
    return r <= 255u && g <= 255u && bl <= 255u;
}

static int buf_ok(const Gv3ShapeBuf *b)
{
    u32 pixels, bytes;
    if (!b || !b->px || !b->w || !b->h)
        return 0;
    if (b->w > GV3_SHAPE_MAX_DIM || b->h > GV3_SHAPE_MAX_DIM)
        return 0;
    if (b->bpp != GV3_SHAPE_BPP_RGB)
        return 0;
    if (!shape_mul_ok(b->w, b->h, &pixels) || pixels > GV3_SHAPE_MAX_PIXELS)
        return 0;
    if (!shape_mul_ok(pixels, b->bpp, &bytes) || bytes != b->bytes)
        return 0;
    return 1;
}

static int pix_off(const Gv3ShapeBuf *b, u32 x, u32 y, u32 *off)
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

static void plot_clip(Gv3ShapeBuf *b, i64 x, i64 y, u32 r, u32 g, u32 bl)
{
    u32 off;
    if (x < 0 || y < 0)
        return;
    if (x >= (i64)b->w || y >= (i64)b->h)
        return;
    if (!pix_off(b, (u32)x, (u32)y, &off))
        return;
    b->px[off] = (u8)r;
    b->px[off + 1u] = (u8)g;
    b->px[off + 2u] = (u8)bl;
}

static i64 edge_fn(i64 ax, i64 ay, i64 bx, i64 by, i64 px, i64 py)
{
    return (bx - ax) * (py - ay) - (by - ay) * (px - ax);
}

static int thick_seg(i64 x0, i64 y0, i64 x1, i64 y1, u32 t, i64 x, i64 y)
{
    i64 abx, aby, apx, apy, bpx, bpy, len2, dot, cross, tt, d2;
    tt = (i64)t * (i64)t;
    abx = x1 - x0;
    aby = y1 - y0;
    apx = x - x0;
    apy = y - y0;
    len2 = abx * abx + aby * aby;
    if (!len2) {
        d2 = apx * apx + apy * apy;
        return d2 <= tt;
    }
    dot = apx * abx + apy * aby;
    if (dot < 0) {
        d2 = apx * apx + apy * apy;
        return d2 <= tt;
    }
    if (dot > len2) {
        bpx = x - x1;
        bpy = y - y1;
        d2 = bpx * bpx + bpy * bpy;
        return d2 <= tt;
    }
    cross = abx * apy - aby * apx;
    return cross * cross <= tt * len2;
}

static int cover_rect(const Gv3Shape *s, i64 x, i64 y)
{
    i64 xa, xb, ya, yb, t;
    xa = imin64(s->x0, s->x1);
    xb = imax64(s->x0, s->x1);
    ya = imin64(s->y0, s->y1);
    yb = imax64(s->y0, s->y1);
    if (x < xa || x > xb || y < ya || y > yb)
        return 0;
    if (s->mode == GV3_SHAPE_MODE_FILL)
        return 1;
    t = (i64)s->thickness;
    if (xa + t <= xb - t && ya + t <= yb - t) {
        if (x >= xa + t && x <= xb - t && y >= ya + t && y <= yb - t)
            return 0;
    }
    return 1;
}

static int cover_circle(const Gv3Shape *s, i64 x, i64 y)
{
    i64 dx, dy, d2, rad, inner, rr, ir;
    rad = s->x1;
    dx = x - s->x0;
    dy = y - s->y0;
    d2 = dx * dx + dy * dy;
    rr = rad * rad;
    if (s->mode == GV3_SHAPE_MODE_FILL)
        return d2 <= rr;
    inner = rad > (i64)s->thickness ? rad - (i64)s->thickness : 0;
    ir = inner * inner;
    return d2 <= rr && d2 >= ir;
}

static int cover_triangle_fill(i64 x0, i64 y0, i64 x1, i64 y1, i64 x2, i64 y2, i64 x, i64 y)
{
    i64 e0, e1, e2, area;
    area = edge_fn(x0, y0, x1, y1, x2, y2);
    if (!area)
        return 0;
    if (area < 0) {
        i64 tx = x1, ty = y1;
        x1 = x2;
        y1 = y2;
        x2 = tx;
        y2 = ty;
    }
    e0 = edge_fn(x0, y0, x1, y1, x, y);
    e1 = edge_fn(x1, y1, x2, y2, x, y);
    e2 = edge_fn(x2, y2, x0, y0, x, y);
    return e0 >= 0 && e1 >= 0 && e2 >= 0;
}

static int cover_triangle(const Gv3Shape *s, i64 x, i64 y)
{
    if (s->mode == GV3_SHAPE_MODE_FILL)
        return cover_triangle_fill(s->x0, s->y0, s->x1, s->y1, s->x2, s->y2, x, y);
    return thick_seg(s->x0, s->y0, s->x1, s->y1, s->thickness, x, y) ||
           thick_seg(s->x1, s->y1, s->x2, s->y2, s->thickness, x, y) ||
           thick_seg(s->x2, s->y2, s->x0, s->y0, s->thickness, x, y);
}

static int shape_desc_ok(const Gv3Shape *s)
{
    i64 area;
    if (!s)
        return GV3_SHAPE_INVALID;
    if (!gv3_shape_kind_supported(s->kind))
        return GV3_SHAPE_UNSUPPORTED;
    if (!gv3_shape_mode_supported(s->mode))
        return GV3_SHAPE_UNSUPPORTED;
    if (!color_ok(s->r, s->g, s->b))
        return GV3_SHAPE_INVALID;
    if (!coord_ok(s->x0) || !coord_ok(s->y0) || !coord_ok(s->x1) || !coord_ok(s->y1))
        return GV3_SHAPE_INVALID;
    if (s->kind == GV3_SHAPE_KIND_TRIANGLE) {
        if (!coord_ok(s->x2) || !coord_ok(s->y2))
            return GV3_SHAPE_INVALID;
        area = edge_fn(s->x0, s->y0, s->x1, s->y1, s->x2, s->y2);
        if (!area)
            return GV3_SHAPE_INVALID;
    }
    if (s->kind == GV3_SHAPE_KIND_CIRCLE) {
        if (s->x1 < 1 || s->x1 > (i64)GV3_SHAPE_COORD_LIM)
            return GV3_SHAPE_INVALID;
    }
    if (s->kind == GV3_SHAPE_KIND_LINE && s->mode != GV3_SHAPE_MODE_STROKE)
        return GV3_SHAPE_INVALID;
    if (s->mode == GV3_SHAPE_MODE_STROKE) {
        if (s->thickness < 1u || s->thickness > GV3_SHAPE_MAX_THICK)
            return GV3_SHAPE_INVALID;
    }
    return GV3_SHAPE_OK;
}

static void bbox_of(const Gv3Shape *s, i64 *xa, i64 *ya, i64 *xb, i64 *yb)
{
    i64 pad = 0;
    if (s->mode == GV3_SHAPE_MODE_STROKE)
        pad = (i64)s->thickness;
    if (s->kind == GV3_SHAPE_KIND_RECT) {
        *xa = imin64(s->x0, s->x1);
        *xb = imax64(s->x0, s->x1);
        *ya = imin64(s->y0, s->y1);
        *yb = imax64(s->y0, s->y1);
        return;
    }
    if (s->kind == GV3_SHAPE_KIND_CIRCLE) {
        *xa = s->x0 - s->x1;
        *xb = s->x0 + s->x1;
        *ya = s->y0 - s->x1;
        *yb = s->y0 + s->x1;
        return;
    }
    if (s->kind == GV3_SHAPE_KIND_TRIANGLE) {
        *xa = imin64(s->x0, imin64(s->x1, s->x2)) - pad;
        *xb = imax64(s->x0, imax64(s->x1, s->x2)) + pad;
        *ya = imin64(s->y0, imin64(s->y1, s->y2)) - pad;
        *yb = imax64(s->y0, imax64(s->y1, s->y2)) + pad;
        return;
    }
    *xa = imin64(s->x0, s->x1) - pad;
    *xb = imax64(s->x0, s->x1) + pad;
    *ya = imin64(s->y0, s->y1) - pad;
    *yb = imax64(s->y0, s->y1) + pad;
}

int gv3_shape_kind_supported(u32 kind)
{
    return kind == GV3_SHAPE_KIND_RECT || kind == GV3_SHAPE_KIND_CIRCLE ||
           kind == GV3_SHAPE_KIND_TRIANGLE || kind == GV3_SHAPE_KIND_LINE;
}

int gv3_shape_mode_supported(u32 mode)
{
    return mode == GV3_SHAPE_MODE_FILL || mode == GV3_SHAPE_MODE_STROKE;
}

int gv3_shape_create(Gv3ShapeBuf *b, u32 w, u32 h)
{
    u32 pixels, bytes;
    void *px;
    if (!b)
        return GV3_SHAPE_INVALID;
    if (b->owned && b->px)
        gv3_shape_destroy(b);
    shape_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_SHAPE_INVALID;
    if (w > GV3_SHAPE_MAX_DIM || h > GV3_SHAPE_MAX_DIM)
        return GV3_SHAPE_CAPACITY;
    if (!shape_mul_ok(w, h, &pixels) || pixels > GV3_SHAPE_MAX_PIXELS)
        return GV3_SHAPE_CAPACITY;
    if (!shape_mul_ok(pixels, GV3_SHAPE_BPP_RGB, &bytes) || !bytes)
        return GV3_SHAPE_CAPACITY;
    px = VirtualAlloc(0, (SIZE_T)bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_SHAPE_OOM;
    b->w = w;
    b->h = h;
    b->bpp = GV3_SHAPE_BPP_RGB;
    b->bytes = bytes;
    b->px = (u8 *)px;
    b->owned = 1;
    shape_zero(b->px, bytes);
    return GV3_SHAPE_OK;
}

void gv3_shape_destroy(Gv3ShapeBuf *b)
{
    if (!b)
        return;
    if (b->owned && b->px)
        VirtualFree(b->px, 0, MEM_RELEASE);
    shape_zero(b, sizeof *b);
}

int gv3_shape_bind_rgb(Gv3ShapeBuf *b, u8 *px, u32 w, u32 h, u32 nbytes)
{
    u32 pixels, bytes;
    if (!b)
        return GV3_SHAPE_INVALID;
    if (b->owned && b->px)
        gv3_shape_destroy(b);
    shape_zero(b, sizeof *b);
    if (!px || !w || !h)
        return GV3_SHAPE_INVALID;
    if (w > GV3_SHAPE_MAX_DIM || h > GV3_SHAPE_MAX_DIM)
        return GV3_SHAPE_CAPACITY;
    if (!shape_mul_ok(w, h, &pixels) || pixels > GV3_SHAPE_MAX_PIXELS)
        return GV3_SHAPE_CAPACITY;
    if (!shape_mul_ok(pixels, GV3_SHAPE_BPP_RGB, &bytes) || bytes != nbytes)
        return GV3_SHAPE_INVALID;
    b->w = w;
    b->h = h;
    b->bpp = GV3_SHAPE_BPP_RGB;
    b->bytes = bytes;
    b->px = px;
    b->owned = 0;
    return GV3_SHAPE_OK;
}

int gv3_shape_fill_rgb(Gv3ShapeBuf *b, u32 r, u32 g, u32 bl)
{
    u32 i;
    if (!buf_ok(b) || !color_ok(r, g, bl))
        return GV3_SHAPE_INVALID;
    for (i = 0; i < b->bytes; i += 3u) {
        b->px[i] = (u8)r;
        b->px[i + 1u] = (u8)g;
        b->px[i + 2u] = (u8)bl;
    }
    return GV3_SHAPE_OK;
}

int gv3_shape_pixel(const Gv3ShapeBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 i;
    if (!r || !g || !bl || !buf_ok(b))
        return GV3_SHAPE_INVALID;
    if (!pix_off(b, x, y, &i))
        return GV3_SHAPE_INVALID;
    *r = b->px[i];
    *g = b->px[i + 1];
    *bl = b->px[i + 2];
    return GV3_SHAPE_OK;
}

int gv3_shape_set_pixel(Gv3ShapeBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl)
{
    u32 i;
    if (!buf_ok(b) || !color_ok(r, g, bl))
        return GV3_SHAPE_INVALID;
    if (!pix_off(b, x, y, &i))
        return GV3_SHAPE_INVALID;
    b->px[i] = (u8)r;
    b->px[i + 1u] = (u8)g;
    b->px[i + 2u] = (u8)bl;
    return GV3_SHAPE_OK;
}

int gv3_shape_fnv64(const Gv3ShapeBuf *b, u64 *out)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!out || !buf_ok(b))
        return GV3_SHAPE_INVALID;
    for (i = 0; i < b->bytes; i++) {
        h ^= b->px[i];
        h *= 1099511628211ull;
    }
    *out = h;
    return GV3_SHAPE_OK;
}

int gv3_shape_cover(const Gv3Shape *s, i64 x, i64 y, u32 *hit)
{
    int rc;
    if (!hit)
        return GV3_SHAPE_INVALID;
    rc = shape_desc_ok(s);
    if (rc != GV3_SHAPE_OK)
        return rc;
    if (!coord_ok(x) || !coord_ok(y))
        return GV3_SHAPE_INVALID;
    if (s->kind == GV3_SHAPE_KIND_RECT)
        *hit = (u32)cover_rect(s, x, y);
    else if (s->kind == GV3_SHAPE_KIND_CIRCLE)
        *hit = (u32)cover_circle(s, x, y);
    else if (s->kind == GV3_SHAPE_KIND_TRIANGLE)
        *hit = (u32)cover_triangle(s, x, y);
    else
        *hit = (u32)thick_seg(s->x0, s->y0, s->x1, s->y1, s->thickness, x, y);
    return GV3_SHAPE_OK;
}

int gv3_shape_draw(Gv3ShapeBuf *b, const Gv3Shape *s)
{
    i64 xa, ya, xb, yb, x, y;
    u32 hit;
    int rc;
    if (!buf_ok(b))
        return GV3_SHAPE_INVALID;
    rc = shape_desc_ok(s);
    if (rc != GV3_SHAPE_OK)
        return rc;
    bbox_of(s, &xa, &ya, &xb, &yb);
    if (xb < 0 || yb < 0 || xa >= (i64)b->w || ya >= (i64)b->h)
        return GV3_SHAPE_OK;
    if (xa < 0)
        xa = 0;
    if (ya < 0)
        ya = 0;
    if (xb >= (i64)b->w)
        xb = (i64)b->w - 1;
    if (yb >= (i64)b->h)
        yb = (i64)b->h - 1;
    for (y = ya; y <= yb; y++) {
        for (x = xa; x <= xb; x++) {
            rc = gv3_shape_cover(s, x, y, &hit);
            if (rc != GV3_SHAPE_OK)
                return rc;
            if (hit)
                plot_clip(b, x, y, s->r, s->g, s->b);
        }
    }
    return GV3_SHAPE_OK;
}

int gv3_shape_rect(Gv3ShapeBuf *b, i64 x0, i64 y0, i64 x1, i64 y1, u32 mode, u32 thickness,
                   u32 r, u32 g, u32 bl)
{
    Gv3Shape s;
    shape_zero(&s, sizeof s);
    s.kind = GV3_SHAPE_KIND_RECT;
    s.mode = mode;
    s.x0 = x0;
    s.y0 = y0;
    s.x1 = x1;
    s.y1 = y1;
    s.thickness = thickness;
    s.r = r;
    s.g = g;
    s.b = bl;
    return gv3_shape_draw(b, &s);
}

int gv3_shape_circle(Gv3ShapeBuf *b, i64 cx, i64 cy, u32 radius, u32 mode, u32 thickness,
                     u32 r, u32 g, u32 bl)
{
    Gv3Shape s;
    shape_zero(&s, sizeof s);
    s.kind = GV3_SHAPE_KIND_CIRCLE;
    s.mode = mode;
    s.x0 = cx;
    s.y0 = cy;
    s.x1 = (i64)radius;
    s.thickness = thickness;
    s.r = r;
    s.g = g;
    s.b = bl;
    return gv3_shape_draw(b, &s);
}

int gv3_shape_triangle(Gv3ShapeBuf *b, i64 x0, i64 y0, i64 x1, i64 y1, i64 x2, i64 y2,
                       u32 mode, u32 thickness, u32 r, u32 g, u32 bl)
{
    Gv3Shape s;
    shape_zero(&s, sizeof s);
    s.kind = GV3_SHAPE_KIND_TRIANGLE;
    s.mode = mode;
    s.x0 = x0;
    s.y0 = y0;
    s.x1 = x1;
    s.y1 = y1;
    s.x2 = x2;
    s.y2 = y2;
    s.thickness = thickness;
    s.r = r;
    s.g = g;
    s.b = bl;
    return gv3_shape_draw(b, &s);
}

int gv3_shape_line(Gv3ShapeBuf *b, i64 x0, i64 y0, i64 x1, i64 y1, u32 thickness,
                   u32 r, u32 g, u32 bl)
{
    Gv3Shape s;
    shape_zero(&s, sizeof s);
    s.kind = GV3_SHAPE_KIND_LINE;
    s.mode = GV3_SHAPE_MODE_STROKE;
    s.x0 = x0;
    s.y0 = y0;
    s.x1 = x1;
    s.y1 = y1;
    s.thickness = thickness;
    s.r = r;
    s.g = g;
    s.b = bl;
    return gv3_shape_draw(b, &s);
}
