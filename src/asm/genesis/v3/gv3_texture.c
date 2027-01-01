/* Original procedural texture synthesis. Kernel32 only, no CRT.
   Buffers are VirtualAlloc'd at the requested width, height, and bpp. */

#include "gv3_texture.h"

static void tex_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 tex_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static int tex_pix_off(const Gv3TexBuf *b, u32 x, u32 y, u32 *off)
{
    u64 i;
    if (!b || !off || x >= b->w || y >= b->h)
        return 0;
    i = ((u64)y * (u64)b->w + (u64)x) * (u64)b->bpp;
    if (i > 0xFFFFFFFFull || i + (u64)b->bpp > (u64)b->bytes)
        return 0;
    *off = (u32)i;
    return 1;
}

static u32 clamp8(u32 v)
{
    return v > 255u ? 255u : v;
}

static u32 unpack_r(u32 c) { return (c >> 16) & 255u; }
static u32 unpack_g(u32 c) { return (c >> 8) & 255u; }
static u32 unpack_b(u32 c) { return c & 255u; }

static u32 fade255(u32 t)
{
    u32 t2;
    if (t > 255u)
        t = 255u;
    t2 = (t * t) / 255u;
    return (t2 * (765u - 2u * t)) / 255u;
}

static u32 lerp255(u32 a, u32 b, u32 t)
{
    if (t > 255u)
        t = 255u;
    return (a * (255u - t) + b * t) / 255u;
}

u32 gv3_tex_hash2(u32 seed, i64 x, i64 y)
{
    u32 h = seed ? seed : 0xA341316Cu;
    h ^= (u32)x * 0x9E3779B1u;
    h = h * 0x85EBCA6Bu + 0xC2B2AE35u;
    h ^= (u32)y * 0x27D4EB2Fu;
    h ^= h >> 16;
    h *= 0x7FEB352Du;
    h ^= h >> 15;
    h *= 0x846CA68Bu;
    h ^= h >> 16;
    return h;
}

int gv3_tex_op_supported(u32 op)
{
    return op == GV3_TEX_OP_SOLID || op == GV3_TEX_OP_CHECKER || op == GV3_TEX_OP_STRIPES ||
           op == GV3_TEX_OP_GRADIENT || op == GV3_TEX_OP_VALUE_NOISE;
}

static int cell_ok(u32 cell)
{
    return cell >= 1u && cell <= 64u;
}

int gv3_tex_eval_op(u32 op, u32 seed, u32 p0, u32 p1, u32 w, u32 h, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 cell, on, n, fx, fy, ux, uy, x0, y0, v00, v10, v01, v11, a, b, rr, gg, bb;
    if (!r || !g || !bl)
        return GV3_TEX_INVALID;
    if (!w || !h || x >= w || y >= h)
        return GV3_TEX_INVALID;
    if (!gv3_tex_op_supported(op))
        return GV3_TEX_UNSUPPORTED;
    if (op == GV3_TEX_OP_SOLID) {
        *r = unpack_r(p0);
        *g = unpack_g(p0);
        *bl = unpack_b(p0);
        return GV3_TEX_OK;
    }
    if (op == GV3_TEX_OP_CHECKER) {
        cell = p0;
        if (!cell_ok(cell))
            return GV3_TEX_INVALID;
        on = ((x / cell) + (y / cell)) & 1u;
        if (on) {
            rr = unpack_r(p1);
            gg = unpack_g(p1);
            bb = unpack_b(p1);
        } else {
            rr = 32u;
            gg = 32u;
            bb = 32u;
        }
        *r = rr;
        *g = gg;
        *bl = bb;
        return GV3_TEX_OK;
    }
    if (op == GV3_TEX_OP_STRIPES) {
        cell = p0;
        if (!cell_ok(cell))
            return GV3_TEX_INVALID;
        on = (x / cell) & 1u;
        if (on) {
            *r = unpack_r(p1);
            *g = unpack_g(p1);
            *bl = unpack_b(p1);
        } else {
            *r = 232u;
            *g = 224u;
            *bl = 208u;
        }
        return GV3_TEX_OK;
    }
    if (op == GV3_TEX_OP_GRADIENT) {
        rr = (w > 1u) ? (x * 255u) / (w - 1u) : 0u;
        gg = (h > 1u) ? (y * 255u) / (h - 1u) : 0u;
        *r = clamp8(rr);
        *g = clamp8(gg);
        *bl = 128u;
        return GV3_TEX_OK;
    }
    cell = p0;
    if (!cell_ok(cell))
        return GV3_TEX_INVALID;
    x0 = x / cell;
    y0 = y / cell;
    fx = ((x % cell) * 255u) / cell;
    fy = ((y % cell) * 255u) / cell;
    ux = fade255(fx);
    uy = fade255(fy);
    v00 = gv3_tex_hash2(seed, (i64)x0, (i64)y0) & 255u;
    v10 = gv3_tex_hash2(seed, (i64)x0 + 1, (i64)y0) & 255u;
    v01 = gv3_tex_hash2(seed, (i64)x0, (i64)y0 + 1) & 255u;
    v11 = gv3_tex_hash2(seed, (i64)x0 + 1, (i64)y0 + 1) & 255u;
    a = lerp255(v00, v10, ux);
    b = lerp255(v01, v11, ux);
    n = lerp255(a, b, uy);
    *r = n;
    *g = (n * 3u) / 4u + 16u;
    if (*g > 255u)
        *g = 255u;
    *bl = 255u - n;
    return GV3_TEX_OK;
}

int gv3_tex_create(Gv3TexBuf *b, u32 w, u32 h, u32 bpp)
{
    u32 pixels, bytes;
    void *px;
    if (!b)
        return GV3_TEX_INVALID;
    if (b->owned && b->px)
        gv3_tex_destroy(b);
    tex_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_TEX_INVALID;
    if (w > GV3_TEX_MAX_DIM || h > GV3_TEX_MAX_DIM)
        return GV3_TEX_CAPACITY;
    if (bpp != GV3_TEX_BPP_GRAY && bpp != GV3_TEX_BPP_RGB)
        return GV3_TEX_UNSUPPORTED;
    if (!tex_mul_ok(w, h, &pixels) || pixels > GV3_TEX_MAX_PIXELS)
        return GV3_TEX_CAPACITY;
    if (!tex_mul_ok(pixels, bpp, &bytes) || !bytes)
        return GV3_TEX_CAPACITY;
    px = VirtualAlloc(0, (SIZE_T)bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_TEX_OOM;
    b->w = w;
    b->h = h;
    b->bpp = bpp;
    b->bytes = bytes;
    b->px = (u8 *)px;
    b->owned = 1;
    tex_zero(b->px, bytes);
    return GV3_TEX_OK;
}

void gv3_tex_destroy(Gv3TexBuf *b)
{
    if (!b)
        return;
    if (b->owned && b->px)
        VirtualFree(b->px, 0, MEM_RELEASE);
    tex_zero(b, sizeof *b);
}

static int buf_ok(const Gv3TexBuf *b)
{
    u32 pixels, bytes;
    if (!b || !b->px || !b->w || !b->h)
        return 0;
    if (b->w > GV3_TEX_MAX_DIM || b->h > GV3_TEX_MAX_DIM)
        return 0;
    if (b->bpp != GV3_TEX_BPP_GRAY && b->bpp != GV3_TEX_BPP_RGB)
        return 0;
    if (!tex_mul_ok(b->w, b->h, &pixels) || pixels > GV3_TEX_MAX_PIXELS)
        return 0;
    if (!tex_mul_ok(pixels, b->bpp, &bytes) || bytes != b->bytes)
        return 0;
    return 1;
}

int gv3_tex_fill(Gv3TexBuf *b, u32 op, u32 seed, u32 p0, u32 p1)
{
    u32 x, y, r, g, bl, off;
    int rc;
    if (!buf_ok(b))
        return GV3_TEX_INVALID;
    if (!gv3_tex_op_supported(op))
        return GV3_TEX_UNSUPPORTED;
    rc = gv3_tex_eval_op(op, seed, p0, p1, b->w, b->h, 0, 0, &r, &g, &bl);
    if (rc != GV3_TEX_OK)
        return rc;
    for (y = 0; y < b->h; y++) {
        for (x = 0; x < b->w; x++) {
            rc = gv3_tex_eval_op(op, seed, p0, p1, b->w, b->h, x, y, &r, &g, &bl);
            if (rc != GV3_TEX_OK)
                return rc;
            if (!tex_pix_off(b, x, y, &off))
                return GV3_TEX_INVALID;
            if (b->bpp == GV3_TEX_BPP_RGB) {
                b->px[off] = (u8)r;
                b->px[off + 1u] = (u8)g;
                b->px[off + 2u] = (u8)bl;
            } else {
                b->px[off] = (u8)((r * 77u + g * 150u + bl * 29u) >> 8);
            }
        }
    }
    return GV3_TEX_OK;
}

int gv3_tex_pixel(const Gv3TexBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 i;
    if (!r || !g || !bl || !buf_ok(b))
        return GV3_TEX_INVALID;
    if (!tex_pix_off(b, x, y, &i))
        return GV3_TEX_INVALID;
    if (b->bpp == GV3_TEX_BPP_RGB) {
        *r = b->px[i];
        *g = b->px[i + 1];
        *bl = b->px[i + 2];
    } else {
        *r = *g = *bl = b->px[i];
    }
    return GV3_TEX_OK;
}

int gv3_tex_fnv64(const Gv3TexBuf *b, u64 *out)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!out || !buf_ok(b))
        return GV3_TEX_INVALID;
    for (i = 0; i < b->bytes; i++) {
        h ^= b->px[i];
        h *= 1099511628211ull;
    }
    *out = h;
    return GV3_TEX_OK;
}
