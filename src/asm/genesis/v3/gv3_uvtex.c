/* Original UV-aware texture raster. Kernel32 only, no CRT. */
#include "gv3_uvtex.h"

static u32 uv_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static int uv_buf_status(const Gv3TexBuf *b)
{
    u32 pixels, bytes;
    if (!b || !b->px || !b->w || !b->h)
        return GV3_UV_INVALID;
    if (b->w > GV3_TEX_MAX_DIM || b->h > GV3_TEX_MAX_DIM)
        return GV3_UV_CAPACITY;
    if (b->bpp != GV3_TEX_BPP_GRAY && b->bpp != GV3_TEX_BPP_RGB)
        return GV3_UV_UNSUPPORTED;
    if (!uv_mul_ok(b->w, b->h, &pixels) || pixels > GV3_TEX_MAX_PIXELS)
        return GV3_UV_CAPACITY;
    if (!uv_mul_ok(pixels, b->bpp, &bytes) || bytes != b->bytes)
        return GV3_UV_INVALID;
    return GV3_UV_OK;
}

static int uv_coord_ok(u32 u, u32 v)
{
    return u <= (u32)GV3_UV_ONE && v <= (u32)GV3_UV_ONE;
}

static int uv_map_tex_rc(int rc)
{
    if (rc == GV3_TEX_OK)
        return GV3_UV_OK;
    if (rc == GV3_TEX_CAPACITY)
        return GV3_UV_CAPACITY;
    if (rc == GV3_TEX_UNSUPPORTED)
        return GV3_UV_UNSUPPORTED;
    if (rc == GV3_TEX_OOM)
        return GV3_UV_OOM;
    return GV3_UV_INVALID;
}

static i64 uv_edge(u32 au, u32 av, u32 bu, u32 bv, u32 pu, u32 pv)
{
    i64 abu = (i64)bu - (i64)au;
    i64 abv = (i64)bv - (i64)av;
    i64 apu = (i64)pu - (i64)au;
    i64 apv = (i64)pv - (i64)av;
    return abu * apv - abv * apu;
}

static int uv_prepare_op(const Gv3TexBuf *b, u32 op, u32 seed, u32 p0, u32 p1)
{
    u32 r, g, bl;
    int rc;
    if (!gv3_tex_op_supported(op) || !gv3_uvtex_op_supported(op))
        return GV3_UV_UNSUPPORTED;
    rc = gv3_tex_eval_op(op, seed, p0, p1, b->w, b->h, 0, 0, &r, &g, &bl);
    return uv_map_tex_rc(rc);
}

static int uv_write_px(Gv3TexBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl)
{
    u64 off;
    u32 i;
    if (!b || x >= b->w || y >= b->h)
        return GV3_UV_INVALID;
    off = ((u64)y * (u64)b->w + (u64)x) * (u64)b->bpp;
    if (off > 0xFFFFFFFFull || off + (u64)b->bpp > (u64)b->bytes)
        return GV3_UV_INVALID;
    i = (u32)off;
    if (b->bpp == GV3_TEX_BPP_RGB) {
        b->px[i] = (u8)r;
        b->px[i + 1u] = (u8)g;
        b->px[i + 2u] = (u8)bl;
    } else {
        b->px[i] = (u8)((r * 77u + g * 150u + bl * 29u) >> 8);
    }
    return GV3_UV_OK;
}

static int uv_eval_covered(Gv3TexBuf *b, u32 x, u32 y, u32 u, u32 v, u32 op, u32 seed, u32 p0, u32 p1)
{
    u32 px, py, r, g, bl;
    int rc;
    rc = gv3_uvtex_uv_to_pixel(b->w, u, &px);
    if (rc != GV3_UV_OK)
        return rc;
    rc = gv3_uvtex_uv_to_pixel(b->h, v, &py);
    if (rc != GV3_UV_OK)
        return rc;
    rc = gv3_tex_eval_op(op, seed, p0, p1, b->w, b->h, px, py, &r, &g, &bl);
    if (rc != GV3_TEX_OK)
        return uv_map_tex_rc(rc);
    return uv_write_px(b, x, y, r, g, bl);
}

int gv3_uvtex_op_supported(u32 op)
{
    return gv3_tex_op_supported(op);
}

int gv3_uvtex_texel_uv(u32 w, u32 h, u32 x, u32 y, u32 *u, u32 *v)
{
    if (!u || !v || !w || !h || x >= w || y >= h)
        return GV3_UV_INVALID;
    if (w > GV3_TEX_MAX_DIM || h > GV3_TEX_MAX_DIM)
        return GV3_UV_CAPACITY;
    *u = (u32)(((2ull * (u64)x + 1ull) * (u64)GV3_UV_ONE) / (2ull * (u64)w));
    *v = (u32)(((2ull * (u64)y + 1ull) * (u64)GV3_UV_ONE) / (2ull * (u64)h));
    return GV3_UV_OK;
}

int gv3_uvtex_uv_to_pixel(u32 dim, u32 uv, u32 *pix)
{
    u32 p;
    if (!pix || !dim)
        return GV3_UV_INVALID;
    if (dim > GV3_TEX_MAX_DIM)
        return GV3_UV_CAPACITY;
    if (uv > (u32)GV3_UV_ONE)
        return GV3_UV_INVALID;
    if (uv == (u32)GV3_UV_ONE) {
        *pix = dim - 1u;
        return GV3_UV_OK;
    }
    p = (u32)(((u64)uv * (u64)dim) / (u64)GV3_UV_ONE);
    if (p >= dim)
        p = dim - 1u;
    *pix = p;
    return GV3_UV_OK;
}

int gv3_uvtex_rect(Gv3TexBuf *b, const Gv3UvRect *island, u32 op, u32 seed, u32 p0, u32 p1)
{
    u32 x, y, u, v;
    int st, rc;
    st = uv_buf_status(b);
    if (st != GV3_UV_OK)
        return st;
    if (!island)
        return GV3_UV_INVALID;
    if (!uv_coord_ok(island->u0, island->v0) || !uv_coord_ok(island->u1, island->v1))
        return GV3_UV_INVALID;
    if (island->u0 == island->u1 || island->v0 == island->v1)
        return GV3_UV_DEGENERATE;
    if (island->u0 > island->u1 || island->v0 > island->v1)
        return GV3_UV_INVERTED;
    rc = uv_prepare_op(b, op, seed, p0, p1);
    if (rc != GV3_UV_OK)
        return rc;
    for (y = 0; y < b->h; y++) {
        for (x = 0; x < b->w; x++) {
            rc = gv3_uvtex_texel_uv(b->w, b->h, x, y, &u, &v);
            if (rc != GV3_UV_OK)
                return rc;
            if (u < island->u0 || u > island->u1 || v < island->v0 || v > island->v1)
                continue;
            rc = uv_eval_covered(b, x, y, u, v, op, seed, p0, p1);
            if (rc != GV3_UV_OK)
                return rc;
        }
    }
    return GV3_UV_OK;
}

int gv3_uvtex_triangle(Gv3TexBuf *b, const Gv3UvPt *verts, u32 nverts, u32 i0, u32 i1, u32 i2,
                       u32 op, u32 seed, u32 p0, u32 p1)
{
    Gv3UvPt a, c, d;
    i64 area, e0, e1, e2;
    u32 x, y, u, v;
    int st, rc;
    st = uv_buf_status(b);
    if (st != GV3_UV_OK)
        return st;
    if (!verts || !nverts)
        return GV3_UV_INVALID;
    if (nverts > (u32)GV3_UV_MAX_VERTS)
        return GV3_UV_CAPACITY;
    if (i0 >= nverts || i1 >= nverts || i2 >= nverts)
        return GV3_UV_INVALID;
    a = verts[i0];
    c = verts[i1];
    d = verts[i2];
    if (!uv_coord_ok(a.u, a.v) || !uv_coord_ok(c.u, c.v) || !uv_coord_ok(d.u, d.v))
        return GV3_UV_INVALID;
    area = uv_edge(a.u, a.v, c.u, c.v, d.u, d.v);
    if (area == 0)
        return GV3_UV_DEGENERATE;
    if (area < 0)
        return GV3_UV_INVERTED;
    rc = uv_prepare_op(b, op, seed, p0, p1);
    if (rc != GV3_UV_OK)
        return rc;
    for (y = 0; y < b->h; y++) {
        for (x = 0; x < b->w; x++) {
            rc = gv3_uvtex_texel_uv(b->w, b->h, x, y, &u, &v);
            if (rc != GV3_UV_OK)
                return rc;
            e0 = uv_edge(c.u, c.v, d.u, d.v, u, v);
            e1 = uv_edge(d.u, d.v, a.u, a.v, u, v);
            e2 = uv_edge(a.u, a.v, c.u, c.v, u, v);
            if (e0 < 0 || e1 < 0 || e2 < 0)
                continue;
            rc = uv_eval_covered(b, x, y, u, v, op, seed, p0, p1);
            if (rc != GV3_UV_OK)
                return rc;
        }
    }
    return GV3_UV_OK;
}
