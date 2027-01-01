/* Original UV-aware mesh artwork bake. Kernel32 only, no CRT. */
#include "gv3_uvmesh.h"

/* /O2 may emit CRT memset/memcpy. Provide local Kernel32-linkable bodies. */
#pragma function(memset, memcpy)

void *memset(void *dst, int val, unsigned __int64 n)
{
    unsigned char *p = (unsigned char *)dst;
    while (n--)
        *p++ = (unsigned char)val;
    return dst;
}

void *memcpy(void *dst, const void *src, unsigned __int64 n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--)
        *d++ = *s++;
    return dst;
}

static void mesh_zero(void *d, u64 n)
{
    memset(d, 0, n);
}

static u32 mesh_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static u32 mesh_clamp8(u32 v)
{
    return v > 255u ? 255u : v;
}

static u32 mesh_unpack_r(u32 c)
{
    return (c >> 16) & 255u;
}

static u32 mesh_unpack_g(u32 c)
{
    return (c >> 8) & 255u;
}

static u32 mesh_unpack_b(u32 c)
{
    return c & 255u;
}

static int mesh_cell_ok(u32 cell)
{
    return cell >= 1u && cell <= 64u;
}

static int mesh_uv_ok(u32 u, u32 v)
{
    return u <= (u32)GV3_MESH_UV_ONE && v <= (u32)GV3_MESH_UV_ONE;
}

static int mesh_tex_status(const Gv3UvMeshTex *t)
{
    u32 pixels, bytes;
    if (!t || !t->px || !t->w || !t->h)
        return GV3_MESH_INVALID;
    if (t->w > GV3_MESH_MAX_DIM || t->h > GV3_MESH_MAX_DIM)
        return GV3_MESH_CAPACITY;
    if (t->bpp != GV3_MESH_BPP_GRAY && t->bpp != GV3_MESH_BPP_RGB)
        return GV3_MESH_UNSUPPORTED;
    if (!mesh_mul_ok(t->w, t->h, &pixels) || pixels > GV3_MESH_MAX_PIXELS)
        return GV3_MESH_CAPACITY;
    if (!mesh_mul_ok(pixels, t->bpp, &bytes) || bytes != t->bytes)
        return GV3_MESH_INVALID;
    return GV3_MESH_OK;
}

static int mesh_pix_off(const Gv3UvMeshTex *t, u32 x, u32 y, u32 *off)
{
    u64 i;
    if (!t || !off || x >= t->w || y >= t->h)
        return 0;
    i = ((u64)y * (u64)t->w + (u64)x) * (u64)t->bpp;
    if (i > 0xFFFFFFFFull || i + (u64)t->bpp > (u64)t->bytes)
        return 0;
    *off = (u32)i;
    return 1;
}

static i64 mesh_edge(u32 au, u32 av, u32 bu, u32 bv, u32 pu, u32 pv)
{
    i64 abu = (i64)bu - (i64)au;
    i64 abv = (i64)bv - (i64)av;
    i64 apu = (i64)pu - (i64)au;
    i64 apv = (i64)pv - (i64)av;
    return abu * apv - abv * apu;
}

static int mesh_pos_degenerate(Gv3MeshPos a, Gv3MeshPos b, Gv3MeshPos c)
{
    i64 abx = (i64)b.x - (i64)a.x;
    i64 aby = (i64)b.y - (i64)a.y;
    i64 abz = (i64)b.z - (i64)a.z;
    i64 acx = (i64)c.x - (i64)a.x;
    i64 acy = (i64)c.y - (i64)a.y;
    i64 acz = (i64)c.z - (i64)a.z;
    i64 cx = aby * acz - abz * acy;
    i64 cy = abz * acx - abx * acz;
    i64 cz = abx * acy - aby * acx;
    return cx == 0 && cy == 0 && cz == 0;
}

static u32 mesh_hash2(u32 seed, i64 x, i64 y)
{
    u32 h = seed ? seed : 0xC0FFEE11u;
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

static u32 mesh_fade255(u32 t)
{
    u32 t2;
    if (t > 255u)
        t = 255u;
    t2 = (t * t) / 255u;
    return (t2 * (765u - 2u * t)) / 255u;
}

static u32 mesh_lerp255(u32 a, u32 b, u32 t)
{
    if (t > 255u)
        t = 255u;
    return (a * (255u - t) + b * t) / 255u;
}

static int mesh_write_px(Gv3UvMeshTex *t, u32 x, u32 y, u32 r, u32 g, u32 b)
{
    u32 i;
    if (!mesh_pix_off(t, x, y, &i))
        return GV3_MESH_INVALID;
    if (t->bpp == GV3_MESH_BPP_RGB) {
        t->px[i] = (u8)r;
        t->px[i + 1u] = (u8)g;
        t->px[i + 2u] = (u8)b;
    } else {
        t->px[i] = (u8)((r * 77u + g * 150u + b * 29u) >> 8);
    }
    return GV3_MESH_OK;
}

static int mesh_tri_uv(const Gv3UvMesh *m, u32 ti, Gv3MeshUv *a, Gv3MeshUv *b, Gv3MeshUv *c, Gv3MeshPos *pa,
                       Gv3MeshPos *pb, Gv3MeshPos *pc)
{
    Gv3MeshTri tr;
    if (!m || ti >= m->ntris)
        return GV3_MESH_INVALID;
    tr = m->tri[ti];
    if (tr.i0 >= m->nverts || tr.i1 >= m->nverts || tr.i2 >= m->nverts)
        return GV3_MESH_INVALID;
    if (tr.i0 == tr.i1 || tr.i1 == tr.i2 || tr.i2 == tr.i0)
        return GV3_MESH_DEGENERATE;
    *a = m->uv[tr.i0];
    *b = m->uv[tr.i1];
    *c = m->uv[tr.i2];
    *pa = m->pos[tr.i0];
    *pb = m->pos[tr.i1];
    *pc = m->pos[tr.i2];
    if (!mesh_uv_ok(a->u, a->v) || !mesh_uv_ok(b->u, b->v) || !mesh_uv_ok(c->u, c->v))
        return GV3_MESH_INVALID;
    if (mesh_pos_degenerate(*pa, *pb, *pc))
        return GV3_MESH_DEGENERATE;
    if (mesh_edge(a->u, a->v, b->u, b->v, c->u, c->v) == 0)
        return GV3_MESH_DEGENERATE;
    return GV3_MESH_OK;
}

static int mesh_cover_uv(Gv3MeshUv a, Gv3MeshUv b, Gv3MeshUv c, u32 u, u32 v)
{
    i64 area, e0, e1, e2;
    Gv3MeshUv t;
    area = mesh_edge(a.u, a.v, b.u, b.v, c.u, c.v);
    if (area < 0) {
        t = b;
        b = c;
        c = t;
    }
    e0 = mesh_edge(b.u, b.v, c.u, c.v, u, v);
    e1 = mesh_edge(c.u, c.v, a.u, a.v, u, v);
    e2 = mesh_edge(a.u, a.v, b.u, b.v, u, v);
    return e0 >= 0 && e1 >= 0 && e2 >= 0;
}

int gv3_uvmesh_art_supported(u32 op)
{
    return op == GV3_MESH_ART_SOLID || op == GV3_MESH_ART_CHECKER || op == GV3_MESH_ART_STRIPES ||
           op == GV3_MESH_ART_GRADIENT || op == GV3_MESH_ART_LATTICE;
}

int gv3_uvmesh_tex_create(Gv3UvMeshTex *t, u32 w, u32 h, u32 bpp)
{
    u32 pixels, bytes;
    void *px;
    if (!t)
        return GV3_MESH_INVALID;
    if (t->owned && t->px)
        gv3_uvmesh_tex_destroy(t);
    mesh_zero(t, sizeof *t);
    if (!w || !h)
        return GV3_MESH_INVALID;
    if (w > GV3_MESH_MAX_DIM || h > GV3_MESH_MAX_DIM)
        return GV3_MESH_CAPACITY;
    if (bpp != GV3_MESH_BPP_GRAY && bpp != GV3_MESH_BPP_RGB)
        return GV3_MESH_UNSUPPORTED;
    if (!mesh_mul_ok(w, h, &pixels) || pixels > GV3_MESH_MAX_PIXELS)
        return GV3_MESH_CAPACITY;
    if (!mesh_mul_ok(pixels, bpp, &bytes) || !bytes)
        return GV3_MESH_CAPACITY;
    px = VirtualAlloc(0, (SIZE_T)bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_MESH_OOM;
    t->w = w;
    t->h = h;
    t->bpp = bpp;
    t->bytes = bytes;
    t->px = (u8 *)px;
    t->owned = 1;
    mesh_zero(t->px, bytes);
    return GV3_MESH_OK;
}

void gv3_uvmesh_tex_destroy(Gv3UvMeshTex *t)
{
    if (!t)
        return;
    if (t->owned && t->px)
        VirtualFree(t->px, 0, MEM_RELEASE);
    mesh_zero(t, sizeof *t);
}

int gv3_uvmesh_tex_clear(Gv3UvMeshTex *t, u32 r, u32 g, u32 b)
{
    u32 x, y;
    int st, rc;
    st = mesh_tex_status(t);
    if (st != GV3_MESH_OK)
        return st;
    r = mesh_clamp8(r);
    g = mesh_clamp8(g);
    b = mesh_clamp8(b);
    for (y = 0; y < t->h; y++) {
        for (x = 0; x < t->w; x++) {
            rc = mesh_write_px(t, x, y, r, g, b);
            if (rc != GV3_MESH_OK)
                return rc;
        }
    }
    return GV3_MESH_OK;
}

int gv3_uvmesh_tex_pixel(const Gv3UvMeshTex *t, u32 x, u32 y, u32 *r, u32 *g, u32 *b)
{
    u32 i;
    if (!r || !g || !b)
        return GV3_MESH_INVALID;
    if (mesh_tex_status(t) != GV3_MESH_OK)
        return GV3_MESH_INVALID;
    if (!mesh_pix_off(t, x, y, &i))
        return GV3_MESH_INVALID;
    if (t->bpp == GV3_MESH_BPP_RGB) {
        *r = t->px[i];
        *g = t->px[i + 1u];
        *b = t->px[i + 2u];
    } else {
        *r = *g = *b = t->px[i];
    }
    return GV3_MESH_OK;
}

int gv3_uvmesh_tex_fnv64(const Gv3UvMeshTex *t, u64 *out)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!out || mesh_tex_status(t) != GV3_MESH_OK)
        return GV3_MESH_INVALID;
    for (i = 0; i < t->bytes; i++) {
        h ^= t->px[i];
        h *= 1099511628211ull;
    }
    *out = h;
    return GV3_MESH_OK;
}

int gv3_uvmesh_texel_uv(u32 w, u32 h, u32 x, u32 y, u32 *u, u32 *v)
{
    if (!u || !v || !w || !h || x >= w || y >= h)
        return GV3_MESH_INVALID;
    if (w > GV3_MESH_MAX_DIM || h > GV3_MESH_MAX_DIM)
        return GV3_MESH_CAPACITY;
    *u = (u32)(((2ull * (u64)x + 1ull) * (u64)GV3_MESH_UV_ONE) / (2ull * (u64)w));
    *v = (u32)(((2ull * (u64)y + 1ull) * (u64)GV3_MESH_UV_ONE) / (2ull * (u64)h));
    return GV3_MESH_OK;
}

int gv3_uvmesh_uv_to_pixel(u32 dim, u32 uv, u32 *pix)
{
    u32 p;
    if (!pix || !dim)
        return GV3_MESH_INVALID;
    if (dim > GV3_MESH_MAX_DIM)
        return GV3_MESH_CAPACITY;
    if (uv > (u32)GV3_MESH_UV_ONE)
        return GV3_MESH_INVALID;
    if (uv == (u32)GV3_MESH_UV_ONE) {
        *pix = dim - 1u;
        return GV3_MESH_OK;
    }
    p = (u32)(((u64)uv * (u64)dim) / (u64)GV3_MESH_UV_ONE);
    if (p >= dim)
        p = dim - 1u;
    *pix = p;
    return GV3_MESH_OK;
}

int gv3_uvmesh_eval_art(u32 op, u32 seed, u32 p0, u32 p1, u32 w, u32 h, u32 x, u32 y, u32 *r, u32 *g, u32 *b)
{
    u32 cell, on, n, fx, fy, ux, uy, x0, y0, v00, v10, v01, v11, a, c, rr, gg, bb;
    if (!r || !g || !b)
        return GV3_MESH_INVALID;
    if (!w || !h || x >= w || y >= h)
        return GV3_MESH_INVALID;
    if (!gv3_uvmesh_art_supported(op))
        return GV3_MESH_UNSUPPORTED;
    if (op == GV3_MESH_ART_SOLID) {
        *r = mesh_unpack_r(p0);
        *g = mesh_unpack_g(p0);
        *b = mesh_unpack_b(p0);
        return GV3_MESH_OK;
    }
    if (op == GV3_MESH_ART_CHECKER) {
        cell = p0;
        if (!mesh_cell_ok(cell))
            return GV3_MESH_INVALID;
        on = ((x / cell) + (y / cell)) & 1u;
        if (on) {
            rr = mesh_unpack_r(p1);
            gg = mesh_unpack_g(p1);
            bb = mesh_unpack_b(p1);
        } else {
            rr = 32u;
            gg = 32u;
            bb = 32u;
        }
        *r = rr;
        *g = gg;
        *b = bb;
        return GV3_MESH_OK;
    }
    if (op == GV3_MESH_ART_STRIPES) {
        cell = p0;
        if (!mesh_cell_ok(cell))
            return GV3_MESH_INVALID;
        on = (x / cell) & 1u;
        if (on) {
            *r = mesh_unpack_r(p1);
            *g = mesh_unpack_g(p1);
            *b = mesh_unpack_b(p1);
        } else {
            *r = 232u;
            *g = 224u;
            *b = 208u;
        }
        return GV3_MESH_OK;
    }
    if (op == GV3_MESH_ART_GRADIENT) {
        rr = (w > 1u) ? (x * 255u) / (w - 1u) : 0u;
        gg = (h > 1u) ? (y * 255u) / (h - 1u) : 0u;
        *r = mesh_clamp8(rr);
        *g = mesh_clamp8(gg);
        *b = 128u;
        return GV3_MESH_OK;
    }
    cell = p0;
    if (!mesh_cell_ok(cell))
        return GV3_MESH_INVALID;
    x0 = x / cell;
    y0 = y / cell;
    fx = ((x % cell) * 255u) / cell;
    fy = ((y % cell) * 255u) / cell;
    ux = mesh_fade255(fx);
    uy = mesh_fade255(fy);
    v00 = mesh_hash2(seed, (i64)x0, (i64)y0) & 255u;
    v10 = mesh_hash2(seed, (i64)x0 + 1, (i64)y0) & 255u;
    v01 = mesh_hash2(seed, (i64)x0, (i64)y0 + 1) & 255u;
    v11 = mesh_hash2(seed, (i64)x0 + 1, (i64)y0 + 1) & 255u;
    a = mesh_lerp255(v00, v10, ux);
    c = mesh_lerp255(v01, v11, ux);
    n = mesh_lerp255(a, c, uy);
    *r = n;
    *g = (n * 3u) / 4u + 16u;
    if (*g > 255u)
        *g = 255u;
    *b = 255u - n;
    return GV3_MESH_OK;
}

int gv3_uvmesh_bind(Gv3UvMesh *m, u32 nverts, u32 ntris, const Gv3MeshPos *pos, const Gv3MeshUv *uv,
                    const Gv3MeshTri *tri, u32 has_uv)
{
    if (!m)
        return GV3_MESH_INVALID;
    mesh_zero(m, sizeof *m);
    if (!has_uv || !uv)
        return GV3_MESH_NO_UV;
    if (!pos || !tri)
        return GV3_MESH_INVALID;
    if (!nverts || !ntris)
        return GV3_MESH_INVALID;
    if (nverts > (u32)GV3_MESH_MAX_VERTS || ntris > (u32)GV3_MESH_MAX_TRIS)
        return GV3_MESH_CAPACITY;
    m->nverts = nverts;
    m->ntris = ntris;
    m->has_uv = 1;
    m->pos = pos;
    m->uv = uv;
    m->tri = tri;
    m->bound = 1;
    return gv3_uvmesh_validate(m);
}

int gv3_uvmesh_validate(const Gv3UvMesh *m)
{
    u32 i;
    int rc;
    Gv3MeshUv a, b, c;
    Gv3MeshPos pa, pb, pc;
    if (!m || !m->bound)
        return GV3_MESH_INVALID;
    if (!m->has_uv || !m->uv)
        return GV3_MESH_NO_UV;
    if (!m->pos || !m->tri || !m->nverts || !m->ntris)
        return GV3_MESH_INVALID;
    if (m->nverts > (u32)GV3_MESH_MAX_VERTS || m->ntris > (u32)GV3_MESH_MAX_TRIS)
        return GV3_MESH_CAPACITY;
    for (i = 0; i < m->nverts; i++) {
        if (!mesh_uv_ok(m->uv[i].u, m->uv[i].v))
            return GV3_MESH_INVALID;
    }
    for (i = 0; i < m->ntris; i++) {
        rc = mesh_tri_uv(m, i, &a, &b, &c, &pa, &pb, &pc);
        if (rc != GV3_MESH_OK)
            return rc;
    }
    return GV3_MESH_OK;
}

int gv3_uvmesh_bake(Gv3UvMeshTex *t, const Gv3UvMesh *m, u32 op, u32 seed, u32 p0, u32 p1)
{
    u32 x, y, u, v, px, py, r, g, b, ti, covered;
    int st, rc;
    Gv3MeshUv a, c, d;
    Gv3MeshPos pa, pb, pc;
    st = mesh_tex_status(t);
    if (st != GV3_MESH_OK)
        return st;
    rc = gv3_uvmesh_validate(m);
    if (rc != GV3_MESH_OK)
        return rc;
    if (!gv3_uvmesh_art_supported(op))
        return GV3_MESH_UNSUPPORTED;
    rc = gv3_uvmesh_eval_art(op, seed, p0, p1, t->w, t->h, 0, 0, &r, &g, &b);
    if (rc != GV3_MESH_OK)
        return rc;
    for (y = 0; y < t->h; y++) {
        for (x = 0; x < t->w; x++) {
            rc = gv3_uvmesh_texel_uv(t->w, t->h, x, y, &u, &v);
            if (rc != GV3_MESH_OK)
                return rc;
            covered = 0;
            for (ti = 0; ti < m->ntris; ti++) {
                rc = mesh_tri_uv(m, ti, &a, &c, &d, &pa, &pb, &pc);
                if (rc != GV3_MESH_OK)
                    return rc;
                if (mesh_cover_uv(a, c, d, u, v))
                    covered = 1;
            }
            if (!covered)
                continue;
            rc = gv3_uvmesh_uv_to_pixel(t->w, u, &px);
            if (rc != GV3_MESH_OK)
                return rc;
            rc = gv3_uvmesh_uv_to_pixel(t->h, v, &py);
            if (rc != GV3_MESH_OK)
                return rc;
            rc = gv3_uvmesh_eval_art(op, seed, p0, p1, t->w, t->h, px, py, &r, &g, &b);
            if (rc != GV3_MESH_OK)
                return rc;
            rc = mesh_write_px(t, x, y, r, g, b);
            if (rc != GV3_MESH_OK)
                return rc;
        }
    }
    return GV3_MESH_OK;
}
