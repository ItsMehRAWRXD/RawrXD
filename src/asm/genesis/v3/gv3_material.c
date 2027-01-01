/* Original integer material shading. Kernel32 only, no CRT. */
#include "gv3_material.h"

static void mat_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 mat_mul_ok(u32 a, u32 b, u32 *out)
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

static u32 clamp8(u32 v)
{
    return v > 255u ? 255u : v;
}

static u32 minu32(u32 a, u32 b)
{
    return a < b ? a : b;
}

static int coord_ok(i64 v)
{
    return iabs64(v) <= (i64)GV3_MAT_COORD_LIM;
}

static int color_ok(u32 r, u32 g, u32 bl)
{
    return r <= 255u && g <= 255u && bl <= 255u;
}

static int vec_range_ok(const Gv3MatVec *v)
{
    if (!v)
        return 0;
    return coord_ok(v->x) && coord_ok(v->y) && coord_ok(v->z);
}

static int vec_ok(const Gv3MatVec *v)
{
    u64 len2;
    if (!vec_range_ok(v))
        return 0;
    len2 = (u64)(v->x * v->x) + (u64)(v->y * v->y) + (u64)(v->z * v->z);
    return len2 != 0;
}

static int buf_ok(const Gv3MatBuf *b)
{
    u32 pixels, bytes;
    if (!b || !b->px || !b->w || !b->h)
        return 0;
    if (b->w > GV3_MAT_MAX_DIM || b->h > GV3_MAT_MAX_DIM)
        return 0;
    if (b->bpp != GV3_MAT_BPP_RGB)
        return 0;
    if (!mat_mul_ok(b->w, b->h, &pixels) || pixels > GV3_MAT_MAX_PIXELS)
        return 0;
    if (!mat_mul_ok(pixels, b->bpp, &bytes) || bytes != b->bytes)
        return 0;
    return 1;
}

static int pix_off(const Gv3MatBuf *b, u32 x, u32 y, u32 *off)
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

static void plot_clip(Gv3MatBuf *b, i64 x, i64 y, u32 r, u32 g, u32 bl)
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

u32 gv3_mat_isqrt(u64 x)
{
    u64 op = x;
    u64 res = 0;
    u64 one = 1ull << 62;
    while (one > op)
        one >>= 2;
    while (one) {
        if (op >= res + one) {
            op -= res + one;
            res = (res >> 1) + one;
        } else {
            res >>= 1;
        }
        one >>= 2;
    }
    return (u32)res;
}

int gv3_mat_norm_q8(const Gv3MatVec *in, Gv3MatVec *out)
{
    u64 len2;
    u32 len;
    if (!out || !vec_ok(in))
        return GV3_MAT_INVALID;
    len2 = (u64)(in->x * in->x) + (u64)(in->y * in->y) + (u64)(in->z * in->z);
    len = gv3_mat_isqrt(len2);
    if (!len)
        return GV3_MAT_INVALID;
    out->x = (in->x * (i64)GV3_MAT_Q8) / (i64)len;
    out->y = (in->y * (i64)GV3_MAT_Q8) / (i64)len;
    out->z = (in->z * (i64)GV3_MAT_Q8) / (i64)len;
    return GV3_MAT_OK;
}

static i64 dot_q8(const Gv3MatVec *a, const Gv3MatVec *b)
{
    return a->x * b->x + a->y * b->y + a->z * b->z;
}

static u32 ndot255(i64 d)
{
    i64 v;
    if (d <= 0)
        return 0;
    v = d / (i64)GV3_MAT_Q8;
    if (v > 255)
        return 255u;
    return (u32)v;
}

static u32 spec_pow(u32 ndoth, u32 roughness)
{
    u32 expn;
    u32 spec;
    u32 i;
    expn = 2u + ((255u - roughness) * 46u) / 255u;
    spec = 255u;
    for (i = 0; i < expn; i++)
        spec = (spec * ndoth) / 255u;
    return spec;
}

static int kind_weights(u32 kind, u32 *k_diff, u32 *k_spec, u32 *tint_albedo)
{
    if (kind == GV3_MAT_KIND_MATTE) {
        *k_diff = 208u;
        *k_spec = 24u;
        *tint_albedo = 0;
        return GV3_MAT_OK;
    }
    if (kind == GV3_MAT_KIND_METAL) {
        *k_diff = 28u;
        *k_spec = 230u;
        *tint_albedo = 1;
        return GV3_MAT_OK;
    }
    if (kind == GV3_MAT_KIND_GLASS) {
        *k_diff = 12u;
        *k_spec = 180u;
        *tint_albedo = 0;
        return GV3_MAT_OK;
    }
    return GV3_MAT_UNSUPPORTED;
}

int gv3_mat_kind_supported(u32 kind)
{
    return kind == GV3_MAT_KIND_MATTE || kind == GV3_MAT_KIND_METAL || kind == GV3_MAT_KIND_GLASS;
}

int gv3_mat_params_ok(const Gv3Material *m)
{
    if (!m)
        return GV3_MAT_INVALID;
    if (!gv3_mat_kind_supported(m->kind))
        return GV3_MAT_UNSUPPORTED;
    if (!color_ok(m->albedo_r, m->albedo_g, m->albedo_b))
        return GV3_MAT_INVALID;
    if (m->roughness > 255u || m->opacity > 255u)
        return GV3_MAT_INVALID;
    return GV3_MAT_OK;
}

int gv3_mat_light_ok(const Gv3MatLight *lit)
{
    if (!lit)
        return GV3_MAT_INVALID;
    if (!vec_ok(&lit->l) || !vec_ok(&lit->v))
        return GV3_MAT_INVALID;
    if (!color_ok(lit->light_r, lit->light_g, lit->light_b))
        return GV3_MAT_INVALID;
    if (!color_ok(lit->amb_r, lit->amb_g, lit->amb_b))
        return GV3_MAT_INVALID;
    if (!color_ok(lit->bg_r, lit->bg_g, lit->bg_b))
        return GV3_MAT_INVALID;
    return GV3_MAT_OK;
}

int gv3_mat_create(Gv3MatBuf *b, u32 w, u32 h)
{
    u32 pixels, bytes;
    void *px;
    if (!b)
        return GV3_MAT_INVALID;
    if (b->owned && b->px)
        gv3_mat_destroy(b);
    mat_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_MAT_INVALID;
    if (w > GV3_MAT_MAX_DIM || h > GV3_MAT_MAX_DIM)
        return GV3_MAT_CAPACITY;
    if (!mat_mul_ok(w, h, &pixels) || pixels > GV3_MAT_MAX_PIXELS)
        return GV3_MAT_CAPACITY;
    if (!mat_mul_ok(pixels, GV3_MAT_BPP_RGB, &bytes) || !bytes)
        return GV3_MAT_CAPACITY;
    px = VirtualAlloc(0, (SIZE_T)bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_MAT_OOM;
    b->w = w;
    b->h = h;
    b->bpp = GV3_MAT_BPP_RGB;
    b->bytes = bytes;
    b->px = (u8 *)px;
    b->owned = 1;
    mat_zero(b->px, bytes);
    return GV3_MAT_OK;
}

void gv3_mat_destroy(Gv3MatBuf *b)
{
    if (!b)
        return;
    if (b->owned && b->px)
        VirtualFree(b->px, 0, MEM_RELEASE);
    mat_zero(b, sizeof *b);
}

int gv3_mat_bind_rgb(Gv3MatBuf *b, u8 *px, u32 w, u32 h, u32 nbytes)
{
    u32 pixels, bytes;
    if (!b)
        return GV3_MAT_INVALID;
    if (b->owned && b->px)
        gv3_mat_destroy(b);
    mat_zero(b, sizeof *b);
    if (!px || !w || !h)
        return GV3_MAT_INVALID;
    if (w > GV3_MAT_MAX_DIM || h > GV3_MAT_MAX_DIM)
        return GV3_MAT_CAPACITY;
    if (!mat_mul_ok(w, h, &pixels) || pixels > GV3_MAT_MAX_PIXELS)
        return GV3_MAT_CAPACITY;
    if (!mat_mul_ok(pixels, GV3_MAT_BPP_RGB, &bytes) || bytes != nbytes)
        return GV3_MAT_INVALID;
    b->w = w;
    b->h = h;
    b->bpp = GV3_MAT_BPP_RGB;
    b->bytes = bytes;
    b->px = px;
    b->owned = 0;
    return GV3_MAT_OK;
}

int gv3_mat_fill_rgb(Gv3MatBuf *b, u32 r, u32 g, u32 bl)
{
    u32 i;
    if (!buf_ok(b) || !color_ok(r, g, bl))
        return GV3_MAT_INVALID;
    for (i = 0; i < b->bytes; i += 3u) {
        b->px[i] = (u8)r;
        b->px[i + 1u] = (u8)g;
        b->px[i + 2u] = (u8)bl;
    }
    return GV3_MAT_OK;
}

int gv3_mat_pixel(const Gv3MatBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 i;
    if (!r || !g || !bl || !buf_ok(b))
        return GV3_MAT_INVALID;
    if (!pix_off(b, x, y, &i))
        return GV3_MAT_INVALID;
    *r = b->px[i];
    *g = b->px[i + 1];
    *bl = b->px[i + 2];
    return GV3_MAT_OK;
}

int gv3_mat_set_pixel(Gv3MatBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl)
{
    u32 i;
    if (!buf_ok(b) || !color_ok(r, g, bl))
        return GV3_MAT_INVALID;
    if (!pix_off(b, x, y, &i))
        return GV3_MAT_INVALID;
    b->px[i] = (u8)r;
    b->px[i + 1u] = (u8)g;
    b->px[i + 2u] = (u8)bl;
    return GV3_MAT_OK;
}

int gv3_mat_fnv64(const Gv3MatBuf *b, u64 *out)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!out || !buf_ok(b))
        return GV3_MAT_INVALID;
    for (i = 0; i < b->bytes; i++) {
        h ^= b->px[i];
        h *= 1099511628211ull;
    }
    *out = h;
    return GV3_MAT_OK;
}

int gv3_mat_sphere_normal(i64 cx, i64 cy, u32 radius, i64 x, i64 y, Gv3MatVec *n)
{
    i64 nx, ny, d2, r2, nz2;
    if (!n || !radius)
        return GV3_MAT_INVALID;
    if (!coord_ok(cx) || !coord_ok(cy) || !coord_ok(x) || !coord_ok(y))
        return GV3_MAT_INVALID;
    if (radius > (u32)GV3_MAT_COORD_LIM)
        return GV3_MAT_INVALID;
    nx = x - cx;
    ny = cy - y;
    d2 = nx * nx + ny * ny;
    r2 = (i64)radius * (i64)radius;
    if (d2 > r2)
        return GV3_MAT_INVALID;
    nz2 = r2 - d2;
    n->x = nx;
    n->y = ny;
    n->z = (i64)gv3_mat_isqrt((u64)nz2);
    return GV3_MAT_OK;
}

int gv3_mat_terms(const Gv3Material *m, const Gv3MatVec *n, const Gv3MatVec *l,
                  const Gv3MatVec *v, u32 *ndotl, u32 *ndoth, u32 *ndotv,
                  u32 *diff, u32 *spec, u32 *fresnel, u32 *k_diff, u32 *k_spec)
{
    Gv3MatVec nq, lq, vq, hq, hraw;
    u32 tint_albedo;
    i64 d;
    u32 one_minus;
    int rc;
    if (!ndotl || !ndoth || !ndotv || !diff || !spec || !fresnel || !k_diff || !k_spec)
        return GV3_MAT_INVALID;
    rc = gv3_mat_params_ok(m);
    if (rc != GV3_MAT_OK)
        return rc;
    if (!vec_ok(n) || !vec_ok(l) || !vec_ok(v))
        return GV3_MAT_INVALID;
    rc = kind_weights(m->kind, k_diff, k_spec, &tint_albedo);
    if (rc != GV3_MAT_OK)
        return rc;
    (void)tint_albedo;
    rc = gv3_mat_norm_q8(n, &nq);
    if (rc != GV3_MAT_OK)
        return rc;
    rc = gv3_mat_norm_q8(l, &lq);
    if (rc != GV3_MAT_OK)
        return rc;
    rc = gv3_mat_norm_q8(v, &vq);
    if (rc != GV3_MAT_OK)
        return rc;
    *ndotl = ndot255(dot_q8(&nq, &lq));
    *ndotv = ndot255(dot_q8(&nq, &vq));
    hraw.x = lq.x + vq.x;
    hraw.y = lq.y + vq.y;
    hraw.z = lq.z + vq.z;
    if (!hraw.x && !hraw.y && !hraw.z) {
        *ndoth = 0;
    } else {
        /* Q8 sums stay inside the documented coord limit. */
        if (gv3_mat_norm_q8(&hraw, &hq) != GV3_MAT_OK)
            return GV3_MAT_INVALID;
        d = dot_q8(&nq, &hq);
        *ndoth = ndot255(d);
    }
    *diff = *ndotl;
    *spec = spec_pow(*ndoth, m->roughness);
    one_minus = 255u - *ndotv;
    *fresnel = (one_minus * one_minus) / 255u;
    return GV3_MAT_OK;
}

int gv3_mat_eval(const Gv3Material *m, const Gv3MatVec *n, const Gv3MatLight *lit,
                 u32 *out_r, u32 *out_g, u32 *out_b)
{
    u32 ndotl, ndoth, ndotv, diff, spec, fresnel, k_diff, k_spec;
    u32 tint_r, tint_g, tint_b;
    u32 amb_r, amb_g, amb_b;
    u32 diff_r, diff_g, diff_b;
    u32 spec_r, spec_g, spec_b;
    u32 surf_r, surf_g, surf_b;
    u32 op_eff;
    u64 den;
    int rc;
    if (!out_r || !out_g || !out_b)
        return GV3_MAT_INVALID;
    rc = gv3_mat_light_ok(lit);
    if (rc != GV3_MAT_OK)
        return rc;
    rc = gv3_mat_terms(m, n, &lit->l, &lit->v, &ndotl, &ndoth, &ndotv, &diff, &spec,
                       &fresnel, &k_diff, &k_spec);
    if (rc != GV3_MAT_OK)
        return rc;
    (void)ndotl;
    (void)ndoth;
    (void)ndotv;
    if (m->kind == GV3_MAT_KIND_METAL) {
        tint_r = m->albedo_r;
        tint_g = m->albedo_g;
        tint_b = m->albedo_b;
    } else {
        tint_r = 255u;
        tint_g = 255u;
        tint_b = 255u;
    }
    amb_r = (m->albedo_r * lit->amb_r) / 255u;
    amb_g = (m->albedo_g * lit->amb_g) / 255u;
    amb_b = (m->albedo_b * lit->amb_b) / 255u;
    if (m->kind == GV3_MAT_KIND_GLASS) {
        amb_r /= 4u;
        amb_g /= 4u;
        amb_b /= 4u;
    }
    den = 255ull * 255ull * 255ull;
    diff_r = (u32)(((u64)m->albedo_r * (u64)lit->light_r * (u64)diff * (u64)k_diff) / den);
    diff_g = (u32)(((u64)m->albedo_g * (u64)lit->light_g * (u64)diff * (u64)k_diff) / den);
    diff_b = (u32)(((u64)m->albedo_b * (u64)lit->light_b * (u64)diff * (u64)k_diff) / den);
    spec_r = (u32)(((u64)tint_r * (u64)lit->light_r * (u64)spec * (u64)k_spec) / den);
    spec_g = (u32)(((u64)tint_g * (u64)lit->light_g * (u64)spec * (u64)k_spec) / den);
    spec_b = (u32)(((u64)tint_b * (u64)lit->light_b * (u64)spec * (u64)k_spec) / den);
    if (m->kind == GV3_MAT_KIND_GLASS) {
        spec_r = spec_r + ((255u - minu32(spec_r, 255u)) * fresnel) / 255u;
        spec_g = spec_g + ((255u - minu32(spec_g, 255u)) * fresnel) / 255u;
        spec_b = spec_b + ((255u - minu32(spec_b, 255u)) * fresnel) / 255u;
    }
    surf_r = clamp8(amb_r + diff_r + spec_r);
    surf_g = clamp8(amb_g + diff_g + spec_g);
    surf_b = clamp8(amb_b + diff_b + spec_b);
    if (m->kind == GV3_MAT_KIND_GLASS) {
        op_eff = m->opacity + ((255u - m->opacity) * fresnel) / 255u;
        *out_r = (surf_r * op_eff + lit->bg_r * (255u - op_eff)) / 255u;
        *out_g = (surf_g * op_eff + lit->bg_g * (255u - op_eff)) / 255u;
        *out_b = (surf_b * op_eff + lit->bg_b * (255u - op_eff)) / 255u;
    } else {
        *out_r = surf_r;
        *out_g = surf_g;
        *out_b = surf_b;
    }
    return GV3_MAT_OK;
}

int gv3_mat_shade_rect(Gv3MatBuf *b, const Gv3Material *m, const Gv3MatLight *lit,
                       const Gv3MatVec *n, i64 x0, i64 y0, i64 x1, i64 y1)
{
    i64 xa, xb, ya, yb, x, y;
    u32 r, g, bl;
    int rc;
    if (!buf_ok(b))
        return GV3_MAT_INVALID;
    rc = gv3_mat_params_ok(m);
    if (rc != GV3_MAT_OK)
        return rc;
    rc = gv3_mat_light_ok(lit);
    if (rc != GV3_MAT_OK)
        return rc;
    if (!vec_ok(n))
        return GV3_MAT_INVALID;
    if (!coord_ok(x0) || !coord_ok(y0) || !coord_ok(x1) || !coord_ok(y1))
        return GV3_MAT_INVALID;
    rc = gv3_mat_eval(m, n, lit, &r, &g, &bl);
    if (rc != GV3_MAT_OK)
        return rc;
    xa = imin64(x0, x1);
    xb = imax64(x0, x1);
    ya = imin64(y0, y1);
    yb = imax64(y0, y1);
    if (xa < 0)
        xa = 0;
    if (ya < 0)
        ya = 0;
    if (xb >= (i64)b->w)
        xb = (i64)b->w - 1;
    if (yb >= (i64)b->h)
        yb = (i64)b->h - 1;
    if (xa > xb || ya > yb)
        return GV3_MAT_OK;
    for (y = ya; y <= yb; y++) {
        for (x = xa; x <= xb; x++)
            plot_clip(b, x, y, r, g, bl);
    }
    return GV3_MAT_OK;
}

int gv3_mat_shade_disk(Gv3MatBuf *b, const Gv3Material *m, const Gv3MatLight *lit,
                       i64 cx, i64 cy, u32 radius)
{
    i64 x0, y0, x1, y1, x, y;
    Gv3MatVec n;
    u32 r, g, bl;
    int rc;
    if (!buf_ok(b))
        return GV3_MAT_INVALID;
    rc = gv3_mat_params_ok(m);
    if (rc != GV3_MAT_OK)
        return rc;
    rc = gv3_mat_light_ok(lit);
    if (rc != GV3_MAT_OK)
        return rc;
    if (!radius)
        return GV3_MAT_INVALID;
    if (!coord_ok(cx) || !coord_ok(cy))
        return GV3_MAT_INVALID;
    if (radius > (u32)GV3_MAT_COORD_LIM)
        return GV3_MAT_INVALID;
    x0 = cx - (i64)radius;
    x1 = cx + (i64)radius;
    y0 = cy - (i64)radius;
    y1 = cy + (i64)radius;
    if (x0 < 0)
        x0 = 0;
    if (y0 < 0)
        y0 = 0;
    if (x1 >= (i64)b->w)
        x1 = (i64)b->w - 1;
    if (y1 >= (i64)b->h)
        y1 = (i64)b->h - 1;
    if (x0 > x1 || y0 > y1)
        return GV3_MAT_OK;
    for (y = y0; y <= y1; y++) {
        for (x = x0; x <= x1; x++) {
            if (gv3_mat_sphere_normal(cx, cy, radius, x, y, &n) != GV3_MAT_OK)
                continue;
            rc = gv3_mat_eval(m, &n, lit, &r, &g, &bl);
            if (rc != GV3_MAT_OK)
                return rc;
            plot_clip(b, x, y, r, g, bl);
        }
    }
    return GV3_MAT_OK;
}
