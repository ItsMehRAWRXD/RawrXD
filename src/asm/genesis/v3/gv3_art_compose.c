/* Original layered visual composition. Kernel32 only, no CRT. */
#include "gv3_art_compose.h"

static void art_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 art_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static u32 clamp8(u32 v)
{
    return v > 255u ? 255u : v;
}

static u32 rotl13(u32 h)
{
    return (h << 13) | (h >> 19);
}

static int bpp_ok(u32 bpp)
{
    return bpp == GV3_CMP_BPP_GRAY || bpp == GV3_CMP_BPP_RGB;
}

static int buf_ok(const Gv3ArtBuf *b)
{
    u32 pixels, bytes;
    if (!b || !b->px || !b->w || !b->h)
        return 0;
    if (b->w > GV3_CMP_MAX_DIM || b->h > GV3_CMP_MAX_DIM)
        return 0;
    if (!bpp_ok(b->bpp))
        return 0;
    if (!art_mul_ok(b->w, b->h, &pixels) || pixels > GV3_CMP_MAX_PIXELS)
        return 0;
    if (!art_mul_ok(pixels, b->bpp, &bytes) || bytes != b->bytes)
        return 0;
    return 1;
}

static int rgb_ok(const Gv3ArtBuf *b)
{
    return buf_ok(b) && b->bpp == GV3_CMP_BPP_RGB;
}

static int mask_ok(const Gv3ArtMask *m)
{
    u32 pixels;
    if (!m || !m->px || !m->w || !m->h)
        return 0;
    if (m->w > GV3_CMP_MAX_DIM || m->h > GV3_CMP_MAX_DIM)
        return 0;
    if (!art_mul_ok(m->w, m->h, &pixels) || pixels > GV3_CMP_MAX_PIXELS)
        return 0;
    if (pixels != m->bytes)
        return 0;
    return 1;
}

static int cell_ok(u32 cell)
{
    return cell >= 1u && cell <= 64u;
}

static u32 lerp_cell(u32 v00, u32 v10, u32 v01, u32 v11, u32 fx, u32 fy, u32 cell)
{
    u32 w00, w10, w01, w11, den;
    w00 = (cell - fx) * (cell - fy);
    w10 = fx * (cell - fy);
    w01 = (cell - fx) * fy;
    w11 = fx * fy;
    den = cell * cell;
    return (v00 * w00 + v10 * w10 + v01 * w01 + v11 * w11) / den;
}

u32 gv3_art_hash2(u32 seed, i64 x, i64 y)
{
    u32 h = seed ^ 0xC2B2AE3Du;
    h ^= (u32)x * 0x27D4EB2Du;
    h = rotl13(h);
    h *= 0x9E3779B1u;
    h ^= (u32)y * 0x85EBCA77u;
    h ^= h >> 15;
    h *= 0xC2B2AE35u;
    h ^= h >> 13;
    return h;
}

u32 gv3_art_value_noise(u32 seed, u32 cell, u32 x, u32 y)
{
    u32 x0, y0, fx, fy, v00, v10, v01, v11;
    if (!cell_ok(cell))
        return 0;
    x0 = x / cell;
    y0 = y / cell;
    fx = x % cell;
    fy = y % cell;
    v00 = gv3_art_hash2(seed, (i64)x0, (i64)y0) & 255u;
    v10 = gv3_art_hash2(seed, (i64)x0 + 1, (i64)y0) & 255u;
    v01 = gv3_art_hash2(seed, (i64)x0, (i64)y0 + 1) & 255u;
    v11 = gv3_art_hash2(seed, (i64)x0 + 1, (i64)y0 + 1) & 255u;
    return lerp_cell(v00, v10, v01, v11, fx, fy, cell);
}

u32 gv3_art_fractal_detail(u32 seed, u32 x, u32 y)
{
    u32 acc, sumw, weight, cell, oct, nseed, v;
    acc = 0;
    sumw = 0;
    weight = 8u;
    cell = GV3_CMP_BASE_CELL;
    for (oct = 0; oct < GV3_CMP_OCTAVES; oct++) {
        nseed = seed + oct * 0x9E3779B9u;
        v = gv3_art_value_noise(nseed, cell, x, y);
        acc += v * weight;
        sumw += weight;
        if (weight > 1u)
            weight >>= 1;
        if (cell > 1u)
            cell >>= 1;
    }
    if (!sumw)
        return 0;
    return acc / sumw;
}

int gv3_art_eval_detail_rgb(u32 seed, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 n, gg;
    if (!r || !g || !bl)
        return GV3_CMP_INVALID;
    n = gv3_art_fractal_detail(seed, x, y);
    gg = (n * 3u + 64u) / 4u;
    *r = n;
    *g = clamp8(gg);
    *bl = 192u - n / 4u;
    return GV3_CMP_OK;
}

int gv3_art_create(Gv3ArtBuf *b, u32 w, u32 h, u32 bpp)
{
    u32 pixels, bytes;
    void *px;
    if (!b)
        return GV3_CMP_INVALID;
    if (b->owned && b->px)
        gv3_art_destroy(b);
    art_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_CMP_INVALID;
    if (w > GV3_CMP_MAX_DIM || h > GV3_CMP_MAX_DIM)
        return GV3_CMP_CAPACITY;
    if (!bpp_ok(bpp))
        return GV3_CMP_UNSUPPORTED;
    if (!art_mul_ok(w, h, &pixels) || pixels > GV3_CMP_MAX_PIXELS)
        return GV3_CMP_CAPACITY;
    if (!art_mul_ok(pixels, bpp, &bytes) || !bytes)
        return GV3_CMP_CAPACITY;
    px = VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_CMP_OOM;
    b->w = w;
    b->h = h;
    b->bpp = bpp;
    b->bytes = bytes;
    b->px = (u8 *)px;
    b->owned = 1;
    art_zero(b->px, bytes);
    return GV3_CMP_OK;
}

void gv3_art_destroy(Gv3ArtBuf *b)
{
    if (!b)
        return;
    if (b->owned && b->px)
        VirtualFree(b->px, 0, MEM_RELEASE);
    art_zero(b, sizeof *b);
}

int gv3_art_bind_rgb(Gv3ArtBuf *b, u8 *px, u32 w, u32 h, u32 nbytes)
{
    u32 pixels, bytes;
    if (!b || !px)
        return GV3_CMP_INVALID;
    if (b->owned && b->px)
        gv3_art_destroy(b);
    art_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_CMP_INVALID;
    if (w > GV3_CMP_MAX_DIM || h > GV3_CMP_MAX_DIM)
        return GV3_CMP_CAPACITY;
    if (!art_mul_ok(w, h, &pixels) || pixels > GV3_CMP_MAX_PIXELS)
        return GV3_CMP_CAPACITY;
    if (!art_mul_ok(pixels, GV3_CMP_BPP_RGB, &bytes) || bytes != nbytes)
        return GV3_CMP_INVALID;
    b->w = w;
    b->h = h;
    b->bpp = GV3_CMP_BPP_RGB;
    b->bytes = bytes;
    b->px = px;
    b->owned = 0;
    return GV3_CMP_OK;
}

int gv3_art_fill_rgb(Gv3ArtBuf *b, u32 r, u32 g, u32 bl)
{
    u32 i;
    if (!rgb_ok(b) || r > 255u || g > 255u || bl > 255u)
        return GV3_CMP_INVALID;
    i = 0;
    while (i < b->bytes) {
        b->px[i++] = (u8)r;
        b->px[i++] = (u8)g;
        b->px[i++] = (u8)bl;
    }
    return GV3_CMP_OK;
}

int gv3_art_pixel(const Gv3ArtBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 i;
    if (!r || !g || !bl || !buf_ok(b))
        return GV3_CMP_INVALID;
    if (x >= b->w || y >= b->h)
        return GV3_CMP_INVALID;
    i = (y * b->w + x) * b->bpp;
    if (b->bpp == GV3_CMP_BPP_RGB) {
        *r = b->px[i];
        *g = b->px[i + 1];
        *bl = b->px[i + 2];
    } else {
        *r = *g = *bl = b->px[i];
    }
    return GV3_CMP_OK;
}

int gv3_art_set_pixel(Gv3ArtBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl)
{
    u32 i;
    if (!rgb_ok(b) || r > 255u || g > 255u || bl > 255u)
        return GV3_CMP_INVALID;
    if (x >= b->w || y >= b->h)
        return GV3_CMP_INVALID;
    i = (y * b->w + x) * 3u;
    b->px[i] = (u8)r;
    b->px[i + 1] = (u8)g;
    b->px[i + 2] = (u8)bl;
    return GV3_CMP_OK;
}

int gv3_art_fnv64(const Gv3ArtBuf *b, u64 *out)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!out || !buf_ok(b))
        return GV3_CMP_INVALID;
    for (i = 0; i < b->bytes; i++) {
        h ^= b->px[i];
        h *= 1099511628211ull;
    }
    *out = h;
    return GV3_CMP_OK;
}

int gv3_art_mask_create(Gv3ArtMask *m, u32 w, u32 h)
{
    u32 pixels;
    void *px;
    if (!m)
        return GV3_CMP_INVALID;
    if (m->owned && m->px)
        gv3_art_mask_destroy(m);
    art_zero(m, sizeof *m);
    if (!w || !h)
        return GV3_CMP_INVALID;
    if (w > GV3_CMP_MAX_DIM || h > GV3_CMP_MAX_DIM)
        return GV3_CMP_CAPACITY;
    if (!art_mul_ok(w, h, &pixels) || pixels > GV3_CMP_MAX_PIXELS || !pixels)
        return GV3_CMP_CAPACITY;
    px = VirtualAlloc(0, pixels, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_CMP_OOM;
    m->w = w;
    m->h = h;
    m->bytes = pixels;
    m->px = (u8 *)px;
    m->owned = 1;
    art_zero(m->px, pixels);
    return GV3_CMP_OK;
}

void gv3_art_mask_destroy(Gv3ArtMask *m)
{
    if (!m)
        return;
    if (m->owned && m->px)
        VirtualFree(m->px, 0, MEM_RELEASE);
    art_zero(m, sizeof *m);
}

int gv3_art_mask_fill(Gv3ArtMask *m, u32 v)
{
    u32 i;
    if (!mask_ok(m) || v > 255u)
        return GV3_CMP_INVALID;
    for (i = 0; i < m->bytes; i++)
        m->px[i] = (u8)v;
    return GV3_CMP_OK;
}

int gv3_art_mask_sample(const Gv3ArtMask *m, u32 x, u32 y, u32 *v)
{
    if (!v || !mask_ok(m) || x >= m->w || y >= m->h)
        return GV3_CMP_INVALID;
    *v = m->px[y * m->w + x];
    return GV3_CMP_OK;
}

int gv3_art_mask_rect(Gv3ArtMask *m, u32 x0, u32 y0, u32 x1, u32 y1)
{
    u32 x, y;
    if (!mask_ok(m))
        return GV3_CMP_INVALID;
    if (x0 > x1 || y0 > y1 || x1 >= m->w || y1 >= m->h)
        return GV3_CMP_INVALID;
    if (gv3_art_mask_fill(m, 0) != GV3_CMP_OK)
        return GV3_CMP_INVALID;
    for (y = y0; y <= y1; y++) {
        for (x = x0; x <= x1; x++)
            m->px[y * m->w + x] = 255;
    }
    return GV3_CMP_OK;
}

int gv3_art_mask_disk(Gv3ArtMask *m, u32 cx, u32 cy, u32 r)
{
    u32 x, y, dx, dy, rr;
    i64 sdx, sdy;
    if (!mask_ok(m) || cx >= m->w || cy >= m->h || !r)
        return GV3_CMP_INVALID;
    rr = r * r;
    if (gv3_art_mask_fill(m, 0) != GV3_CMP_OK)
        return GV3_CMP_INVALID;
    for (y = 0; y < m->h; y++) {
        sdy = (i64)y - (i64)cy;
        dy = (u32)(sdy < 0 ? -sdy : sdy);
        for (x = 0; x < m->w; x++) {
            sdx = (i64)x - (i64)cx;
            dx = (u32)(sdx < 0 ? -sdx : sdx);
            if (dx * dx + dy * dy <= rr)
                m->px[y * m->w + x] = 255;
        }
    }
    return GV3_CMP_OK;
}

int gv3_art_fill_fractal(Gv3ArtBuf *b, u32 seed)
{
    u32 x, y, r, g, bl;
    int rc;
    if (!rgb_ok(b))
        return GV3_CMP_INVALID;
    for (y = 0; y < b->h; y++) {
        for (x = 0; x < b->w; x++) {
            rc = gv3_art_eval_detail_rgb(seed, x, y, &r, &g, &bl);
            if (rc != GV3_CMP_OK)
                return rc;
            rc = gv3_art_set_pixel(b, x, y, r, g, bl);
            if (rc != GV3_CMP_OK)
                return rc;
        }
    }
    return GV3_CMP_OK;
}

static u32 cover_of(u32 mask, u32 opacity)
{
    return (mask * opacity) / 255u;
}

static u32 blend_ch(u32 dst, u32 src, u32 blend, u32 cover)
{
    u32 mixed;
    if (blend == GV3_CMP_BLEND_MUL)
        mixed = (dst * src) / 255u;
    else if (blend == GV3_CMP_BLEND_ADD) {
        mixed = dst + src;
        if (mixed > 255u)
            mixed = 255u;
    } else {
        mixed = src;
    }
    return (dst * (255u - cover) + mixed * cover) / 255u;
}

int gv3_art_compose(Gv3ArtBuf *dest, const Gv3ArtBuf *src, const Gv3ArtMask *mask,
                    u32 blend, u32 opacity)
{
    u32 x, y, i, cover, dr, dg, db, sr, sg, sb;
    if (!rgb_ok(dest) || !rgb_ok(src) || !mask_ok(mask))
        return GV3_CMP_INVALID;
    if (dest->w != src->w || dest->h != src->h)
        return GV3_CMP_INVALID;
    if (dest->w != mask->w || dest->h != mask->h)
        return GV3_CMP_INVALID;
    if (blend != GV3_CMP_BLEND_OVER && blend != GV3_CMP_BLEND_MUL && blend != GV3_CMP_BLEND_ADD)
        return GV3_CMP_UNSUPPORTED;
    if (opacity > 255u)
        return GV3_CMP_INVALID;
    for (y = 0; y < dest->h; y++) {
        for (x = 0; x < dest->w; x++) {
            cover = cover_of(mask->px[y * mask->w + x], opacity);
            if (!cover)
                continue;
            i = (y * dest->w + x) * 3u;
            dr = dest->px[i];
            dg = dest->px[i + 1];
            db = dest->px[i + 2];
            sr = src->px[i];
            sg = src->px[i + 1];
            sb = src->px[i + 2];
            dest->px[i] = (u8)blend_ch(dr, sr, blend, cover);
            dest->px[i + 1] = (u8)blend_ch(dg, sg, blend, cover);
            dest->px[i + 2] = (u8)blend_ch(db, sb, blend, cover);
        }
    }
    return GV3_CMP_OK;
}
