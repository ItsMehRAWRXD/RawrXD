/* Original procedural detail and advanced integer noise. Kernel32 only, no CRT.
   Buffers are VirtualAlloc'd at the requested width, height, and bpp. */

#include "gv3_noise.h"

typedef int i32;

static void noise_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 noise_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static int bpp_ok(u32 bpp)
{
    return bpp == GV3_NOISE_BPP_GRAY || bpp == GV3_NOISE_BPP_RGB;
}

static int cell_ok(u32 cell)
{
    return cell >= (u32)GV3_NOISE_MIN_CELL && cell <= (u32)GV3_NOISE_MAX_CELL;
}

static int oct_ok(u32 octaves)
{
    return octaves >= 1u && octaves <= (u32)GV3_NOISE_MAX_OCTAVES;
}

static u32 clamp8(u32 v)
{
    return v > 255u ? 255u : v;
}

static i64 noise_floor_div(i64 a, i64 b)
{
    i64 q, r;
    q = a / b;
    r = a % b;
    if (r != 0 && ((a < 0) != (b < 0)))
        q--;
    return q;
}

static u32 noise_floor_mod(i64 a, u32 cell)
{
    i64 m = a % (i64)cell;
    if (m < 0)
        m += (i64)cell;
    return (u32)m;
}

static u32 rotl7(u32 h)
{
    return (h << 7) | (h >> 25);
}

static u32 fade256(u32 t)
{
    u32 t2;
    if (t > 255u)
        t = 255u;
    t2 = (t * t) / 256u;
    return (t2 * (768u - 2u * t)) / 256u;
}

static i32 lerp_q8(i32 a, i32 b, u32 t)
{
    i32 d, s;
    if (t > 255u)
        t = 255u;
    d = b - a;
    if (d >= 0)
        s = (d * (i32)t) / 256;
    else
        s = -(((-d) * (i32)t) / 256);
    return a + s;
}

static u32 map_grad(i32 n)
{
    i32 biased;
    if (n < -256)
        n = -256;
    if (n > 256)
        n = 256;
    biased = n + 256;
    return ((u32)biased * 255u) / 512u;
}

static void grad8(u32 h, i32 *gx, i32 *gy)
{
    u32 k = h & 7u;
    if (k == 0u) {
        *gx = 1;
        *gy = 0;
    } else if (k == 1u) {
        *gx = -1;
        *gy = 0;
    } else if (k == 2u) {
        *gx = 0;
        *gy = 1;
    } else if (k == 3u) {
        *gx = 0;
        *gy = -1;
    } else if (k == 4u) {
        *gx = 1;
        *gy = 1;
    } else if (k == 5u) {
        *gx = 1;
        *gy = -1;
    } else if (k == 6u) {
        *gx = -1;
        *gy = 1;
    } else {
        *gx = -1;
        *gy = -1;
    }
}

static i32 gdot(u32 seed, i64 ix, i64 iy, i32 dx, i32 dy)
{
    i32 gx, gy;
    grad8(gv3_noise_hash2(seed, ix, iy), &gx, &gy);
    return gx * dx + gy * dy;
}

static u32 ridge8(u32 n)
{
    u32 d;
    d = n >= 128u ? n - 128u : 128u - n;
    if (d >= 128u)
        return 0;
    return 255u - d * 2u;
}

u32 gv3_noise_hash2(u32 seed, i64 x, i64 y)
{
    u32 h = seed + 0xA5A5A5A5u;
    h ^= (u32)x * 0xD1B54A35u;
    h = rotl7(h);
    h *= 0x94D049BBu;
    h ^= (u32)y * 0x369DEA0Fu;
    h ^= h >> 17;
    h *= 0xBF58476Du;
    h ^= h >> 13;
    h *= 0x94D049BBu;
    h ^= h >> 16;
    return h;
}

u32 gv3_noise_value(u32 seed, u32 cell, i64 x, i64 y)
{
    i64 x0, y0;
    u32 fx, fy, v00, v10, v01, v11, w00, w10, w01, w11, den;
    if (!cell_ok(cell))
        return 0;
    x0 = noise_floor_div(x, (i64)cell);
    y0 = noise_floor_div(y, (i64)cell);
    fx = noise_floor_mod(x, cell);
    fy = noise_floor_mod(y, cell);
    v00 = gv3_noise_hash2(seed, x0, y0) & 255u;
    v10 = gv3_noise_hash2(seed, x0 + 1, y0) & 255u;
    v01 = gv3_noise_hash2(seed, x0, y0 + 1) & 255u;
    v11 = gv3_noise_hash2(seed, x0 + 1, y0 + 1) & 255u;
    w00 = (cell - fx) * (cell - fy);
    w10 = fx * (cell - fy);
    w01 = (cell - fx) * fy;
    w11 = fx * fy;
    den = cell * cell;
    return (v00 * w00 + v10 * w10 + v01 * w01 + v11 * w11) / den;
}

u32 gv3_noise_gradient(u32 seed, u32 cell, i64 x, i64 y)
{
    i64 x0, y0;
    u32 fx, fy, ux, uy;
    i32 dx, dy, n00, n10, n01, n11, a, b, n;
    if (!cell_ok(cell))
        return 0;
    x0 = noise_floor_div(x, (i64)cell);
    y0 = noise_floor_div(y, (i64)cell);
    fx = (noise_floor_mod(x, cell) * 256u) / cell;
    fy = (noise_floor_mod(y, cell) * 256u) / cell;
    ux = fade256(fx);
    uy = fade256(fy);
    dx = (i32)fx;
    dy = (i32)fy;
    n00 = gdot(seed, x0, y0, dx, dy);
    n10 = gdot(seed, x0 + 1, y0, dx - 256, dy);
    n01 = gdot(seed, x0, y0 + 1, dx, dy - 256);
    n11 = gdot(seed, x0 + 1, y0 + 1, dx - 256, dy - 256);
    a = lerp_q8(n00, n10, ux);
    b = lerp_q8(n01, n11, ux);
    n = lerp_q8(a, b, uy);
    return map_grad(n);
}

static u32 octave_sum(u32 seed, u32 cell, u32 octaves, i64 x, i64 y, u32 ridged)
{
    u32 acc, sumw, weight, oct, nseed, v, c;
    acc = 0;
    sumw = 0;
    weight = 128u;
    c = cell;
    for (oct = 0; oct < octaves; oct++) {
        nseed = seed + oct * 0x9E3779B9u;
        v = gv3_noise_gradient(nseed, c, x, y);
        if (ridged)
            v = ridge8(v);
        acc += v * weight;
        sumw += weight;
        if (weight > 1u)
            weight >>= 1;
        if (c > 1u)
            c >>= 1;
    }
    if (!sumw)
        return 0;
    return acc / sumw;
}

u32 gv3_noise_fbm(u32 seed, u32 cell, u32 octaves, i64 x, i64 y)
{
    if (!cell_ok(cell) || !oct_ok(octaves))
        return 0;
    return octave_sum(seed, cell, octaves, x, y, 0);
}

u32 gv3_noise_ridged(u32 seed, u32 cell, u32 octaves, i64 x, i64 y)
{
    if (!cell_ok(cell) || !oct_ok(octaves))
        return 0;
    return octave_sum(seed, cell, octaves, x, y, 1);
}

u32 gv3_noise_warp(u32 seed, u32 cell, u32 octaves, i64 x, i64 y)
{
    u32 ox, oy;
    i32 dx, dy;
    i64 sx, sy;
    if (!cell_ok(cell) || !oct_ok(octaves))
        return 0;
    ox = gv3_noise_value(seed ^ 0x51ED51EDu, cell, x, y);
    oy = gv3_noise_value(seed ^ 0xA17A17A1u, cell, x, y);
    dx = (i32)ox - 128;
    dy = (i32)oy - 128;
    sx = x + noise_floor_div((i64)dx * (i64)cell, 128);
    sy = y + noise_floor_div((i64)dy * (i64)cell, 128);
    return gv3_noise_fbm(seed, cell, octaves, sx, sy);
}

int gv3_noise_op_supported(u32 op)
{
    return op == GV3_NOISE_OP_VALUE || op == GV3_NOISE_OP_GRADIENT ||
           op == GV3_NOISE_OP_FBM || op == GV3_NOISE_OP_RIDGED ||
           op == GV3_NOISE_OP_WARP;
}

int gv3_noise_eval(u32 op, u32 seed, u32 p0, u32 p1, i64 x, i64 y, u32 *n)
{
    if (!n)
        return GV3_NOISE_INVALID;
    if (!gv3_noise_op_supported(op))
        return GV3_NOISE_UNSUPPORTED;
    if (!cell_ok(p0))
        return GV3_NOISE_INVALID;
    if (op == GV3_NOISE_OP_VALUE) {
        *n = gv3_noise_value(seed, p0, x, y);
        return GV3_NOISE_OK;
    }
    if (op == GV3_NOISE_OP_GRADIENT) {
        *n = gv3_noise_gradient(seed, p0, x, y);
        return GV3_NOISE_OK;
    }
    if (!oct_ok(p1))
        return GV3_NOISE_INVALID;
    if (op == GV3_NOISE_OP_FBM)
        *n = gv3_noise_fbm(seed, p0, p1, x, y);
    else if (op == GV3_NOISE_OP_RIDGED)
        *n = gv3_noise_ridged(seed, p0, p1, x, y);
    else
        *n = gv3_noise_warp(seed, p0, p1, x, y);
    return GV3_NOISE_OK;
}

int gv3_noise_map_rgb(u32 n, u32 *r, u32 *g, u32 *bl)
{
    u32 gg, bb;
    if (!r || !g || !bl)
        return GV3_NOISE_INVALID;
    n = clamp8(n);
    gg = (n * 5u + 80u) / 6u;
    bb = 220u - n / 5u;
    *r = n;
    *g = clamp8(gg);
    *bl = clamp8(bb);
    return GV3_NOISE_OK;
}

static int pix_off(const Gv3NoiseBuf *b, u32 x, u32 y, u32 *off)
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

static int buf_ok(const Gv3NoiseBuf *b)
{
    u32 pixels, bytes;
    if (!b || !b->px || !b->w || !b->h)
        return 0;
    if (b->w > (u32)GV3_NOISE_MAX_DIM || b->h > (u32)GV3_NOISE_MAX_DIM)
        return 0;
    if (!bpp_ok(b->bpp))
        return 0;
    if (!noise_mul_ok(b->w, b->h, &pixels) || pixels > (u32)GV3_NOISE_MAX_PIXELS)
        return 0;
    if (!noise_mul_ok(pixels, b->bpp, &bytes) || bytes != b->bytes)
        return 0;
    return 1;
}

int gv3_noise_create(Gv3NoiseBuf *b, u32 w, u32 h, u32 bpp)
{
    u32 pixels, bytes;
    void *px;
    if (!b)
        return GV3_NOISE_INVALID;
    if (b->owned && b->px)
        gv3_noise_destroy(b);
    noise_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_NOISE_INVALID;
    if (w > (u32)GV3_NOISE_MAX_DIM || h > (u32)GV3_NOISE_MAX_DIM)
        return GV3_NOISE_CAPACITY;
    if (!bpp_ok(bpp))
        return GV3_NOISE_UNSUPPORTED;
    if (!noise_mul_ok(w, h, &pixels) || pixels > (u32)GV3_NOISE_MAX_PIXELS)
        return GV3_NOISE_CAPACITY;
    if (!noise_mul_ok(pixels, bpp, &bytes) || !bytes)
        return GV3_NOISE_CAPACITY;
    px = VirtualAlloc(0, (SIZE_T)bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_NOISE_OOM;
    b->w = w;
    b->h = h;
    b->bpp = bpp;
    b->bytes = bytes;
    b->px = (u8 *)px;
    b->owned = 1;
    noise_zero(b->px, bytes);
    return GV3_NOISE_OK;
}

void gv3_noise_destroy(Gv3NoiseBuf *b)
{
    if (!b)
        return;
    if (b->owned && b->px)
        VirtualFree(b->px, 0, MEM_RELEASE);
    noise_zero(b, sizeof *b);
}

int gv3_noise_fill(Gv3NoiseBuf *b, u32 op, u32 seed, u32 p0, u32 p1)
{
    u32 x, y, n, r, g, bl, off;
    int rc;
    if (!buf_ok(b))
        return GV3_NOISE_INVALID;
    rc = gv3_noise_eval(op, seed, p0, p1, 0, 0, &n);
    if (rc != GV3_NOISE_OK)
        return rc;
    for (y = 0; y < b->h; y++) {
        for (x = 0; x < b->w; x++) {
            rc = gv3_noise_eval(op, seed, p0, p1, (i64)x, (i64)y, &n);
            if (rc != GV3_NOISE_OK)
                return rc;
            if (!pix_off(b, x, y, &off))
                return GV3_NOISE_INVALID;
            if (b->bpp == GV3_NOISE_BPP_RGB) {
                if (gv3_noise_map_rgb(n, &r, &g, &bl) != GV3_NOISE_OK)
                    return GV3_NOISE_INVALID;
                b->px[off] = (u8)r;
                b->px[off + 1u] = (u8)g;
                b->px[off + 2u] = (u8)bl;
            } else {
                b->px[off] = (u8)n;
            }
        }
    }
    return GV3_NOISE_OK;
}

int gv3_noise_pixel(const Gv3NoiseBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 i;
    if (!r || !g || !bl || !buf_ok(b))
        return GV3_NOISE_INVALID;
    if (!pix_off(b, x, y, &i))
        return GV3_NOISE_INVALID;
    if (b->bpp == GV3_NOISE_BPP_RGB) {
        *r = b->px[i];
        *g = b->px[i + 1u];
        *bl = b->px[i + 2u];
    } else {
        *r = *g = *bl = b->px[i];
    }
    return GV3_NOISE_OK;
}

int gv3_noise_fnv64(const Gv3NoiseBuf *b, u64 *out)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!out || !buf_ok(b))
        return GV3_NOISE_INVALID;
    for (i = 0; i < b->bytes; i++) {
        h ^= b->px[i];
        h *= 1099511628211ull;
    }
    *out = h;
    return GV3_NOISE_OK;
}
