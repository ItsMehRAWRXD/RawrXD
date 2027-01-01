/* Original procedural 3D geometry for Genesis GPPR. Kernel32 only, no CRT. */
#include "gv3_gppr_geom.h"

#pragma function(memset, memcpy, memmove)

/* Isolated harnesses export these symbols. Genesis links gv3_rt.asm instead. */
#ifdef GV3_RT_HAS_MEM
static void *memset(void *dst, int val, unsigned __int64 n)
#else
void *memset(void *dst, int val, unsigned __int64 n)
#endif
{
    unsigned char *p = (unsigned char *)dst;
    while (n--)
        *p++ = (unsigned char)val;
    return dst;
}

#ifdef GV3_RT_HAS_MEM
static void *memcpy(void *dst, const void *src, unsigned __int64 n)
#else
void *memcpy(void *dst, const void *src, unsigned __int64 n)
#endif
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--)
        *d++ = *s++;
    return dst;
}

#ifdef GV3_RT_HAS_MEM
static void *memmove(void *dst, const void *src, unsigned __int64 n)
#else
void *memmove(void *dst, const void *src, unsigned __int64 n)
#endif
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    unsigned __int64 i;
    if (d == s || !n)
        return dst;
    if (d < s) {
        for (i = 0; i < n; i++)
            d[i] = s[i];
    } else {
        for (i = n; i; i--)
            d[i - 1] = s[i - 1];
    }
    return dst;
}

static const u32 SHA_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static const i32 ICO_V[12][3] = {
    {0, 1000, 1618}, {0, -1000, 1618}, {0, 1000, -1618}, {0, -1000, -1618},
    {1000, 1618, 0}, {-1000, 1618, 0}, {1000, -1618, 0}, {-1000, -1618, 0},
    {1618, 0, 1000}, {-1618, 0, 1000}, {1618, 0, -1000}, {-1618, 0, -1000}
};

static u32 s_edge_mid[144];
static i32 s_local[48][3];
static u32 s_faces[80][3];

static const u32 ICO_F[20][3] = {
    {0, 1, 8}, {0, 8, 4}, {0, 4, 5}, {0, 5, 9}, {0, 9, 1},
    {1, 6, 8}, {8, 6, 10}, {8, 10, 4}, {4, 10, 2}, {4, 2, 5},
    {5, 2, 11}, {5, 11, 9}, {9, 11, 7}, {9, 7, 1}, {1, 7, 6},
    {3, 6, 7}, {3, 10, 6}, {3, 2, 10}, {3, 11, 2}, {3, 7, 11}
};

typedef struct {
    u32 h[8];
    u64 total;
    u8 b[64];
} GpprSha;

static void geom_zero(void *d, u64 n)
{
    memset(d, 0, n);
}

static void geom_copy(void *d, const void *s, u64 n)
{
    memcpy(d, s, n);
}

static u32 geom_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static i32 geom_abs(i32 v)
{
    return v < 0 ? -v : v;
}

static i32 geom_clamp(i32 v, i32 lo, i32 hi)
{
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

static i32 geom_floor_div(i32 a, i32 b)
{
    i32 q, r;
    if (b <= 0)
        return 0;
    q = a / b;
    r = a % b;
    if (r != 0 && a < 0)
        q--;
    return q;
}

static u32 geom_isqrt32(u32 x)
{
    u32 op = x;
    u32 res = 0;
    u32 one = 1u << 30;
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
    return res;
}

static u32 geom_hash32(u32 s)
{
    s ^= s >> 16;
    s *= 0x7feb352du;
    s ^= s >> 15;
    s *= 0x846ca68bu;
    s ^= s >> 16;
    return s;
}

static u32 geom_hash2(u32 seed, i32 x, i32 y)
{
    u32 hx = geom_hash32(seed ^ ((u32)x * 0x9E3779B1u));
    u32 hy = geom_hash32(seed ^ 0x85EBCA77u ^ ((u32)y * 0xC2B2AE35u));
    return geom_hash32(hx ^ hy);
}

static u32 geom_hash3(u32 seed, i32 x, i32 y, i32 z)
{
    return geom_hash32(geom_hash2(seed, x, y) ^ geom_hash32((u32)z * 0x27d4eb2du));
}

static i32 geom_floor_mod(i32 a, u32 cell)
{
    i32 m;
    if (!cell)
        return 0;
    m = a % (i32)cell;
    if (m < 0)
        m += (i32)cell;
    return m;
}

static u32 geom_value(u32 seed, u32 cell, i32 x, i32 y)
{
    i32 x0, y0, fx, fy;
    u32 v00, v10, v01, v11, w00, w10, w01, w11, den, n;
    if (!cell)
        cell = 1;
    x0 = geom_floor_div(x, (i32)cell);
    y0 = geom_floor_div(y, (i32)cell);
    fx = geom_floor_mod(x, cell);
    fy = geom_floor_mod(y, cell);
    v00 = geom_hash2(seed, x0, y0) & 255u;
    v10 = geom_hash2(seed, x0 + 1, y0) & 255u;
    v01 = geom_hash2(seed, x0, y0 + 1) & 255u;
    v11 = geom_hash2(seed, x0 + 1, y0 + 1) & 255u;
    w00 = (cell - (u32)fx) * (cell - (u32)fy);
    w10 = (u32)fx * (cell - (u32)fy);
    w01 = (cell - (u32)fx) * (u32)fy;
    w11 = (u32)fx * (u32)fy;
    den = cell * cell;
    n = (v00 * w00 + v10 * w10 + v01 * w01 + v11 * w11) / den;
    return n;
}

static u32 geom_fbm(u32 seed, u32 cell, u32 oct, i32 x, i32 y)
{
    u32 acc = 0, sumw = 0, w = 128, o, c = cell, n;
    if (c < 1)
        c = 1;
    if (oct < 1)
        oct = 1;
    if (oct > 6)
        oct = 6;
    for (o = 0; o < oct; o++) {
        n = geom_value(seed + o * 0x9E3779B9u, c, x, y);
        acc += n * w;
        sumw += w;
        w >>= 1;
        if (!w)
            w = 1;
        if (c > 1)
            c >>= 1;
    }
    return sumw ? acc / sumw : 0;
}

static u32 geom_ridged(u32 seed, u32 cell, u32 oct, i32 x, i32 y)
{
    u32 n = geom_fbm(seed, cell, oct, x, y);
    u32 d = n > 128u ? n - 128u : 128u - n;
    if (d >= 128u)
        return 0;
    return 255u - 2u * d;
}

static u32 sha_ror(u32 x, u32 n)
{
    return (x >> n) | (x << (32u - n));
}

static void sha_block(GpprSha *s, const u8 *p)
{
    u32 w[64], v[8], i, t1, t2;
    for (i = 0; i < 16; i++)
        w[i] = ((u32)p[i * 4] << 24) | ((u32)p[i * 4 + 1] << 16) | ((u32)p[i * 4 + 2] << 8) | (u32)p[i * 4 + 3];
    for (; i < 64; i++)
        w[i] = w[i - 16] + (sha_ror(w[i - 15], 7) ^ sha_ror(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 7] +
               (sha_ror(w[i - 2], 17) ^ sha_ror(w[i - 2], 19) ^ (w[i - 2] >> 10));
    for (i = 0; i < 8; i++)
        v[i] = s->h[i];
    for (i = 0; i < 64; i++) {
        t1 = v[7] + (sha_ror(v[4], 6) ^ sha_ror(v[4], 11) ^ sha_ror(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) +
             SHA_K[i] + w[i];
        t2 = (sha_ror(v[0], 2) ^ sha_ror(v[0], 13) ^ sha_ror(v[0], 22)) +
             ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6];
        v[6] = v[5];
        v[5] = v[4];
        v[4] = v[3] + t1;
        v[3] = v[2];
        v[2] = v[1];
        v[1] = v[0];
        v[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++)
        s->h[i] += v[i];
}

static void sha_init(GpprSha *s)
{
    s->h[0] = 0x6a09e667u;
    s->h[1] = 0xbb67ae85u;
    s->h[2] = 0x3c6ef372u;
    s->h[3] = 0xa54ff53au;
    s->h[4] = 0x510e527fu;
    s->h[5] = 0x9b05688cu;
    s->h[6] = 0x1f83d9abu;
    s->h[7] = 0x5be0cd19u;
    s->total = 0;
    geom_zero(s->b, 64);
}

static void sha_add(GpprSha *s, const void *data, u64 n)
{
    const u8 *p = (const u8 *)data;
    u32 used, take;
    if (!p && n)
        return;
    while (n) {
        used = (u32)(s->total & 63ull);
        take = 64u - used;
        if ((u64)take > n)
            take = (u32)n;
        geom_copy(s->b + used, p, take);
        s->total += take;
        p += take;
        n -= take;
        if ((s->total & 63ull) == 0)
            sha_block(s, s->b);
    }
}

static void sha_end(GpprSha *s, u8 *out)
{
    u8 c = 0x80;
    u8 z = 0;
    u8 t[8];
    u64 bits = s->total * 8ull;
    u32 i;
    sha_add(s, &c, 1);
    while ((s->total & 63ull) != 56ull)
        sha_add(s, &z, 1);
    for (i = 0; i < 8; i++)
        t[i] = (u8)(bits >> (56u - 8u * i));
    sha_add(s, t, 8);
    for (i = 0; i < 8; i++) {
        out[i * 4] = (u8)(s->h[i] >> 24);
        out[i * 4 + 1] = (u8)(s->h[i] >> 16);
        out[i * 4 + 2] = (u8)(s->h[i] >> 8);
        out[i * 4 + 3] = (u8)s->h[i];
    }
}

static int mesh_ready(const GpprMesh *m)
{
    return m && m->owned && m->vert && m->tri && m->part && m->inst;
}

static void mesh_clear_geom(GpprMesh *m)
{
    if (!m)
        return;
    m->nverts = 0;
    m->ntris = 0;
    m->nparts = 0;
    m->ninst = 0;
    m->grid = 0;
    m->seed = 0;
    m->cell_mm = 0;
    m->origin_mm = 0;
    geom_zero(m->sha256, 32);
    if (m->height)
        geom_zero(m->height, (u64)(GPPR_GRID_MAX + 1) * (u64)(GPPR_GRID_MAX + 1) * sizeof(i32));
}

static int add_vert(GpprMesh *m, i32 x, i32 y, i32 z, u32 u, u32 v, u32 *idx)
{
    GpprVert *p;
    if (!mesh_ready(m))
        return GPPR_INVALID;
    if (m->nverts >= m->cap_verts)
        return GPPR_CAPACITY;
    p = &m->vert[m->nverts];
    p->x = x;
    p->y = y;
    p->z = z;
    p->nx = 0;
    p->ny = 32767;
    p->nz = 0;
    p->u = u;
    p->v = v;
    if (idx)
        *idx = m->nverts;
    m->nverts++;
    return GPPR_OK;
}

static int add_tri(GpprMesh *m, u32 i0, u32 i1, u32 i2)
{
    GpprTri *t;
    if (!mesh_ready(m))
        return GPPR_INVALID;
    if (i0 >= m->nverts || i1 >= m->nverts || i2 >= m->nverts)
        return GPPR_INVALID;
    if (i0 == i1 || i1 == i2 || i0 == i2)
        return GPPR_DEGENERATE;
    if (m->ntris >= m->cap_tris)
        return GPPR_CAPACITY;
    t = &m->tri[m->ntris];
    t->i0 = i0;
    t->i1 = i1;
    t->i2 = i2;
    m->ntris++;
    return GPPR_OK;
}

static int add_quad(GpprMesh *m, u32 a, u32 b, u32 c, u32 d)
{
    int rc = add_tri(m, a, b, c);
    if (rc != GPPR_OK)
        return rc;
    return add_tri(m, a, c, d);
}

static int begin_part(GpprMesh *m, u32 kind, u32 *part)
{
    GpprPart *p;
    if (!mesh_ready(m) || !part)
        return GPPR_INVALID;
    if (kind < GPPR_KIND_TERRAIN || kind > GPPR_KIND_VEG)
        return GPPR_INVALID;
    if (m->nparts >= m->cap_parts)
        return GPPR_CAPACITY;
    p = &m->part[m->nparts];
    p->kind = kind;
    p->vert0 = m->nverts;
    p->nverts = 0;
    p->tri0 = m->ntris;
    p->ntris = 0;
    *part = m->nparts;
    m->nparts++;
    return GPPR_OK;
}

static void end_part(GpprMesh *m, u32 part)
{
    GpprPart *p;
    if (!mesh_ready(m) || part >= m->nparts)
        return;
    p = &m->part[part];
    p->nverts = m->nverts - p->vert0;
    p->ntris = m->ntris - p->tri0;
}

static i32 height_at_grid(const GpprMesh *m, u32 gx, u32 gz)
{
    u32 n;
    if (!m || !m->height || gx > m->grid || gz > m->grid)
        return 0;
    n = m->grid + 1u;
    return m->height[gz * n + gx];
}

static i32 terrain_y(u32 seed, u32 biome, u32 grid, u32 cliff_mm, i32 sea_mm, u32 gx, u32 gz)
{
    u32 shore_n, land_n, ridge, fbm;
    i32 shore, dx, h, coast;
    i32 x = (i32)gx * 3;
    i32 z = (i32)gz * 3;
    shore_n = geom_fbm(seed ^ 0xC0A57u, 4, 4, 0, z);
    shore = (i32)grid / 3 + (i32)((i32)shore_n - 128) * (i32)grid / 384;
    shore = geom_clamp(shore, 2, (i32)grid - 3);
    dx = (i32)gx - shore;
    land_n = geom_fbm(seed ^ 0x1A4Du, 6, 5, x, z);
    ridge = geom_ridged(seed ^ 0x51D6Eu, 5, 4, x, z);
    fbm = geom_fbm(seed, 8, 5, x, z);
    if (dx < 0) {
        h = sea_mm - 600 - (i32)((255u - land_n) * 4u);
        if (dx == -1)
            h = sea_mm - 180;
        return h;
    }
    h = sea_mm + 250 + (i32)fbm * 18 + (i32)ridge * 10 + (i32)land_n * 4;
    if (biome == GPPR_BIOME_HIGHLAND)
        h += (i32)ridge * 14 + 800;
    if (biome == GPPR_BIOME_RUIN)
        h = sea_mm + 400 + (i32)fbm * 8 + (i32)land_n * 2;
    if (dx <= 1) {
        coast = (i32)cliff_mm;
        if (coast < 400)
            coast = 400;
        h += coast + (i32)ridge * 4;
    }
    if (h < sea_mm + 80)
        h = sea_mm + 80;
    return h;
}

static int gen_terrain(GpprMesh *m, const GpprDesc *d)
{
    u32 part, gx, gz, n, i00, i10, i01, i11;
    i32 x, y, z, y00, y10, y01, drop;
    int rc;
    n = d->grid + 1u;
    m->grid = d->grid;
    m->cell_mm = (i32)(d->extent_mm / d->grid);
    if (m->cell_mm < 1)
        m->cell_mm = 1;
    m->origin_mm = -((i32)d->extent_mm / 2);
    rc = begin_part(m, GPPR_KIND_TERRAIN, &part);
    if (rc != GPPR_OK)
        return rc;
    for (gz = 0; gz < n; gz++) {
        for (gx = 0; gx < n; gx++) {
            y = terrain_y(d->seed, d->biome, d->grid, d->cliff_mm, d->sea_mm, gx, gz);
            m->height[gz * n + gx] = y;
            x = m->origin_mm + (i32)gx * m->cell_mm;
            z = m->origin_mm + (i32)gz * m->cell_mm;
            rc = add_vert(m, x, y, z, gx * 65535u / d->grid, gz * 65535u / d->grid, 0);
            if (rc != GPPR_OK)
                return rc;
        }
    }
    for (gz = 0; gz < d->grid; gz++) {
        for (gx = 0; gx < d->grid; gx++) {
            i00 = gz * n + gx;
            i10 = i00 + 1u;
            i01 = i00 + n;
            i11 = i01 + 1u;
            rc = add_quad(m, i00, i10, i11, i01);
            if (rc != GPPR_OK)
                return rc;
        }
    }
    end_part(m, part);

    rc = begin_part(m, GPPR_KIND_CLIFF, &part);
    if (rc != GPPR_OK)
        return rc;
    drop = (i32)d->cliff_mm;
    if (drop < 300)
        drop = 300;
    for (gz = 0; gz < n; gz++) {
        for (gx = 0; gx < d->grid; gx++) {
            y00 = height_at_grid(m, gx, gz);
            y10 = height_at_grid(m, gx + 1u, gz);
            if (geom_abs(y00 - y10) >= drop) {
                i32 hi = y00 > y10 ? y00 : y10;
                i32 lo = y00 > y10 ? y10 : y00;
                i32 x0 = m->origin_mm + (i32)gx * m->cell_mm;
                i32 x1 = m->origin_mm + (i32)(gx + 1u) * m->cell_mm;
                i32 zz = m->origin_mm + (i32)gz * m->cell_mm;
                rc = add_vert(m, x0, hi, zz, 0, 0, &i00);
                if (rc != GPPR_OK)
                    return rc;
                rc = add_vert(m, x1, hi, zz, 65535u, 0, &i10);
                if (rc != GPPR_OK)
                    return rc;
                rc = add_vert(m, x1, lo, zz, 65535u, 65535u, &i11);
                if (rc != GPPR_OK)
                    return rc;
                rc = add_vert(m, x0, lo, zz, 0, 65535u, &i01);
                if (rc != GPPR_OK)
                    return rc;
                rc = add_quad(m, i00, i10, i11, i01);
                if (rc != GPPR_OK)
                    return rc;
            }
        }
    }
    for (gz = 0; gz < d->grid; gz++) {
        for (gx = 0; gx < n; gx++) {
            y00 = height_at_grid(m, gx, gz);
            y01 = height_at_grid(m, gx, gz + 1u);
            if (geom_abs(y00 - y01) >= drop) {
                i32 hi = y00 > y01 ? y00 : y01;
                i32 lo = y00 > y01 ? y01 : y00;
                i32 xx = m->origin_mm + (i32)gx * m->cell_mm;
                i32 z0 = m->origin_mm + (i32)gz * m->cell_mm;
                i32 z1 = m->origin_mm + (i32)(gz + 1u) * m->cell_mm;
                rc = add_vert(m, xx, hi, z0, 0, 0, &i00);
                if (rc != GPPR_OK)
                    return rc;
                rc = add_vert(m, xx, hi, z1, 65535u, 0, &i10);
                if (rc != GPPR_OK)
                    return rc;
                rc = add_vert(m, xx, lo, z1, 65535u, 65535u, &i11);
                if (rc != GPPR_OK)
                    return rc;
                rc = add_vert(m, xx, lo, z0, 0, 65535u, &i01);
                if (rc != GPPR_OK)
                    return rc;
                rc = add_quad(m, i00, i10, i11, i01);
                if (rc != GPPR_OK)
                    return rc;
            }
        }
    }
    end_part(m, part);
    return GPPR_OK;
}

static int gen_one_rock(GpprMesh *m, u32 seed, i32 cx, i32 cy, i32 cz, i32 radius)
{
    u32 part, i, f, base;
    u32 ia, ib, ic, mab, mbc, mca;
    i32 px, py, pz, disp, sd, gap, nx, ny, nz, nl;
    u32 h;
    int rc;
    u32 nlocal = 0;
    u32 nfaces = 0;
    i32 plane_n[3];

    if (radius < 200)
        radius = 200;
    geom_zero(s_edge_mid, sizeof s_edge_mid);
    rc = begin_part(m, GPPR_KIND_ROCK, &part);
    if (rc != GPPR_OK)
        return rc;
    for (i = 0; i < 12; i++) {
        s_local[nlocal][0] = ICO_V[i][0];
        s_local[nlocal][1] = ICO_V[i][1];
        s_local[nlocal][2] = ICO_V[i][2];
        nlocal++;
    }
    for (f = 0; f < 20; f++) {
        ia = ICO_F[f][0];
        ib = ICO_F[f][1];
        ic = ICO_F[f][2];
        {
            u32 e[3][2];
            u32 *slot[3];
            u32 k, a, b, key;
            e[0][0] = ia;
            e[0][1] = ib;
            e[1][0] = ib;
            e[1][1] = ic;
            e[2][0] = ic;
            e[2][1] = ia;
            slot[0] = &mab;
            slot[1] = &mbc;
            slot[2] = &mca;
            for (k = 0; k < 3; k++) {
                a = e[k][0] < e[k][1] ? e[k][0] : e[k][1];
                b = e[k][0] < e[k][1] ? e[k][1] : e[k][0];
                key = a * 12u + b;
                if (!s_edge_mid[key]) {
                    if (nlocal >= 48)
                        return GPPR_CAPACITY;
                    s_local[nlocal][0] = (s_local[a][0] + s_local[b][0]) / 2;
                    s_local[nlocal][1] = (s_local[a][1] + s_local[b][1]) / 2;
                    s_local[nlocal][2] = (s_local[a][2] + s_local[b][2]) / 2;
                    s_edge_mid[key] = nlocal + 1u;
                    nlocal++;
                }
                *slot[k] = s_edge_mid[key] - 1u;
            }
        }
        if (nfaces + 4u > 80u)
            return GPPR_CAPACITY;
        s_faces[nfaces][0] = ia;
        s_faces[nfaces][1] = mab;
        s_faces[nfaces][2] = mca;
        nfaces++;
        s_faces[nfaces][0] = mab;
        s_faces[nfaces][1] = ib;
        s_faces[nfaces][2] = mbc;
        nfaces++;
        s_faces[nfaces][0] = mca;
        s_faces[nfaces][1] = mbc;
        s_faces[nfaces][2] = ic;
        nfaces++;
        s_faces[nfaces][0] = mab;
        s_faces[nfaces][1] = mbc;
        s_faces[nfaces][2] = mca;
        nfaces++;
    }

    h = geom_hash3(seed, cx, cy, cz);
    nx = (i32)((h & 255u) - 128);
    ny = (i32)(((h >> 8) & 255u) - 128);
    nz = (i32)(((h >> 16) & 255u) - 128);
    if (!nx && !ny && !nz)
        nx = 1;
    nl = (i32)geom_isqrt32((u32)(nx * nx + ny * ny + nz * nz));
    if (nl < 1)
        nl = 1;
    plane_n[0] = nx;
    plane_n[1] = ny;
    plane_n[2] = nz;
    gap = radius / 7;
    if (gap < 40)
        gap = 40;

    base = m->nverts;
    for (i = 0; i < nlocal; i++) {
        u32 len;
        px = s_local[i][0];
        py = s_local[i][1];
        pz = s_local[i][2];
        len = geom_isqrt32((u32)(px * px + py * py + pz * pz));
        if (len < 1)
            len = 1;
        px = px * radius / (i32)len;
        py = py * radius / (i32)len;
        pz = pz * radius / (i32)len;
        h = geom_hash3(seed ^ 0xF00Du, px, py, pz);
        disp = (i32)(h & 255u) - 128;
        px += disp * radius / 512;
        py += ((i32)((h >> 8) & 255u) - 128) * radius / 512;
        pz += ((i32)((h >> 16) & 255u) - 128) * radius / 512;
        if (py < -radius / 3)
            py = -radius / 3;
        sd = (px * plane_n[0] + py * plane_n[1] + pz * plane_n[2]) / nl;
        if (sd < 0) {
            px += plane_n[0] * gap / nl;
            py += plane_n[1] * gap / nl;
            pz += plane_n[2] * gap / nl;
        }
        rc = add_vert(m, cx + px, cy + py, cz + pz, (u32)(i * 2000u), (u32)((h >> 4) & 65535u), 0);
        if (rc != GPPR_OK)
            return rc;
    }
    for (f = 0; f < nfaces; f++) {
        i32 s0, s1, s2;
        u32 a = s_faces[f][0];
        u32 b = s_faces[f][1];
        u32 c = s_faces[f][2];
        s0 = (s_local[a][0] * plane_n[0] + s_local[a][1] * plane_n[1] + s_local[a][2] * plane_n[2]);
        s1 = (s_local[b][0] * plane_n[0] + s_local[b][1] * plane_n[1] + s_local[b][2] * plane_n[2]);
        s2 = (s_local[c][0] * plane_n[0] + s_local[c][1] * plane_n[1] + s_local[c][2] * plane_n[2]);
        if ((s0 < 0 && s1 < 0 && s2 < 0) || (s0 >= 0 && s1 >= 0 && s2 >= 0)) {
            rc = add_tri(m, base + a, base + b, base + c);
            if (rc != GPPR_OK)
                return rc;
        }
    }
    /* Fracture wall: a thin slab along the split so the crack is a real surface. */
    {
        i32 hw = radius / 2;
        u32 q0, q1, q2, q3;
        rc = add_vert(m, cx + (-plane_n[2]) * hw / nl, cy - hw / 2, cz + plane_n[0] * hw / nl, 0, 0, &q0);
        if (rc != GPPR_OK)
            return rc;
        rc = add_vert(m, cx + plane_n[2] * hw / nl, cy - hw / 2, cz - plane_n[0] * hw / nl, 65535u, 0, &q1);
        if (rc != GPPR_OK)
            return rc;
        rc = add_vert(m, cx + plane_n[2] * hw / nl, cy + hw / 2, cz - plane_n[0] * hw / nl, 65535u, 65535u, &q2);
        if (rc != GPPR_OK)
            return rc;
        rc = add_vert(m, cx + (-plane_n[2]) * hw / nl, cy + hw / 2, cz + plane_n[0] * hw / nl, 0, 65535u, &q3);
        if (rc != GPPR_OK)
            return rc;
        rc = add_quad(m, q0, q1, q2, q3);
        if (rc != GPPR_OK)
            return rc;
    }
    end_part(m, part);
    return GPPR_OK;
}

static int gen_rocks(GpprMesh *m, const GpprDesc *d)
{
    u32 i, gx, gz, h, n;
    i32 x, y, z, r;
    int rc;
    n = d->grid + 1u;
    for (i = 0; i < d->rock_count; i++) {
        h = geom_hash32(d->seed ^ (0xB0CCu + i * 17u));
        gx = 2u + (h % (d->grid > 4u ? d->grid - 4u : 1u));
        gz = 2u + ((h >> 8) % (d->grid > 4u ? d->grid - 4u : 1u));
        y = m->height[gz * n + gx];
        if (y < d->sea_mm + 50)
            continue;
        x = m->origin_mm + (i32)gx * m->cell_mm;
        z = m->origin_mm + (i32)gz * m->cell_mm;
        r = 400 + (i32)((h >> 16) & 700u);
        rc = gen_one_rock(m, d->seed + i * 91u, x, y + r / 3, z, r);
        if (rc != GPPR_OK)
            return rc;
    }
    return GPPR_OK;
}

static int add_box(GpprMesh *m, i32 x0, i32 y0, i32 z0, i32 x1, i32 y1, i32 z1)
{
    u32 v[8];
    u32 i;
    int rc;
    i32 xs[2], ys[2], zs[2];
    xs[0] = x0;
    xs[1] = x1;
    ys[0] = y0;
    ys[1] = y1;
    zs[0] = z0;
    zs[1] = z1;
    for (i = 0; i < 8; i++) {
        rc = add_vert(m, xs[i & 1u], ys[(i >> 1) & 1u], zs[(i >> 2) & 1u], (i & 1u) ? 65535u : 0,
                      (i & 2u) ? 65535u : 0, &v[i]);
        if (rc != GPPR_OK)
            return rc;
    }
    rc = add_quad(m, v[0], v[1], v[3], v[2]);
    if (rc != GPPR_OK)
        return rc;
    rc = add_quad(m, v[4], v[6], v[7], v[5]);
    if (rc != GPPR_OK)
        return rc;
    rc = add_quad(m, v[0], v[4], v[5], v[1]);
    if (rc != GPPR_OK)
        return rc;
    rc = add_quad(m, v[2], v[3], v[7], v[6]);
    if (rc != GPPR_OK)
        return rc;
    rc = add_quad(m, v[0], v[2], v[6], v[4]);
    if (rc != GPPR_OK)
        return rc;
    return add_quad(m, v[1], v[5], v[7], v[3]);
}

static int add_column(GpprMesh *m, i32 cx, i32 y0, i32 cz, i32 radius, i32 height, u32 sides)
{
    u32 i, b0, t0, idx;
    i32 x, z, y1;
    int rc;
    static const i32 COS8[8] = {1000, 707, 0, -707, -1000, -707, 0, 707};
    static const i32 SIN8[8] = {0, 707, 1000, 707, 0, -707, -1000, -707};
    if (sides != 8)
        sides = 8;
    if (radius < 80)
        radius = 80;
    if (height < 200)
        height = 200;
    y1 = y0 + height;
    b0 = m->nverts;
    for (i = 0; i < sides; i++) {
        x = cx + COS8[i] * radius / 1000;
        z = cz + SIN8[i] * radius / 1000;
        rc = add_vert(m, x, y0, z, i * 65535u / sides, 0, 0);
        if (rc != GPPR_OK)
            return rc;
    }
    t0 = m->nverts;
    for (i = 0; i < sides; i++) {
        x = cx + COS8[i] * radius / 1000;
        z = cz + SIN8[i] * radius / 1000;
        rc = add_vert(m, x, y1, z, i * 65535u / sides, 65535u, 0);
        if (rc != GPPR_OK)
            return rc;
    }
    for (i = 0; i < sides; i++) {
        u32 n = (i + 1u) % sides;
        rc = add_quad(m, b0 + i, b0 + n, t0 + n, t0 + i);
        if (rc != GPPR_OK)
            return rc;
    }
    rc = add_vert(m, cx, y1, cz, 32767u, 32767u, &idx);
    if (rc != GPPR_OK)
        return rc;
    for (i = 0; i < sides; i++) {
        u32 n = (i + 1u) % sides;
        rc = add_tri(m, idx, t0 + i, t0 + n);
        if (rc != GPPR_OK)
            return rc;
    }
    rc = add_vert(m, cx, y0, cz, 32767u, 32767u, &idx);
    if (rc != GPPR_OK)
        return rc;
    for (i = 0; i < sides; i++) {
        u32 n = (i + 1u) % sides;
        rc = add_tri(m, idx, b0 + n, b0 + i);
        if (rc != GPPR_OK)
            return rc;
    }
    return GPPR_OK;
}

static int gen_one_ruin(GpprMesh *m, u32 seed, i32 cx, i32 gy, i32 cz)
{
    u32 part, h, i, ncol;
    i32 ox, oz, wall_h, span_y, broken;
    int rc;
    h = geom_hash32(seed);
    rc = begin_part(m, GPPR_KIND_RUIN, &part);
    if (rc != GPPR_OK)
        return rc;
    ncol = 3u + (h & 1u);
    for (i = 0; i < ncol; i++) {
        i32 col_h = 1800 + (i32)((geom_hash32(seed + i * 13u) & 900u));
        ox = cx + (i32)i * 1400 - 1400;
        oz = cz - 800;
        if ((geom_hash32(seed + 50u + i) & 3u) == 0u)
            col_h = col_h / 2;
        rc = add_column(m, ox, gy, oz, 180, col_h, 8);
        if (rc != GPPR_OK)
            return rc;
    }
    wall_h = 1600 + (i32)(h & 400u);
    rc = add_box(m, cx - 2200, gy, cz + 400, cx - 200, gy + wall_h, cz + 700);
    if (rc != GPPR_OK)
        return rc;
    broken = (i32)((h >> 8) & 500u);
    rc = add_box(m, cx + 200, gy, cz + 400, cx + 2200, gy + wall_h - broken, cz + 700);
    if (rc != GPPR_OK)
        return rc;
    span_y = gy + wall_h - 200;
    rc = add_box(m, cx - 2000, span_y, cz - 900, cx - 400, span_y + 220, cz - 700);
    if (rc != GPPR_OK)
        return rc;
    rc = add_box(m, cx + 500, span_y - 80, cz - 900, cx + 1900, span_y + 140, cz - 700);
    if (rc != GPPR_OK)
        return rc;
    end_part(m, part);
    return GPPR_OK;
}

static int gen_ruins(GpprMesh *m, const GpprDesc *d)
{
    u32 i, gx, gz, n, h;
    i32 x, y, z;
    int rc;
    n = d->grid + 1u;
    for (i = 0; i < d->ruin_count; i++) {
        h = geom_hash32(d->seed ^ (0xB17Eu + i * 29u));
        gx = d->grid / 2u + (h % 5u);
        gz = d->grid / 2u + ((h >> 5) % 5u);
        if (gx >= d->grid)
            gx = d->grid - 1u;
        if (gz >= d->grid)
            gz = d->grid - 1u;
        y = m->height[gz * n + gx];
        if (y < d->sea_mm + 50)
            y = d->sea_mm + 200;
        x = m->origin_mm + (i32)gx * m->cell_mm;
        z = m->origin_mm + (i32)gz * m->cell_mm;
        rc = gen_one_ruin(m, d->seed + i * 101u, x, y, z);
        if (rc != GPPR_OK)
            return rc;
    }
    return GPPR_OK;
}

static int gen_veg_mesh(GpprMesh *m)
{
    u32 part;
    int rc;
    rc = begin_part(m, GPPR_KIND_VEG, &part);
    if (rc != GPPR_OK)
        return rc;
    rc = add_box(m, -80, 0, -80, 80, 900, 80);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, 0, 1600, 0, 32767u, 65535u, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, 420, 980, 0, 65535u, 32767u, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, 0, 980, 420, 32767u, 32767u, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, -420, 980, 0, 0, 32767u, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, 0, 980, -420, 32767u, 0, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, 0, 700, 0, 32767u, 32767u, 0);
    if (rc != GPPR_OK)
        return rc;
    {
        u32 tip = m->nverts - 6u;
        u32 e0 = tip + 1u;
        u32 e1 = tip + 2u;
        u32 e2 = tip + 3u;
        u32 e3 = tip + 4u;
        u32 bot = tip + 5u;
        rc = add_tri(m, tip, e0, e1);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, tip, e1, e2);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, tip, e2, e3);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, tip, e3, e0);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, bot, e1, e0);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, bot, e2, e1);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, bot, e3, e2);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, bot, e0, e3);
        if (rc != GPPR_OK)
            return rc;
    }
    /* Shrub canopy, still in the shared vegetation part. */
    rc = add_vert(m, 0, 420, 0, 32767u, 65535u, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, 260, 160, 0, 65535u, 32767u, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, 0, 160, 260, 32767u, 32767u, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, -260, 160, 0, 0, 32767u, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, 0, 160, -260, 32767u, 0, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = add_vert(m, 0, 40, 0, 32767u, 32767u, 0);
    if (rc != GPPR_OK)
        return rc;
    {
        u32 tip = m->nverts - 6u;
        u32 e0 = tip + 1u;
        u32 e1 = tip + 2u;
        u32 e2 = tip + 3u;
        u32 e3 = tip + 4u;
        u32 bot = tip + 5u;
        rc = add_tri(m, tip, e0, e1);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, tip, e1, e2);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, tip, e2, e3);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, tip, e3, e0);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, bot, e1, e0);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, bot, e2, e1);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, bot, e3, e2);
        if (rc != GPPR_OK)
            return rc;
        rc = add_tri(m, bot, e0, e3);
        if (rc != GPPR_OK)
            return rc;
    }
    end_part(m, part);
    return GPPR_OK;
}

static int gen_veg_instances(GpprMesh *m, const GpprDesc *d, u32 veg_part)
{
    u32 i, h, gx, gz, n;
    i32 y;
    if (d->veg_count > m->cap_inst)
        return GPPR_CAPACITY;
    n = d->grid + 1u;
    for (i = 0; i < d->veg_count; i++) {
        GpprInst *in;
        if (m->ninst >= m->cap_inst)
            return GPPR_CAPACITY;
        h = geom_hash32(d->seed ^ (0x7EEDu + i * 19u));
        gx = 1u + (h % (d->grid > 2u ? d->grid - 2u : 1u));
        gz = 1u + ((h >> 7) % (d->grid > 2u ? d->grid - 2u : 1u));
        y = m->height[gz * n + gx];
        if (y < d->sea_mm + 120)
            continue;
        in = &m->inst[m->ninst];
        in->x = m->origin_mm + (i32)gx * m->cell_mm + (i32)((h >> 16) & 255u) - 128;
        in->y = y;
        in->z = m->origin_mm + (i32)gz * m->cell_mm + (i32)((h >> 24) & 255u) - 128;
        in->yaw_deg = (i32)(h % 360u);
        in->kind = (h & 1u) ? GPPR_VEG_TREE : GPPR_VEG_SHRUB;
        in->part = veg_part;
        m->ninst++;
    }
    return GPPR_OK;
}

static void compute_normals(GpprMesh *m)
{
    u32 t, i;
    if (!mesh_ready(m))
        return;
    for (i = 0; i < m->nverts; i++) {
        m->vert[i].nx = 0;
        m->vert[i].ny = 0;
        m->vert[i].nz = 0;
    }
    for (t = 0; t < m->ntris; t++) {
        GpprVert *a = &m->vert[m->tri[t].i0];
        GpprVert *b = &m->vert[m->tri[t].i1];
        GpprVert *c = &m->vert[m->tri[t].i2];
        i64 e1x = (i64)b->x - a->x, e1y = (i64)b->y - a->y, e1z = (i64)b->z - a->z;
        i64 e2x = (i64)c->x - a->x, e2y = (i64)c->y - a->y, e2z = (i64)c->z - a->z;
        i64 cnx = e1y * e2z - e1z * e2y;
        i64 cny = e1z * e2x - e1x * e2z;
        i64 cnz = e1x * e2y - e1y * e2x;
        i32 nx = (i32)(cnx / 64);
        i32 ny = (i32)(cny / 64);
        i32 nz = (i32)(cnz / 64);
        a->nx += nx;
        a->ny += ny;
        a->nz += nz;
        b->nx += nx;
        b->ny += ny;
        b->nz += nz;
        c->nx += nx;
        c->ny += ny;
        c->nz += nz;
    }
    for (i = 0; i < m->nverts; i++) {
        i32 nx = m->vert[i].nx;
        i32 ny = m->vert[i].ny;
        i32 nz = m->vert[i].nz;
        u32 ax = (u32)geom_abs(nx);
        u32 ay = (u32)geom_abs(ny);
        u32 az = (u32)geom_abs(nz);
        u32 len;
        if (ax > 40000u || ay > 40000u || az > 40000u) {
            nx /= 8;
            ny /= 8;
            nz /= 8;
        }
        len = geom_isqrt32((u32)(nx * nx + ny * ny + nz * nz));
        if (len < 1u) {
            m->vert[i].nx = 0;
            m->vert[i].ny = 32767;
            m->vert[i].nz = 0;
        } else {
            m->vert[i].nx = nx * 32767 / (i32)len;
            m->vert[i].ny = ny * 32767 / (i32)len;
            m->vert[i].nz = nz * 32767 / (i32)len;
        }
    }
}

static void hash_u32(GpprSha *s, u32 v)
{
    u8 b[4];
    b[0] = (u8)v;
    b[1] = (u8)(v >> 8);
    b[2] = (u8)(v >> 16);
    b[3] = (u8)(v >> 24);
    sha_add(s, b, 4);
}

static void hash_i32(GpprSha *s, i32 v)
{
    hash_u32(s, (u32)v);
}

static int mesh_rehash(GpprMesh *m)
{
    GpprSha s;
    u32 i;
    if (!mesh_ready(m))
        return GPPR_INVALID;
    sha_init(&s);
    hash_u32(&s, m->seed);
    hash_u32(&s, m->grid);
    hash_u32(&s, m->nverts);
    hash_u32(&s, m->ntris);
    hash_u32(&s, m->nparts);
    hash_u32(&s, m->ninst);
    for (i = 0; i < m->nverts; i++) {
        hash_i32(&s, m->vert[i].x);
        hash_i32(&s, m->vert[i].y);
        hash_i32(&s, m->vert[i].z);
        hash_u32(&s, m->vert[i].u);
        hash_u32(&s, m->vert[i].v);
    }
    for (i = 0; i < m->ntris; i++) {
        hash_u32(&s, m->tri[i].i0);
        hash_u32(&s, m->tri[i].i1);
        hash_u32(&s, m->tri[i].i2);
    }
    for (i = 0; i < m->nparts; i++) {
        hash_u32(&s, m->part[i].kind);
        hash_u32(&s, m->part[i].vert0);
        hash_u32(&s, m->part[i].nverts);
        hash_u32(&s, m->part[i].tri0);
        hash_u32(&s, m->part[i].ntris);
    }
    for (i = 0; i < m->ninst; i++) {
        hash_i32(&s, m->inst[i].x);
        hash_i32(&s, m->inst[i].y);
        hash_i32(&s, m->inst[i].z);
        hash_i32(&s, m->inst[i].yaw_deg);
        hash_u32(&s, m->inst[i].kind);
        hash_u32(&s, m->inst[i].part);
    }
    sha_end(&s, m->sha256);
    return GPPR_OK;
}

static int desc_ok(const GpprDesc *d)
{
    if (!d)
        return 0;
    if (d->grid < GPPR_GRID_MIN || d->grid > GPPR_GRID_MAX)
        return 0;
    if (d->extent_mm < 4000u || d->extent_mm > 200000u)
        return 0;
    if (d->rock_count > GPPR_MAX_ROCKS)
        return 0;
    if (d->ruin_count > GPPR_MAX_RUINS)
        return 0;
    if (d->veg_count > GPPR_MAX_INST)
        return 0;
    if (d->biome < GPPR_BIOME_COAST || d->biome > GPPR_BIOME_RUIN)
        return 0;
    return 1;
}

int gv3_gppr_geom_default_desc(u32 seed, GpprDesc *out)
{
    u32 h;
    if (!out)
        return GPPR_INVALID;
    geom_zero(out, sizeof *out);
    h = geom_hash32(seed ^ 0x6D9E21u);
    out->seed = seed;
    out->biome = GPPR_BIOME_COAST + (h % 3u);
    out->grid = GPPR_GRID_DEFAULT;
    out->extent_mm = 48000;
    out->sea_mm = 0;
    out->rock_count = 6u + (h % 5u);
    out->ruin_count = 1u + ((h >> 4) % 3u);
    out->veg_count = 16u + ((h >> 8) % 12u);
    out->cliff_mm = 700u + ((h >> 12) % 500u);
    return GPPR_OK;
}

int gv3_gppr_geom_create(GpprMesh *m, u32 max_verts, u32 max_tris, u32 max_parts, u32 max_inst)
{
    u32 hv, bytes;
    if (!m)
        return GPPR_INVALID;
    geom_zero(m, sizeof *m);
    if (!max_verts)
        max_verts = GPPR_MAX_VERTS;
    if (!max_tris)
        max_tris = GPPR_MAX_TRIS;
    if (!max_parts)
        max_parts = GPPR_MAX_PARTS;
    if (!max_inst)
        max_inst = GPPR_MAX_INST;
    if (max_verts > GPPR_MAX_VERTS || max_tris > GPPR_MAX_TRIS || max_parts > GPPR_MAX_PARTS ||
        max_inst > GPPR_MAX_INST)
        return GPPR_CAPACITY;
    m->cap_verts = max_verts;
    m->cap_tris = max_tris;
    m->cap_parts = max_parts;
    m->cap_inst = max_inst;
    if (!geom_mul_ok(max_verts, (u32)sizeof(GpprVert), &bytes))
        return GPPR_CAPACITY;
    m->vert = (GpprVert *)VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m->vert)
        return GPPR_OOM;
    if (!geom_mul_ok(max_tris, (u32)sizeof(GpprTri), &bytes)) {
        gv3_gppr_geom_destroy(m);
        return GPPR_CAPACITY;
    }
    m->tri = (GpprTri *)VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m->tri) {
        gv3_gppr_geom_destroy(m);
        return GPPR_OOM;
    }
    if (!geom_mul_ok(max_parts, (u32)sizeof(GpprPart), &bytes)) {
        gv3_gppr_geom_destroy(m);
        return GPPR_CAPACITY;
    }
    m->part = (GpprPart *)VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m->part) {
        gv3_gppr_geom_destroy(m);
        return GPPR_OOM;
    }
    if (!geom_mul_ok(max_inst, (u32)sizeof(GpprInst), &bytes)) {
        gv3_gppr_geom_destroy(m);
        return GPPR_CAPACITY;
    }
    m->inst = (GpprInst *)VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m->inst) {
        gv3_gppr_geom_destroy(m);
        return GPPR_OOM;
    }
    hv = (GPPR_GRID_MAX + 1u) * (GPPR_GRID_MAX + 1u);
    if (!geom_mul_ok(hv, (u32)sizeof(i32), &bytes)) {
        gv3_gppr_geom_destroy(m);
        return GPPR_CAPACITY;
    }
    m->height = (i32 *)VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m->height) {
        gv3_gppr_geom_destroy(m);
        return GPPR_OOM;
    }
    m->owned = 1;
    return GPPR_OK;
}

void gv3_gppr_geom_destroy(GpprMesh *m)
{
    if (!m)
        return;
    if (m->vert)
        VirtualFree(m->vert, 0, MEM_RELEASE);
    if (m->tri)
        VirtualFree(m->tri, 0, MEM_RELEASE);
    if (m->part)
        VirtualFree(m->part, 0, MEM_RELEASE);
    if (m->inst)
        VirtualFree(m->inst, 0, MEM_RELEASE);
    if (m->height)
        VirtualFree(m->height, 0, MEM_RELEASE);
    geom_zero(m, sizeof *m);
}

int gv3_gppr_geom_generate(GpprMesh *m, const GpprDesc *d)
{
    u32 veg_part = 0;
    int rc;
    if (!mesh_ready(m) || !desc_ok(d))
        return GPPR_INVALID;
    mesh_clear_geom(m);
    m->seed = d->seed;
    rc = gen_terrain(m, d);
    if (rc != GPPR_OK) {
        mesh_clear_geom(m);
        return rc;
    }
    rc = gen_rocks(m, d);
    if (rc != GPPR_OK) {
        mesh_clear_geom(m);
        return rc;
    }
    rc = gen_ruins(m, d);
    if (rc != GPPR_OK) {
        mesh_clear_geom(m);
        return rc;
    }
    rc = gen_veg_mesh(m);
    if (rc != GPPR_OK) {
        mesh_clear_geom(m);
        return rc;
    }
    veg_part = m->nparts - 1u;
    rc = gen_veg_instances(m, d, veg_part);
    if (rc != GPPR_OK) {
        mesh_clear_geom(m);
        return rc;
    }
    compute_normals(m);
    return mesh_rehash(m);
}

int gv3_gppr_geom_counts(const GpprMesh *m, u32 *nverts, u32 *ntris, u32 *nparts, u32 *ninst)
{
    if (!mesh_ready(m))
        return GPPR_INVALID;
    if (nverts)
        *nverts = m->nverts;
    if (ntris)
        *ntris = m->ntris;
    if (nparts)
        *nparts = m->nparts;
    if (ninst)
        *ninst = m->ninst;
    return GPPR_OK;
}

int gv3_gppr_geom_vert(const GpprMesh *m, u32 i, GpprVert *out)
{
    if (!mesh_ready(m) || !out || i >= m->nverts)
        return GPPR_INVALID;
    *out = m->vert[i];
    return GPPR_OK;
}

int gv3_gppr_geom_tri(const GpprMesh *m, u32 i, GpprTri *out)
{
    if (!mesh_ready(m) || !out || i >= m->ntris)
        return GPPR_INVALID;
    *out = m->tri[i];
    return GPPR_OK;
}

int gv3_gppr_geom_part(const GpprMesh *m, u32 i, GpprPart *out)
{
    if (!mesh_ready(m) || !out || i >= m->nparts)
        return GPPR_INVALID;
    *out = m->part[i];
    return GPPR_OK;
}

int gv3_gppr_geom_inst(const GpprMesh *m, u32 i, GpprInst *out)
{
    if (!mesh_ready(m) || !out || i >= m->ninst)
        return GPPR_INVALID;
    *out = m->inst[i];
    return GPPR_OK;
}

int gv3_gppr_geom_sample_height(const GpprMesh *m, i32 x_mm, i32 z_mm, i32 *y_mm)
{
    i32 lx, lz, gx, gz, fx, fz, n;
    i32 y00, y10, y01, y11, ya, yb;
    if (!mesh_ready(m) || !y_mm || !m->height || !m->grid || m->cell_mm < 1)
        return GPPR_INVALID;
    n = (i32)m->grid + 1;
    lx = x_mm - m->origin_mm;
    lz = z_mm - m->origin_mm;
    gx = geom_floor_div(lx, m->cell_mm);
    gz = geom_floor_div(lz, m->cell_mm);
    if (gx < 0)
        gx = 0;
    if (gz < 0)
        gz = 0;
    if (gx >= (i32)m->grid)
        gx = (i32)m->grid - 1;
    if (gz >= (i32)m->grid)
        gz = (i32)m->grid - 1;
    fx = lx - gx * m->cell_mm;
    fz = lz - gz * m->cell_mm;
    fx = geom_clamp(fx, 0, m->cell_mm);
    fz = geom_clamp(fz, 0, m->cell_mm);
    y00 = m->height[gz * n + gx];
    y10 = m->height[gz * n + gx + 1];
    y01 = m->height[(gz + 1) * n + gx];
    y11 = m->height[(gz + 1) * n + gx + 1];
    ya = y00 + (y10 - y00) * fx / m->cell_mm;
    yb = y01 + (y11 - y01) * fx / m->cell_mm;
    *y_mm = ya + (yb - ya) * fz / m->cell_mm;
    return GPPR_OK;
}

int gv3_gppr_geom_hash(const GpprMesh *m, u8 sha256[32])
{
    if (!mesh_ready(m) || !sha256)
        return GPPR_INVALID;
    geom_copy(sha256, m->sha256, 32);
    return GPPR_OK;
}

int gv3_gppr_geom_hash_hex(const GpprMesh *m, char *out, u32 cap)
{
    static const char HEX[] = "0123456789ABCDEF";
    u32 i;
    if (!mesh_ready(m) || !out || cap < 65)
        return GPPR_INVALID;
    for (i = 0; i < 32; i++) {
        out[i * 2] = HEX[(m->sha256[i] >> 4) & 15u];
        out[i * 2 + 1] = HEX[m->sha256[i] & 15u];
    }
    out[64] = 0;
    return GPPR_OK;
}

static int obj_putc(char *out, u32 cap, u32 *n, char c)
{
    if (!out || !n || *n + 1u >= cap)
        return 0;
    out[*n] = c;
    (*n)++;
    out[*n] = 0;
    return 1;
}

static int obj_puts(char *out, u32 cap, u32 *n, const char *s)
{
    if (!s)
        return 0;
    while (*s) {
        if (!obj_putc(out, cap, n, *s++))
            return 0;
    }
    return 1;
}

static int obj_putu(char *out, u32 cap, u32 *n, u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    do {
        t[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v && i);
    return obj_puts(out, cap, n, t + i);
}

static int obj_puti(char *out, u32 cap, u32 *n, i32 v)
{
    if (v < 0) {
        if (!obj_putc(out, cap, n, '-'))
            return 0;
        return obj_putu(out, cap, n, (u32)(-v));
    }
    return obj_putu(out, cap, n, (u32)v);
}

static int obj_put_mm(char *out, u32 cap, u32 *n, i32 mm)
{
    u32 whole, frac;
    if (mm < 0) {
        if (!obj_putc(out, cap, n, '-'))
            return 0;
        mm = -mm;
    }
    whole = (u32)mm / 1000u;
    frac = (u32)mm % 1000u;
    if (!obj_putu(out, cap, n, whole))
        return 0;
    if (!obj_putc(out, cap, n, '.'))
        return 0;
    if (frac < 100u && !obj_putc(out, cap, n, '0'))
        return 0;
    if (frac < 10u && !obj_putc(out, cap, n, '0'))
        return 0;
    return obj_putu(out, cap, n, frac);
}

static const char *kind_name(u32 kind)
{
    if (kind == GPPR_KIND_TERRAIN)
        return "terrain";
    if (kind == GPPR_KIND_CLIFF)
        return "cliff";
    if (kind == GPPR_KIND_ROCK)
        return "rock";
    if (kind == GPPR_KIND_RUIN)
        return "ruin";
    if (kind == GPPR_KIND_VEG)
        return "veg";
    return "part";
}

int gv3_gppr_geom_obj(const GpprMesh *m, char *out, u32 cap, u32 *written)
{
    u32 n = 0, i, p, t, base;
    if (!mesh_ready(m) || !out || cap < 64)
        return GPPR_INVALID;
    out[0] = 0;
    if (!obj_puts(out, cap, &n, "# GPPR procedural geometry debug OBJ\n"))
        return GPPR_CAPACITY;
    if (!obj_puts(out, cap, &n, "# seed=") || !obj_putu(out, cap, &n, m->seed) || !obj_putc(out, cap, &n, '\n'))
        return GPPR_CAPACITY;
    if (!obj_puts(out, cap, &n, "# verts=") || !obj_putu(out, cap, &n, m->nverts) ||
        !obj_puts(out, cap, &n, " tris=") || !obj_putu(out, cap, &n, m->ntris) || !obj_putc(out, cap, &n, '\n'))
        return GPPR_CAPACITY;
    for (p = 0; p < m->nparts; p++) {
        const GpprPart *pt = &m->part[p];
        if (!obj_puts(out, cap, &n, "o ") || !obj_puts(out, cap, &n, kind_name(pt->kind)) ||
            !obj_putc(out, cap, &n, '_') || !obj_putu(out, cap, &n, p) || !obj_putc(out, cap, &n, '\n'))
            return GPPR_CAPACITY;
        for (i = 0; i < pt->nverts; i++) {
            const GpprVert *v = &m->vert[pt->vert0 + i];
            if (!obj_puts(out, cap, &n, "v ") || !obj_put_mm(out, cap, &n, v->x) || !obj_putc(out, cap, &n, ' ') ||
                !obj_put_mm(out, cap, &n, v->y) || !obj_putc(out, cap, &n, ' ') || !obj_put_mm(out, cap, &n, v->z) ||
                !obj_putc(out, cap, &n, '\n'))
                return GPPR_CAPACITY;
        }
        for (i = 0; i < pt->nverts; i++) {
            const GpprVert *v = &m->vert[pt->vert0 + i];
            if (!obj_puts(out, cap, &n, "vn ") || !obj_puti(out, cap, &n, v->nx) || !obj_putc(out, cap, &n, ' ') ||
                !obj_puti(out, cap, &n, v->ny) || !obj_putc(out, cap, &n, ' ') || !obj_puti(out, cap, &n, v->nz) ||
                !obj_putc(out, cap, &n, '\n'))
                return GPPR_CAPACITY;
        }
        for (t = 0; t < pt->ntris; t++) {
            const GpprTri *tr = &m->tri[pt->tri0 + t];
            base = pt->vert0;
            if (!obj_puts(out, cap, &n, "f ") || !obj_putu(out, cap, &n, tr->i0 - base + 1u + pt->vert0) ||
                !obj_puts(out, cap, &n, "//") || !obj_putu(out, cap, &n, tr->i0 - base + 1u + pt->vert0) ||
                !obj_putc(out, cap, &n, ' ') || !obj_putu(out, cap, &n, tr->i1 - base + 1u + pt->vert0) ||
                !obj_puts(out, cap, &n, "//") || !obj_putu(out, cap, &n, tr->i1 - base + 1u + pt->vert0) ||
                !obj_putc(out, cap, &n, ' ') || !obj_putu(out, cap, &n, tr->i2 - base + 1u + pt->vert0) ||
                !obj_puts(out, cap, &n, "//") || !obj_putu(out, cap, &n, tr->i2 - base + 1u + pt->vert0) ||
                !obj_putc(out, cap, &n, '\n'))
                return GPPR_CAPACITY;
        }
    }
    if (!obj_puts(out, cap, &n, "# instances=") || !obj_putu(out, cap, &n, m->ninst) || !obj_putc(out, cap, &n, '\n'))
        return GPPR_CAPACITY;
    for (i = 0; i < m->ninst; i++) {
        if (!obj_puts(out, cap, &n, "# inst ") || !obj_putu(out, cap, &n, i) || !obj_puts(out, cap, &n, " kind=") ||
            !obj_putu(out, cap, &n, m->inst[i].kind) || !obj_puts(out, cap, &n, " xyz=") ||
            !obj_put_mm(out, cap, &n, m->inst[i].x) || !obj_putc(out, cap, &n, ',') ||
            !obj_put_mm(out, cap, &n, m->inst[i].y) || !obj_putc(out, cap, &n, ',') ||
            !obj_put_mm(out, cap, &n, m->inst[i].z) || !obj_putc(out, cap, &n, '\n'))
            return GPPR_CAPACITY;
    }
    if (written)
        *written = n;
    return GPPR_OK;
}

int gv3_gppr_geom_photoreal_claimed(void)
{
    return 0;
}

int gv3_gppr_geom_unrestricted_3d_claimed(void)
{
    return 0;
}
