/* CPU software photoreal-oriented GPPR renderer. Kernel32 only, no CRT.
   Lighting and shade reuse gv3_light. Geometry, water, fog, and modes
   are implemented here against a local bounded test scene.
*/
#include "gv3_gppr_render.h"
#include "gv3_gppr_geom_call.h"
#include "gv3_gppr_mat.h"

typedef int i32;

enum {
    HIT_NONE = 0,
    HIT_LAND = 1,
    HIT_WATER = 2,
    HIT_COL = 3,
    HIT_SKY = 4
};

typedef struct {
    u32 kind;
    u32 col;
    i64 t;
    i64 px;
    i64 py;
    i64 pz;
    i64 nx;
    i64 ny;
    i64 nz;
    u32 dist;
} Hit;

static void r_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static i64 iabs64(i64 v)
{
    return v < 0 ? -v : v;
}

static u32 umin32(u32 a, u32 b)
{
    return a < b ? a : b;
}

static u32 clamp8(i64 v)
{
    if (v < 0)
        return 0;
    if (v > 255)
        return 255;
    return (u32)v;
}

static u32 mix8(u32 a, u32 b, u32 t)
{
    if (t > 255u)
        t = 255u;
    return (a * (255u - t) + b * t) / 255u;
}

static int mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static int coord_ok(i64 v)
{
    return iabs64(v) <= (i64)GPPR_COORD_LIM;
}

static int fb_ok(const GpprFb *b)
{
    u32 pixels, bytes;
    if (!b || !b->px || !b->w || !b->h)
        return 0;
    if (b->w > GPPR_MAX_DIM || b->h > GPPR_MAX_DIM)
        return 0;
    if (b->bpp != GPPR_BPP_RGB)
        return 0;
    if (!mul_ok(b->w, b->h, &pixels) || pixels > GPPR_MAX_PIXELS)
        return 0;
    if (!mul_ok(pixels, b->bpp, &bytes) || bytes != b->bytes)
        return 0;
    return 1;
}

static int cam_ok(const GpprCam *cam)
{
    if (!cam)
        return 0;
    if (!coord_ok(cam->ox) || !coord_ok(cam->oy) || !coord_ok(cam->oz))
        return 0;
    if (cam->focal < 1 || cam->focal > 4096)
        return 0;
    if (iabs64(cam->cx) > (i64)GPPR_COORD_LIM || iabs64(cam->cy) > (i64)GPPR_COORD_LIM)
        return 0;
    return 1;
}

int gv3_gppr_mode_supported(u32 mode)
{
    return mode == GPPR_MODE_PREDICTIVE || mode == GPPR_MODE_REALTIME;
}

int gv3_gppr_fx_supported(u32 fx)
{
    return (fx & ~(u32)GPPR_FX_DEFAULT) == 0;
}

int gv3_gppr_fb_create(GpprFb *b, u32 w, u32 h)
{
    u32 pixels, bytes;
    void *px;
    if (!b)
        return GPPR_INVALID;
    r_zero(b, sizeof *b);
    if (!w || !h)
        return GPPR_INVALID;
    if (w > GPPR_MAX_DIM || h > GPPR_MAX_DIM)
        return GPPR_CAPACITY;
    if (!mul_ok(w, h, &pixels) || pixels > GPPR_MAX_PIXELS)
        return GPPR_CAPACITY;
    if (!mul_ok(pixels, GPPR_BPP_RGB, &bytes) || !bytes)
        return GPPR_CAPACITY;
    px = VirtualAlloc(0, (SIZE_T)bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GPPR_OOM;
    b->w = w;
    b->h = h;
    b->bpp = GPPR_BPP_RGB;
    b->bytes = bytes;
    b->px = (u8 *)px;
    b->owned = 1;
    r_zero(b->px, bytes);
    return GPPR_OK;
}

void gv3_gppr_fb_destroy(GpprFb *b)
{
    if (!b)
        return;
    if (b->owned && b->px)
        VirtualFree(b->px, 0, MEM_RELEASE);
    r_zero(b, sizeof *b);
}

int gv3_gppr_fb_pixel(const GpprFb *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 i;
    if (!r || !g || !bl || !fb_ok(b) || x >= b->w || y >= b->h)
        return GPPR_INVALID;
    i = (y * b->w + x) * 3u;
    *r = b->px[i];
    *g = b->px[i + 1u];
    *bl = b->px[i + 2u];
    return GPPR_OK;
}

int gv3_gppr_default_cam(GpprCam *cam, u32 w, u32 h)
{
    if (!cam || !w || !h || w > GPPR_MAX_DIM || h > GPPR_MAX_DIM)
        return GPPR_INVALID;
    cam->ox = 248;
    cam->oy = 78;
    cam->oz = -28;
    cam->focal = 168;
    cam->cx = (i64)(w / 2u);
    cam->cy = (i64)((h * 40u) / 100u);
    return GPPR_OK;
}

static u32 hash3(u32 seed, u32 x, u32 z)
{
    u32 h = seed * 747796405u + x * 2891336453u + z * 2246822519u + 1u;
    h ^= h >> 16;
    h *= 2246822519u;
    h ^= h >> 13;
    h *= 3266489917u;
    h ^= h >> 16;
    return h;
}

static u32 fade(u32 t, u32 den)
{
    u32 t2;
    if (!den)
        return 0;
    if (t > den)
        t = den;
    t2 = (t * t) / den;
    return (t2 * (3u * den - 2u * t)) / den;
}

static u32 noise2(u32 seed, i64 x, i64 z, u32 cell)
{
    i64 x0, z0, x1, z1;
    u32 fx, fz, sx, sz, n00, n10, n01, n11, a, b;
    if (cell < 1u)
        cell = 1u;
    x0 = x / (i64)cell;
    z0 = z / (i64)cell;
    if (x < 0 && (x % (i64)cell))
        x0 -= 1;
    if (z < 0 && (z % (i64)cell))
        z0 -= 1;
    x1 = x0 + 1;
    z1 = z0 + 1;
    fx = (u32)(x - x0 * (i64)cell);
    fz = (u32)(z - z0 * (i64)cell);
    sx = fade(fx, cell);
    sz = fade(fz, cell);
    n00 = hash3(seed, (u32)x0, (u32)z0) & 255u;
    n10 = hash3(seed, (u32)x1, (u32)z0) & 255u;
    n01 = hash3(seed, (u32)x0, (u32)z1) & 255u;
    n11 = hash3(seed, (u32)x1, (u32)z1) & 255u;
    a = (n00 * (cell - sx) + n10 * sx) / cell;
    b = (n01 * (cell - sx) + n11 * sx) / cell;
    return (a * (cell - sz) + b * sz) / cell;
}

static i64 terrain_h(const GpprWorld *w, i64 x, i64 z);

enum {
    GPPR_GEOM_KIND_ROCK = 3,
    GPPR_GEOM_KIND_RUIN = 4,
    GPPR_MAP_DIM = 64
};

static Gv3GpprMatMaps g_stone;
static Gv3GpprMatMaps g_moss;
static Gv3GpprMatMaps g_sand;
static Gv3GpprMatMaps g_wet;
static Gv3GpprMatMaps g_water;
static u32 g_mat_seed;
static u32 g_mat_bound;
static u32 g_mesh_bound;
static i32 g_origin_mm;
static i32 g_extent_mm;
static i32 g_sea_mm;
static i32 g_ymin_mm;
static i32 g_ymax_mm;

static i64 hf_maxx(void)
{
    return ((i64)GPPR_HF_N - 1) * (i64)GPPR_HF_CELL;
}

static i32 map_rx_to_mm(i64 rx)
{
    i64 maxx = hf_maxx();
    if (maxx < 1)
        maxx = 1;
    if (rx < 0)
        rx = 0;
    if (rx > maxx)
        rx = maxx;
    return g_origin_mm + (i32)((rx * (i64)g_extent_mm) / maxx);
}

static i64 map_mm_to_rx(i32 mm)
{
    i64 maxx = hf_maxx();
    i64 span;
    if (g_extent_mm < 1)
        return 0;
    span = (i64)mm - (i64)g_origin_mm;
    if (span < 0)
        span = 0;
    if (span > (i64)g_extent_mm)
        span = (i64)g_extent_mm;
    return (span * maxx) / (i64)g_extent_mm;
}

static u32 map_y_mm(i32 y_mm)
{
    i32 span = g_ymax_mm - g_ymin_mm;
    i32 h;
    if (span < 1)
        span = 1;
    h = 12 + ((y_mm - g_ymin_mm) * 156) / span;
    if (h < 8)
        h = 8;
    if (h > 180)
        h = 180;
    return (u32)h;
}

static void mat_unbind(void)
{
    if (g_mat_bound) {
        gv3_gppr_mat_maps_destroy(&g_stone);
        gv3_gppr_mat_maps_destroy(&g_moss);
        gv3_gppr_mat_maps_destroy(&g_sand);
        gv3_gppr_mat_maps_destroy(&g_wet);
        gv3_gppr_mat_maps_destroy(&g_water);
    }
    gv3_gppr_mat_maps_zero(&g_stone);
    gv3_gppr_mat_maps_zero(&g_moss);
    gv3_gppr_mat_maps_zero(&g_sand);
    gv3_gppr_mat_maps_zero(&g_wet);
    gv3_gppr_mat_maps_zero(&g_water);
    g_mat_bound = 0;
    g_mat_seed = 0;
}

static int mat_bind(u32 seed)
{
    Gv3GpprMatDesc d;
    if (g_mat_bound && g_mat_seed == seed)
        return GPPR_OK;
    mat_unbind();
    if (gv3_gppr_mat_desc_default(GV3_GPPR_KIND_STONE, seed, &d) != GV3_GPPR_MAT_OK)
        return GPPR_INVALID;
    if (gv3_gppr_mat_generate(&d, GPPR_MAP_DIM, GPPR_MAP_DIM, &g_stone) != GV3_GPPR_MAT_OK)
        return GPPR_OOM;
    if (gv3_gppr_mat_desc_default(GV3_GPPR_KIND_MOSS, seed, &d) != GV3_GPPR_MAT_OK)
        return GPPR_INVALID;
    d.wetness = 80;
    if (gv3_gppr_mat_generate(&d, GPPR_MAP_DIM, GPPR_MAP_DIM, &g_moss) != GV3_GPPR_MAT_OK)
        return GPPR_OOM;
    if (gv3_gppr_mat_desc_default(GV3_GPPR_KIND_SAND, seed, &d) != GV3_GPPR_MAT_OK)
        return GPPR_INVALID;
    if (gv3_gppr_mat_generate(&d, GPPR_MAP_DIM, GPPR_MAP_DIM, &g_sand) != GV3_GPPR_MAT_OK)
        return GPPR_OOM;
    if (gv3_gppr_mat_desc_default(GV3_GPPR_KIND_WET_STONE, seed, &d) != GV3_GPPR_MAT_OK)
        return GPPR_INVALID;
    d.wetness = 200;
    if (gv3_gppr_mat_generate(&d, GPPR_MAP_DIM, GPPR_MAP_DIM, &g_wet) != GV3_GPPR_MAT_OK)
        return GPPR_OOM;
    if (gv3_gppr_mat_desc_default(GV3_GPPR_KIND_WATER_SURFACE, seed, &d) != GV3_GPPR_MAT_OK)
        return GPPR_INVALID;
    d.wetness = 255;
    if (gv3_gppr_mat_generate(&d, GPPR_MAP_DIM, GPPR_MAP_DIM, &g_water) != GV3_GPPR_MAT_OK)
        return GPPR_OOM;
    g_mat_seed = seed;
    g_mat_bound = 1;
    return GPPR_OK;
}

static int sample_map_rgb(const Gv3GpprMatMaps *maps, i64 x, i64 z, u32 *r, u32 *g, u32 *b)
{
    i64 maxx = hf_maxx();
    u32 u, v;
    if (!maps || !r || !g || !b || !maps->albedo.px)
        return 0;
    if (maxx < 1)
        maxx = 1;
    if (x < 0)
        x = 0;
    if (z < 0)
        z = 0;
    if (x > maxx)
        x = maxx;
    if (z > maxx)
        z = maxx;
    u = (u32)((x * (i64)(maps->albedo.w - 1u)) / maxx);
    v = (u32)((z * (i64)(maps->albedo.h - 1u)) / maxx);
    if (gv3_mat_pixel(&maps->albedo, u, v, r, g, b) != GV3_MAT_OK)
        return 0;
    return 1;
}

static int add_col(GpprWorld *world, i64 x0, i64 y0, i64 z0, i64 x1, i64 y1, i64 z1, u32 cr,
                   u32 cg, u32 cb)
{
    u32 i;
    if (!world || world->ncol >= GPPR_MAX_COL)
        return 0;
    if (x1 < x0) {
        i64 t = x0;
        x0 = x1;
        x1 = t;
    }
    if (y1 < y0) {
        i64 t = y0;
        y0 = y1;
        y1 = t;
    }
    if (z1 < z0) {
        i64 t = z0;
        z0 = z1;
        z1 = t;
    }
    if (x1 == x0)
        x1 = x0 + 1;
    if (y1 == y0)
        y1 = y0 + 1;
    if (z1 == z0)
        z1 = z0 + 1;
    i = world->ncol;
    world->col[i][0] = x0;
    world->col[i][1] = y0;
    world->col[i][2] = z0;
    world->col[i][3] = x1;
    world->col[i][4] = y1;
    world->col[i][5] = z1;
    world->cr[i] = cr;
    world->cg[i] = cg;
    world->cb[i] = cb;
    world->ncol++;
    return 1;
}

u32 gv3_gppr_geom_mesh_in_renderer(void)
{
    return g_mesh_bound;
}

u32 gv3_gppr_mat_maps_in_renderer(void)
{
    return g_mat_bound;
}

int gv3_gppr_world_generate(u32 seed, GpprWorld *world)
{
    u32 x, z, i, h, kind, nparts, ninst;
    i32 y_mm, x0, y0, z0, x1, y1, z1;
    i64 rx0, ry0, rz0, rx1, ry1, rz1, cx, cz;
    u64 fp;
    u32 ar, ag, ab;
    int rc;
    if (!world)
        return GPPR_INVALID;
    r_zero(world, sizeof *world);
    world->seed = seed ? seed : 1u;
    if (gv3_gppr_geom_call_bind(world->seed) != 1)
        return GPPR_INVALID;
    if (gv3_gppr_geom_call_extent(&g_origin_mm, &g_extent_mm, &g_sea_mm, 0) != 1)
        return GPPR_INVALID;
    if (gv3_gppr_geom_call_height_range(&g_ymin_mm, &g_ymax_mm) != 1)
        return GPPR_INVALID;
    rc = mat_bind(world->seed);
    if (rc != GPPR_OK)
        return rc;
    g_mesh_bound = 1;
    world->water_y = map_y_mm(g_sea_mm);
    if (world->water_y < 10u)
        world->water_y = 10u;
    for (z = 0; z < GPPR_HF_N; z++) {
        for (x = 0; x < GPPR_HF_N; x++) {
            /* Geom coast runs along X (low X is ocean). Camera looks +Z, so
               renderer Z follows geom X and renderer X follows geom Z. */
            i32 xmm = map_rx_to_mm((i64)z * (i64)GPPR_HF_CELL);
            i32 zmm = map_rx_to_mm((i64)x * (i64)GPPR_HF_CELL);
            if (gv3_gppr_geom_call_sample_height(xmm, zmm, &y_mm) != 1)
                return GPPR_INVALID;
            h = map_y_mm(y_mm);
            world->height[z * GPPR_HF_N + x] = (u8)h;
        }
    }
    nparts = gv3_gppr_geom_call_nparts();
    for (i = 0; i < nparts && world->ncol < GPPR_MAX_COL; i++) {
        if (gv3_gppr_geom_call_part_aabb(i, &kind, &x0, &y0, &z0, &x1, &y1, &z1) != 1)
            return GPPR_INVALID;
        if (kind != GPPR_GEOM_KIND_ROCK && kind != GPPR_GEOM_KIND_RUIN)
            continue;
        rx0 = map_mm_to_rx(z0);
        ry0 = (i64)map_y_mm(y0);
        rz0 = map_mm_to_rx(x0);
        rx1 = map_mm_to_rx(z1);
        ry1 = (i64)map_y_mm(y1);
        rz1 = map_mm_to_rx(x1);
        cx = (rx0 + rx1) / 2;
        cz = (rz0 + rz1) / 2;
        ar = 150;
        ag = 138;
        ab = 118;
        sample_map_rgb(kind == GPPR_GEOM_KIND_RUIN ? &g_stone : &g_wet, cx, cz, &ar, &ag, &ab);
        add_col(world, rx0, ry0, rz0, rx1, ry1, rz1, ar, ag, ab);
    }
    ninst = gv3_gppr_geom_call_ninst();
    for (i = 0; i < ninst && world->ncol < GPPR_MAX_COL; i++) {
        i32 ix, iy, iz;
        if (gv3_gppr_geom_call_inst(i, &kind, &ix, &iy, &iz) != 1)
            return GPPR_INVALID;
        rx0 = map_mm_to_rx(iz) - 1;
        rz0 = map_mm_to_rx(ix) - 1;
        ry0 = (i64)map_y_mm(iy);
        rx1 = rx0 + 3;
        rz1 = rz0 + 3;
        ry1 = ry0 + (kind == 1u ? 18 : 10);
        ar = 46;
        ag = 92;
        ab = 38;
        sample_map_rgb(&g_moss, rx0, rz0, &ar, &ag, &ab);
        add_col(world, rx0, ry0, rz0, rx1, ry1, rz1, ar, ag, ab);
    }
    fp = 14695981039346656037ull;
    fp ^= world->seed;
    fp *= 1099511628211ull;
    for (i = 0; i < GPPR_HF_N * GPPR_HF_N; i++) {
        fp ^= world->height[i];
        fp *= 1099511628211ull;
    }
    world->fingerprint = fp;
    return GPPR_OK;
}

static i64 hf_h_at_cell(const GpprWorld *w, i64 ix, i64 iz)
{
    if (ix < 0)
        ix = 0;
    if (iz < 0)
        iz = 0;
    if (ix >= (i64)GPPR_HF_N)
        ix = (i64)GPPR_HF_N - 1;
    if (iz >= (i64)GPPR_HF_N)
        iz = (i64)GPPR_HF_N - 1;
    return (i64)w->height[(u32)iz * GPPR_HF_N + (u32)ix];
}

static i64 terrain_h(const GpprWorld *w, i64 x, i64 z)
{
    i64 maxx, ix, iz, fx, fz, h00, h10, h01, h11, a, b, cell;
    cell = (i64)GPPR_HF_CELL;
    maxx = ((i64)GPPR_HF_N - 1) * cell;
    if (x < 0)
        x = 0;
    if (z < 0)
        z = 0;
    if (x > maxx)
        x = maxx;
    if (z > maxx)
        z = maxx;
    ix = x / cell;
    iz = z / cell;
    fx = x - ix * cell;
    fz = z - iz * cell;
    h00 = hf_h_at_cell(w, ix, iz);
    h10 = hf_h_at_cell(w, ix + 1, iz);
    h01 = hf_h_at_cell(w, ix, iz + 1);
    h11 = hf_h_at_cell(w, ix + 1, iz + 1);
    a = (h00 * (cell - fx) + h10 * fx) / cell;
    b = (h01 * (cell - fx) + h11 * fx) / cell;
    return (a * (cell - fz) + b * fz) / cell;
}

static void terrain_n(const GpprWorld *w, i64 x, i64 z, i64 *nx, i64 *ny, i64 *nz)
{
    i64 hl, hr, hd, hu;
    hl = terrain_h(w, x - 2, z);
    hr = terrain_h(w, x + 2, z);
    hd = terrain_h(w, x, z - 2);
    hu = terrain_h(w, x, z + 2);
    *nx = hl - hr;
    *ny = 8;
    *nz = hd - hu;
    if (!*nx && !*ny && !*nz)
        *ny = 1;
}

static int in_hf(i64 x, i64 z)
{
    i64 maxx = ((i64)GPPR_HF_N - 1) * (i64)GPPR_HF_CELL;
    return x >= 0 && z >= 0 && x <= maxx && z <= maxx;
}

static int hit_aabb(i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz, const i64 *box, i64 *t_out,
                    i64 *nx, i64 *ny, i64 *nz)
{
    i64 tmin, tmax, t0, t1, tmp;
    u32 axis, enter;
    if (!dx && !dy && !dz)
        return 0;
    tmin = 0;
    tmax = 0x3fffffff;
    axis = 0;
    enter = 0;
    if (!dx) {
        if (ox < box[0] || ox > box[3])
            return 0;
    } else {
        t0 = ((box[0] - ox) * 256) / dx;
        t1 = ((box[3] - ox) * 256) / dx;
        if (t0 > t1) {
            tmp = t0;
            t0 = t1;
            t1 = tmp;
        }
        if (t0 > tmin) {
            tmin = t0;
            axis = 0;
            enter = dx < 0 ? 1u : 0u;
        }
        if (t1 < tmax)
            tmax = t1;
        if (tmin > tmax)
            return 0;
    }
    if (!dy) {
        if (oy < box[1] || oy > box[4])
            return 0;
    } else {
        t0 = ((box[1] - oy) * 256) / dy;
        t1 = ((box[4] - oy) * 256) / dy;
        if (t0 > t1) {
            tmp = t0;
            t0 = t1;
            t1 = tmp;
        }
        if (t0 > tmin) {
            tmin = t0;
            axis = 1;
            enter = dy < 0 ? 1u : 0u;
        }
        if (t1 < tmax)
            tmax = t1;
        if (tmin > tmax)
            return 0;
    }
    if (!dz) {
        if (oz < box[2] || oz > box[5])
            return 0;
    } else {
        t0 = ((box[2] - oz) * 256) / dz;
        t1 = ((box[5] - oz) * 256) / dz;
        if (t0 > t1) {
            tmp = t0;
            t0 = t1;
            t1 = tmp;
        }
        if (t0 > tmin) {
            tmin = t0;
            axis = 2;
            enter = dz < 0 ? 1u : 0u;
        }
        if (t1 < tmax)
            tmax = t1;
        if (tmin > tmax)
            return 0;
    }
    if (tmin <= 0 || tmin >= tmax)
        return 0;
    *t_out = tmin;
    *nx = 0;
    *ny = 0;
    *nz = 0;
    if (axis == 0)
        *nx = enter ? 1 : -1;
    else if (axis == 1)
        *ny = enter ? 1 : -1;
    else
        *nz = enter ? 1 : -1;
    return 1;
}

static int hit_columns(const GpprWorld *w, i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz, Hit *hit)
{
    u32 i;
    i64 t, nx, ny, nz, best;
    u32 bi;
    int found = 0;
    best = 0x3fffffff;
    bi = 0;
    for (i = 0; i < w->ncol; i++) {
        if (!hit_aabb(ox, oy, oz, dx, dy, dz, w->col[i], &t, &nx, &ny, &nz))
            continue;
        if (t < best) {
            best = t;
            bi = i;
            hit->nx = nx;
            hit->ny = ny;
            hit->nz = nz;
            found = 1;
        }
    }
    if (!found)
        return 0;
    hit->kind = HIT_COL;
    hit->col = bi;
    hit->t = best;
    hit->px = ox + (dx * best) / 256;
    hit->py = oy + (dy * best) / 256;
    hit->pz = oz + (dz * best) / 256;
    return 1;
}

static int hit_water(const GpprWorld *w, i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz, Hit *hit)
{
    i64 t, px, pz, th;
    if (!dy)
        return 0;
    t = (((i64)w->water_y - oy) * 256) / dy;
    if (t <= 0)
        return 0;
    px = ox + (dx * t) / 256;
    pz = oz + (dz * t) / 256;
    if (!in_hf(px, pz))
        return 0;
    th = terrain_h(w, px, pz);
    if (th >= (i64)w->water_y)
        return 0;
    hit->kind = HIT_WATER;
    hit->col = 0;
    hit->t = t;
    hit->px = px;
    hit->py = (i64)w->water_y;
    hit->pz = pz;
    hit->nx = 0;
    hit->ny = 1;
    hit->nz = 0;
    return 1;
}

static int hit_land(const GpprWorld *w, i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz, u32 steps,
                    u32 tstep, Hit *hit)
{
    u32 s;
    i64 t, px, py, pz, th, prev_above;
    prev_above = 1;
    for (s = 1; s <= steps; s++) {
        t = (i64)s * (i64)tstep;
        px = ox + (dx * t) / 256;
        py = oy + (dy * t) / 256;
        pz = oz + (dz * t) / 256;
        if (py > 220 && dy > 0)
            return 0;
        if (!in_hf(px, pz)) {
            prev_above = 1;
            continue;
        }
        th = terrain_h(w, px, pz);
        if (py <= th) {
            if (!prev_above && s > 1)
                continue;
            hit->kind = HIT_LAND;
            hit->col = 0;
            hit->t = t;
            hit->px = px;
            hit->py = th;
            hit->pz = pz;
            terrain_n(w, px, pz, &hit->nx, &hit->ny, &hit->nz);
            return 1;
        }
        prev_above = py > th;
    }
    return 0;
}

static u32 dist_of(i64 ox, i64 oy, i64 oz, i64 px, i64 py, i64 pz)
{
    i64 dx, dy, dz;
    u64 s;
    dx = px - ox;
    dy = py - oy;
    dz = pz - oz;
    s = (u64)(dx * dx + dy * dy + dz * dz);
    return (u32)gv3_light_isqrt(s);
}

static void nearest_hit(const GpprWorld *w, i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz, u32 mode,
                        u32 fx, Hit *hit)
{
    Hit land, water, col;
    u32 steps, tstep;
    int hl, hw, hc;
    r_zero(hit, sizeof *hit);
    r_zero(&land, sizeof land);
    r_zero(&water, sizeof water);
    r_zero(&col, sizeof col);
    if (mode == GPPR_MODE_PREDICTIVE) {
        steps = 420;
        tstep = 2;
    } else {
        steps = 220;
        tstep = 4;
    }
    hl = hit_land(w, ox, oy, oz, dx, dy, dz, steps, tstep, &land);
    hw = (fx & GPPR_FX_WATER) ? hit_water(w, ox, oy, oz, dx, dy, dz, &water) : 0;
    hc = hit_columns(w, ox, oy, oz, dx, dy, dz, &col);
    hit->kind = HIT_SKY;
    hit->t = 0x3fffffff;
    if (hl && land.t < hit->t) {
        *hit = land;
    }
    if (hw && water.t < hit->t) {
        *hit = water;
    }
    if (hc && col.t < hit->t) {
        *hit = col;
    }
    if (hit->kind == HIT_SKY) {
        hit->px = ox + dx * 4;
        hit->py = oy + dy * 4;
        hit->pz = oz + dz * 4;
        hit->dist = 900;
        return;
    }
    hit->dist = dist_of(ox, oy, oz, hit->px, hit->py, hit->pz);
}

static int occluded(const GpprWorld *w, i64 px, i64 py, i64 pz, i64 lx, i64 ly, i64 lz, u32 mode)
{
    u32 steps, tstep, s;
    i64 t, x, y, z, th;
    Hit col;
    if (hit_columns(w, px, py + 1, pz, lx, ly, lz, &col) && col.t > 2 && col.t < 1800)
        return 1;
    if (mode == GPPR_MODE_PREDICTIVE) {
        steps = 120;
        tstep = 4;
    } else {
        steps = 64;
        tstep = 7;
    }
    for (s = 1; s <= steps; s++) {
        t = (i64)s * (i64)tstep;
        x = px + (lx * t) / 64;
        y = py + 2 + (ly * t) / 64;
        z = pz + (lz * t) / 64;
        if (y > 240)
            return 0;
        if (!in_hf(x, z))
            continue;
        th = terrain_h(w, x, z);
        if (y < th)
            return 1;
    }
    return 0;
}

static u32 shadow_vis(const GpprWorld *w, const Hit *hit, const Gv3LightRig *rig, u32 mode, u32 fx)
{
    i64 ux, uy, uz, vx, vy, vz;
    i64 dx, dy, dz;
    int sx, sy;
    u32 clear, total;
    if (!(fx & GPPR_FX_SHADOW) || rig->shadow == GV3_LIGHT_SHADOW_NONE)
        return 255u;
    if (mode == GPPR_MODE_REALTIME || rig->shadow == GV3_LIGHT_SHADOW_HARD) {
        if (occluded(w, hit->px, hit->py, hit->pz, rig->lx, rig->ly, rig->lz, mode))
            return 0;
        return 255u;
    }
    if (gv3_light_soft_basis(rig->lx, rig->ly, rig->lz, &ux, &uy, &uz, &vx, &vy, &vz) != GV3_LIGHT_OK)
        return occluded(w, hit->px, hit->py, hit->pz, rig->lx, rig->ly, rig->lz, mode) ? 0 : 255u;
    clear = 0;
    total = 0;
    for (sy = -1; sy <= 1; sy++) {
        for (sx = -1; sx <= 1; sx++) {
            dx = rig->lx * 64 + (i64)sx * (i64)rig->soft_r * ux + (i64)sy * (i64)rig->soft_r * vx;
            dy = rig->ly * 64 + (i64)sx * (i64)rig->soft_r * uy + (i64)sy * (i64)rig->soft_r * vy;
            dz = rig->lz * 64 + (i64)sx * (i64)rig->soft_r * uz + (i64)sy * (i64)rig->soft_r * vz;
            total++;
            if (!occluded(w, hit->px, hit->py, hit->pz, dx, dy, dz, mode))
                clear++;
        }
    }
    if (!total)
        return 255u;
    return (clear * 255u) / total;
}

static void sky_color(i64 dx, i64 dy, i64 dz, const Gv3LightRig *rig, u32 *r, u32 *g, u32 *b)
{
    i64 nd, t;
    u32 elev, sr, sg, sb;
    nd = iabs64(dx) + iabs64(dy) + iabs64(dz);
    if (nd < 1)
        nd = 1;
    t = (dy * 255) / nd;
    if (t < 0)
        t = 0;
    if (t > 255)
        t = 255;
    elev = (u32)t;
    sr = mix8(186, 62, elev);
    sg = mix8(196, 112, elev);
    sb = mix8(204, 188, elev);
    {
        i64 lx = rig->lx, ly = rig->ly, lz = rig->lz;
        i64 l2 = lx * lx + ly * ly + lz * lz;
        i64 d2 = dx * dx + dy * dy + dz * dz;
        i64 dot = dx * lx + dy * ly + dz * lz;
        u64 den;
        u32 sun;
        if (dot > 0 && l2 > 0 && d2 > 0) {
            den = gv3_light_isqrt((u64)l2 * (u64)d2);
            if (den) {
                sun = (u32)(((u64)dot * 255ull) / den);
                if (sun > 236u) {
                    u32 k = (sun - 236u) * 12u;
                    if (k > 255u)
                        k = 255u;
                    sr = mix8(sr, 255, k);
                    sg = mix8(sg, 236, k);
                    sb = mix8(sb, 180, k);
                }
            }
        }
    }
    *r = sr;
    *g = sg;
    *b = sb;
}

static void land_albedo(const GpprWorld *w, i64 x, i64 y, i64 z, u32 *ar, u32 *ag, u32 *ab)
{
    u32 n, wet, sand, sr, sg, sb, mr, mg, mb, wr, wg, wb;
    n = noise2(w->seed + 3u, x, z, 10u);
    sand = 0;
    if (y < (i64)w->water_y + 10)
        sand = (u32)((i64)w->water_y + 10 - y) * 18u;
    if (sand > 255u)
        sand = 255u;
    *ar = mix8(86 + (n / 8u), 176, sand);
    *ag = mix8(108 + (n / 10u), 160, sand);
    *ab = mix8(62 + (n / 14u), 112, sand);
    if (g_mat_bound) {
        if (sand > 80u && sample_map_rgb(&g_sand, x, z, &sr, &sg, &sb)) {
            *ar = mix8(*ar, sr, sand);
            *ag = mix8(*ag, sg, sand);
            *ab = mix8(*ab, sb, sand);
        } else if (n > 140u && sample_map_rgb(&g_moss, x, z, &mr, &mg, &mb)) {
            *ar = mr;
            *ag = mg;
            *ab = mb;
        } else if (sample_map_rgb(&g_stone, x, z, &sr, &sg, &sb)) {
            *ar = sr;
            *ag = sg;
            *ab = sb;
        }
    }
    wet = 0;
    if (y <= (i64)w->water_y + 2)
        wet = 80;
    if (wet && g_mat_bound && sample_map_rgb(&g_wet, x, z, &wr, &wg, &wb)) {
        *ar = mix8(*ar, wr, wet);
        *ag = mix8(*ag, wg, wet);
        *ab = mix8(*ab, wb, wet);
    } else {
        *ar = mix8(*ar, 70, wet);
        *ag = mix8(*ag, 78, wet);
        *ab = mix8(*ab, 72, wet);
    }
}

static int shade_hit(const GpprWorld *w, const Hit *hit, const Gv3LightRig *rig, u32 mode, u32 fx,
                     u32 *r, u32 *g, u32 *b)
{
    u32 ar, ag, ab, lambert, vis;
    int rc;
    if (hit->kind == HIT_COL) {
        ar = w->cr[hit->col];
        ag = w->cg[hit->col];
        ab = w->cb[hit->col];
    } else {
        land_albedo(w, hit->px, hit->py, hit->pz, &ar, &ag, &ab);
    }
    rc = gv3_light_lambert(hit->nx, hit->ny, hit->nz, rig->lx, rig->ly, rig->lz, &lambert);
    if (rc != GV3_LIGHT_OK)
        return GPPR_INVALID;
    vis = shadow_vis(w, hit, rig, mode, fx);
    rc = gv3_light_shade(ar, ag, ab, rig->amb, rig->dir, lambert, vis, rig->lr, rig->lg, rig->lb, r, g,
                         b);
    if (rc != GV3_LIGHT_OK)
        return GPPR_INVALID;
    return GPPR_OK;
}

static void apply_fog(u32 dist, u32 *r, u32 *g, u32 *b)
{
    u32 f;
    if (dist < 210u)
        f = 0;
    else
        f = umin32(150u, ((dist - 210u) * 255u) / 640u);
    *r = mix8(*r, 168, f);
    *g = mix8(*g, 180, f);
    *b = mix8(*b, 192, f);
}

static void water_normal(const GpprWorld *w, i64 x, i64 z, u32 mode, i64 *nx, i64 *ny, i64 *nz)
{
    u32 n1, n2, amp;
    n1 = noise2(w->seed + 41u, x, z, mode == GPPR_MODE_PREDICTIVE ? 8u : 14u);
    n2 = noise2(w->seed + 73u, x + 5, z - 3, mode == GPPR_MODE_PREDICTIVE ? 6u : 12u);
    amp = mode == GPPR_MODE_PREDICTIVE ? 18u : 10u;
    *nx = (i64)n1 - 128;
    *nz = (i64)n2 - 128;
    *nx = (*nx * (i64)amp) / 128;
    *nz = (*nz * (i64)amp) / 128;
    *ny = 64;
}

static int trace_rgb(const GpprWorld *w, i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz,
                     const Gv3LightRig *rig, u32 mode, u32 fx, u32 depth, u32 *r, u32 *g, u32 *b);

static int water_rgb(const GpprWorld *w, const Hit *hit, i64 dx, i64 dy, i64 dz, const Gv3LightRig *rig,
                     u32 mode, u32 fx, u32 rec, u32 *r, u32 *g, u32 *b)
{
    i64 nx, ny, nz, rdx, rdy, rdz, tdx, tdy, tdz;
    i64 th, wdepth, rx, rz, ux, uz;
    u32 wr, wg, wb, rr, rg, rb, tr, tg, tb, fres, trans, lambert, vis;
    Hit under;
    int rc;
    water_normal(w, hit->px, hit->pz, mode, &nx, &ny, &nz);
    rc = gv3_light_lambert(nx, ny, nz, rig->lx, rig->ly, rig->lz, &lambert);
    if (rc != GV3_LIGHT_OK)
        lambert = 0;
    vis = shadow_vis(w, hit, rig, mode, fx);
    wr = 18;
    wg = 62;
    wb = 78;
    if (g_mat_bound)
        sample_map_rgb(&g_water, hit->px, hit->pz, &wr, &wg, &wb);
    rc = gv3_light_shade(wr, wg, wb, rig->amb, rig->dir, lambert, vis, rig->lr, rig->lg, rig->lb, &wr,
                         &wg, &wb);
    if (rc != GV3_LIGHT_OK)
        return GPPR_INVALID;

    /* Reflection: sky always; predictive also marches reflected geometry. */
    {
        i64 ndot = dx * nx + dy * ny + dz * nz;
        i64 n2 = nx * nx + ny * ny + nz * nz;
        if (n2 < 1)
            n2 = 1;
        rdx = dx - (2 * ndot * nx) / n2;
        rdy = dy - (2 * ndot * ny) / n2;
        rdz = dz - (2 * ndot * nz) / n2;
    }
    if (mode == GPPR_MODE_PREDICTIVE && rec == 0) {
        rc = trace_rgb(w, hit->px, hit->py + 1, hit->pz, rdx, rdy, rdz, rig, mode, fx & ~GPPR_FX_WATER,
                       1, &rr, &rg, &rb);
        if (rc != GPPR_OK)
            return rc;
    } else {
        sky_color(rdx, rdy, rdz, rig, &rr, &rg, &rb);
    }

    /* Refraction/distortion: bend the view ray, then shade submerged terrain. */
    tdx = dx + nx;
    tdy = dy - 8;
    tdz = dz + nz;
    if (!tdy)
        tdy = -1;
    ux = hit->px + (tdx * 24) / 64;
    uz = hit->pz + (tdz * 24) / 64;
    rx = ux + nx;
    rz = uz + nz;
    th = terrain_h(w, rx, rz);
    wdepth = (i64)w->water_y - th;
    if (wdepth < 1)
        wdepth = 1;
    r_zero(&under, sizeof under);
    under.kind = HIT_LAND;
    under.px = rx;
    under.py = th;
    under.pz = rz;
    terrain_n(w, rx, rz, &under.nx, &under.ny, &under.nz);
    rc = shade_hit(w, &under, rig, mode, fx, &tr, &tg, &tb);
    if (rc != GPPR_OK)
        return rc;
    trans = umin32(200u, (u32)wdepth * 10u);
    tr = mix8(tr, 10, trans);
    tg = mix8(tg, 42, trans);
    tb = mix8(tb, 58, trans);

    fres = 40u;
    if (dy < 0) {
        i64 g = -dy;
        if (g > 80)
            g = 80;
        fres = 50u + (u32)((80 - g) * 2);
        if (fres > 210u)
            fres = 210u;
    }
    wr = mix8(tr, wr, 90);
    wg = mix8(tg, wg, 90);
    wb = mix8(tb, wb, 90);
    *r = mix8(wr, rr, fres);
    *g = mix8(wg, rg, fres);
    *b = mix8(wb, rb, fres);
    return GPPR_OK;
}

static int trace_rgb(const GpprWorld *w, i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz,
                     const Gv3LightRig *rig, u32 mode, u32 fx, u32 depth, u32 *r, u32 *g, u32 *b)
{
    Hit hit;
    int rc;
    if (!dx && !dy && !dz)
        return GPPR_INVALID;
    nearest_hit(w, ox, oy, oz, dx, dy, dz, mode, fx, &hit);
    if (hit.kind == HIT_SKY) {
        sky_color(dx, dy, dz, rig, r, g, b);
    } else if (hit.kind == HIT_WATER) {
        rc = water_rgb(w, &hit, dx, dy, dz, rig, mode, fx, depth, r, g, b);
        if (rc != GPPR_OK)
            return rc;
    } else {
        rc = shade_hit(w, &hit, rig, mode, fx, r, g, b);
        if (rc != GPPR_OK)
            return rc;
    }
    if (fx & GPPR_FX_FOG)
        apply_fog(hit.dist, r, g, b);
    return GPPR_OK;
}

static void fill_rig(Gv3LightRig *rig, u32 mode)
{
    r_zero(rig, sizeof *rig);
    rig->amb = 36;
    rig->lx = 82;
    rig->ly = 30;
    rig->lz = -24;
    rig->dir = 220;
    rig->lr = 255;
    rig->lg = 236;
    rig->lb = 204;
    if (mode == GPPR_MODE_PREDICTIVE) {
        rig->shadow = GV3_LIGHT_SHADOW_SOFT;
        rig->soft_r = 2;
    } else {
        rig->shadow = GV3_LIGHT_SHADOW_HARD;
        rig->soft_r = 0;
    }
}

int gv3_gppr_render_world(GpprFb *b, const GpprWorld *world, const GpprRenderReq *req)
{
    Gv3LightRig rig;
    u32 x, y, aa, ax, ay, samples;
    u32 r, g, bl, ar, ag, ab;
    i64 dx, dy, dz;
    int rc;
    if (!fb_ok(b) || !world || !req)
        return GPPR_INVALID;
    if (b->w != req->w || b->h != req->h)
        return GPPR_INVALID;
    if (!gv3_gppr_mode_supported(req->mode))
        return GPPR_UNSUPPORTED;
    if (!gv3_gppr_fx_supported(req->fx))
        return GPPR_UNSUPPORTED;
    if (!cam_ok(&req->cam))
        return GPPR_INVALID;
    fill_rig(&rig, req->mode);
    if (gv3_light_validate_rig(&rig) != GV3_LIGHT_OK)
        return GPPR_INVALID;
    aa = req->mode == GPPR_MODE_PREDICTIVE ? 2u : 1u;
    samples = aa * aa;
    for (y = 0; y < b->h; y++) {
        for (x = 0; x < b->w; x++) {
            ar = ag = ab = 0;
            for (ay = 0; ay < aa; ay++) {
                for (ax = 0; ax < aa; ax++) {
                    i64 px = (i64)x;
                    i64 py = (i64)y;
                    if (aa == 2u) {
                        dx = (px * 2 + (i64)ax) - req->cam.cx * 2;
                        dy = req->cam.cy * 2 - (py * 2 + (i64)ay);
                        dz = req->cam.focal * 2;
                    } else {
                        dx = px - req->cam.cx;
                        dy = req->cam.cy - py;
                        dz = req->cam.focal;
                    }
                    rc = trace_rgb(world, req->cam.ox, req->cam.oy, req->cam.oz, dx, dy, dz, &rig,
                                   req->mode, req->fx, 0, &r, &g, &bl);
                    if (rc != GPPR_OK)
                        return rc;
                    ar += r;
                    ag += g;
                    ab += bl;
                }
            }
            r = ar / samples;
            g = ag / samples;
            bl = ab / samples;
            b->px[(y * b->w + x) * 3u] = (u8)clamp8((i64)r);
            b->px[(y * b->w + x) * 3u + 1u] = (u8)clamp8((i64)g);
            b->px[(y * b->w + x) * 3u + 2u] = (u8)clamp8((i64)bl);
        }
    }
    return GPPR_OK;
}

int gv3_gppr_render_scene(GpprFb *b, const GpprRenderReq *req)
{
    GpprWorld world;
    int rc;
    if (!req)
        return GPPR_INVALID;
    rc = gv3_gppr_world_generate(req->seed, &world);
    if (rc != GPPR_OK)
        return rc;
    return gv3_gppr_render_world(b, &world, req);
}

u64 gv3_gppr_frame_fnv64(const GpprFb *b)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!fb_ok(b))
        return 0;
    for (i = 0; i < b->bytes; i++) {
        h ^= b->px[i];
        h *= 1099511628211ull;
    }
    return h;
}

int gv3_gppr_pixel_diff(const GpprFb *a, const GpprFb *c, u32 *ndiff, u32 *sumabs)
{
    u32 i, d, n, s;
    if (!ndiff || !sumabs || !fb_ok(a) || !fb_ok(c) || a->w != c->w || a->h != c->h)
        return GPPR_INVALID;
    n = 0;
    s = 0;
    for (i = 0; i < a->bytes; i += 3u) {
        d = 0;
        if (a->px[i] != c->px[i] || a->px[i + 1u] != c->px[i + 1u] || a->px[i + 2u] != c->px[i + 2u])
            n++;
        d += a->px[i] > c->px[i] ? (u32)(a->px[i] - c->px[i]) : (u32)(c->px[i] - a->px[i]);
        d += a->px[i + 1u] > c->px[i + 1u] ? (u32)(a->px[i + 1u] - c->px[i + 1u])
                                          : (u32)(c->px[i + 1u] - a->px[i + 1u]);
        d += a->px[i + 2u] > c->px[i + 2u] ? (u32)(a->px[i + 2u] - c->px[i + 2u])
                                          : (u32)(c->px[i + 2u] - a->px[i + 2u]);
        s += d;
    }
    *ndiff = n;
    *sumabs = s;
    return GPPR_OK;
}

/* Compact SHA-256 for frame hashes. Independent of gv3_sha I/O helpers. */
static const u32 SHA_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(u32 h[8], const u8 *p)
{
    u32 w[64], v[8], i, t1, t2;
    for (i = 0; i < 16; i++)
        w[i] = ((u32)p[i * 4] << 24) | ((u32)p[i * 4 + 1] << 16) | ((u32)p[i * 4 + 2] << 8) |
               (u32)p[i * 4 + 3];
    for (; i < 64; i++)
        w[i] = w[i - 16] + w[i - 7] + (ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3)) +
               (ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10));
    for (i = 0; i < 8; i++)
        v[i] = h[i];
    for (i = 0; i < 64; i++) {
        t1 = v[7] + (ROR32(v[4], 6) ^ ROR32(v[4], 11) ^ ROR32(v[4], 25)) +
             ((v[4] & v[5]) ^ (~v[4] & v[6])) + SHA_K[i] + w[i];
        t2 = (ROR32(v[0], 2) ^ ROR32(v[0], 13) ^ ROR32(v[0], 22)) +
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
        h[i] += v[i];
}

int gv3_gppr_frame_sha256(const GpprFb *b, u8 *out32)
{
    u32 h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    u8 buf[64];
    u64 total, bits;
    u32 used, i, n;
    const u8 *p;
    if (!out32 || !fb_ok(b))
        return GPPR_INVALID;
    p = b->px;
    total = b->bytes;
    used = 0;
    n = b->bytes;
    while (n) {
        if (!used && n >= 64) {
            sha_block(h, p);
            p += 64;
            n -= 64;
            continue;
        }
        buf[used++] = *p++;
        n--;
        if (used == 64) {
            sha_block(h, buf);
            used = 0;
        }
    }
    buf[used++] = 0x80;
    if (used > 56) {
        while (used < 64)
            buf[used++] = 0;
        sha_block(h, buf);
        used = 0;
    }
    while (used < 56)
        buf[used++] = 0;
    bits = total * 8ull;
    for (i = 0; i < 8; i++)
        buf[56 + i] = (u8)(bits >> (56 - 8 * i));
    sha_block(h, buf);
    for (i = 0; i < 8; i++) {
        out32[i * 4] = (u8)(h[i] >> 24);
        out32[i * 4 + 1] = (u8)(h[i] >> 16);
        out32[i * 4 + 2] = (u8)(h[i] >> 8);
        out32[i * 4 + 3] = (u8)h[i];
    }
    return GPPR_OK;
}

static int write_all(HANDLE h, const void *data, u32 len)
{
    const u8 *p = (const u8 *)data;
    DWORD wr;
    while (len) {
        wr = 0;
        if (!WriteFile(h, p, len, &wr, 0) || !wr)
            return 0;
        p += wr;
        len -= wr;
    }
    return 1;
}

static int read_all(HANDLE h, void *data, u32 len)
{
    u8 *p = (u8 *)data;
    DWORD rd;
    while (len) {
        rd = 0;
        if (!ReadFile(h, p, len, &rd, 0) || !rd)
            return 0;
        p += rd;
        len -= rd;
    }
    return 1;
}

static void put_u16(u8 *p, u32 v)
{
    p[0] = (u8)(v & 255u);
    p[1] = (u8)((v >> 8) & 255u);
}

static void put_u32(u8 *p, u32 v)
{
    p[0] = (u8)(v & 255u);
    p[1] = (u8)((v >> 8) & 255u);
    p[2] = (u8)((v >> 16) & 255u);
    p[3] = (u8)((v >> 24) & 255u);
}

static u32 get_u16(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8);
}

static u32 get_u32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

int gv3_gppr_write_ppm(const char *path, const GpprFb *b)
{
    HANDLE h;
    char hdr[64];
    u32 n, w, hh;
    if (!path || !fb_ok(b))
        return GPPR_INVALID;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GPPR_IO;
    w = b->w;
    hh = b->h;
    n = 0;
    hdr[n++] = 'P';
    hdr[n++] = '6';
    hdr[n++] = '\n';
    {
        char tmp[12];
        u32 i = 0, v = w;
        if (!v)
            tmp[i++] = '0';
        while (v) {
            tmp[i++] = (char)('0' + (v % 10u));
            v /= 10u;
        }
        while (i)
            hdr[n++] = tmp[--i];
        hdr[n++] = ' ';
        v = hh;
        i = 0;
        if (!v)
            tmp[i++] = '0';
        while (v) {
            tmp[i++] = (char)('0' + (v % 10u));
            v /= 10u;
        }
        while (i)
            hdr[n++] = tmp[--i];
        hdr[n++] = '\n';
        hdr[n++] = '2';
        hdr[n++] = '5';
        hdr[n++] = '5';
        hdr[n++] = '\n';
    }
    if (!write_all(h, hdr, n) || !write_all(h, b->px, b->bytes)) {
        CloseHandle(h);
        return GPPR_IO;
    }
    CloseHandle(h);
    return GPPR_OK;
}

int gv3_gppr_write_bmp(const char *path, const GpprFb *b)
{
    HANDLE hf;
    u8 hdr[54];
    u8 *row;
    u32 stride, y, x, pad;
    if (!path || !fb_ok(b))
        return GPPR_INVALID;
    stride = (b->w * 3u + 3u) & ~3u;
    pad = stride - b->w * 3u;
    row = (u8 *)VirtualAlloc(0, stride, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!row)
        return GPPR_OOM;
    r_zero(hdr, 54);
    hdr[0] = 'B';
    hdr[1] = 'M';
    put_u32(hdr + 2, 54u + stride * b->h);
    put_u32(hdr + 10, 54);
    put_u32(hdr + 14, 40);
    put_u32(hdr + 18, b->w);
    put_u32(hdr + 22, b->h);
    put_u16(hdr + 26, 1);
    put_u16(hdr + 28, 24);
    put_u32(hdr + 34, stride * b->h);
    hf = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (hf == INVALID_HANDLE_VALUE) {
        VirtualFree(row, 0, MEM_RELEASE);
        return GPPR_IO;
    }
    if (!write_all(hf, hdr, 54)) {
        CloseHandle(hf);
        VirtualFree(row, 0, MEM_RELEASE);
        return GPPR_IO;
    }
    for (y = 0; y < b->h; y++) {
        u32 srcy = b->h - 1u - y;
        const u8 *src = b->px + srcy * b->w * 3u;
        for (x = 0; x < b->w; x++) {
            row[x * 3u] = src[x * 3u + 2u];
            row[x * 3u + 1u] = src[x * 3u + 1u];
            row[x * 3u + 2u] = src[x * 3u];
        }
        for (x = 0; x < pad; x++)
            row[b->w * 3u + x] = 0;
        if (!write_all(hf, row, stride)) {
            CloseHandle(hf);
            VirtualFree(row, 0, MEM_RELEASE);
            return GPPR_IO;
        }
    }
    CloseHandle(hf);
    VirtualFree(row, 0, MEM_RELEASE);
    return GPPR_OK;
}

int gv3_gppr_read_bmp(const char *path, GpprFb *b)
{
    HANDLE hf;
    u8 hdr[54];
    u8 *row;
    u32 w, h, stride, y, x, bpp, off;
    int rc;
    if (!path || !b)
        return GPPR_INVALID;
    hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (hf == INVALID_HANDLE_VALUE)
        return GPPR_IO;
    if (!read_all(hf, hdr, 54) || hdr[0] != 'B' || hdr[1] != 'M') {
        CloseHandle(hf);
        return GPPR_IO;
    }
    off = get_u32(hdr + 10);
    w = get_u32(hdr + 18);
    h = get_u32(hdr + 22);
    bpp = get_u16(hdr + 28);
    if (bpp != 24 || !w || !h || get_u32(hdr + 30) != 0) {
        CloseHandle(hf);
        return GPPR_UNSUPPORTED;
    }
    rc = gv3_gppr_fb_create(b, w, h);
    if (rc != GPPR_OK) {
        CloseHandle(hf);
        return rc;
    }
    stride = (w * 3u + 3u) & ~3u;
    row = (u8 *)VirtualAlloc(0, stride, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!row) {
        CloseHandle(hf);
        gv3_gppr_fb_destroy(b);
        return GPPR_OOM;
    }
    if (off > 54)
        SetFilePointer(hf, (LONG)off, 0, FILE_BEGIN);
    for (y = 0; y < h; y++) {
        u32 dsty = h - 1u - y;
        u8 *dst = b->px + dsty * w * 3u;
        if (!read_all(hf, row, stride)) {
            VirtualFree(row, 0, MEM_RELEASE);
            CloseHandle(hf);
            gv3_gppr_fb_destroy(b);
            return GPPR_IO;
        }
        for (x = 0; x < w; x++) {
            dst[x * 3u] = row[x * 3u + 2u];
            dst[x * 3u + 1u] = row[x * 3u + 1u];
            dst[x * 3u + 2u] = row[x * 3u];
        }
    }
    VirtualFree(row, 0, MEM_RELEASE);
    CloseHandle(hf);
    return GPPR_OK;
}
