/* Mind/renderer-facing geometry generate, bind, and sample. Kernel32 only, no CRT. */
#include "gv3_gppr_geom_call.h"
#include "gv3_gppr_geom.h"

static GpprMesh g_mesh;
static GpprDesc g_desc;
static u32 g_bound;

static void call_zero(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

int gv3_gppr_geom_call_generate(u32 seed, char *hashhex, u32 cap, u32 *nverts, u32 *ntris,
                                u32 *nparts, u32 *ninst, u32 *biome)
{
    GpprDesc d;
    GpprMesh m;
    int rc;
    if (!hashhex || cap < 65)
        return -1;
    hashhex[0] = 0;
    if (gv3_gppr_geom_default_desc(seed, &d) != GPPR_OK)
        return -1;
    if (gv3_gppr_geom_create(&m, 0, 0, 0, 0) != GPPR_OK)
        return -1;
    rc = gv3_gppr_geom_generate(&m, &d);
    if (rc != GPPR_OK) {
        gv3_gppr_geom_destroy(&m);
        return rc;
    }
    if (gv3_gppr_geom_hash_hex(&m, hashhex, cap) != GPPR_OK) {
        gv3_gppr_geom_destroy(&m);
        return -1;
    }
    if (nverts)
        *nverts = m.nverts;
    if (ntris)
        *ntris = m.ntris;
    if (nparts)
        *nparts = m.nparts;
    if (ninst)
        *ninst = m.ninst;
    if (biome)
        *biome = d.biome;
    gv3_gppr_geom_destroy(&m);
    return 1;
}

void gv3_gppr_geom_call_unbind(void)
{
    if (g_bound)
        gv3_gppr_geom_destroy(&g_mesh);
    call_zero(&g_mesh, (u32)sizeof g_mesh);
    call_zero(&g_desc, (u32)sizeof g_desc);
    g_bound = 0;
}

int gv3_gppr_geom_call_bind(u32 seed)
{
    int rc;
    if (g_bound && g_desc.seed == seed)
        return 1;
    gv3_gppr_geom_call_unbind();
    if (gv3_gppr_geom_default_desc(seed, &g_desc) != GPPR_OK)
        return -1;
    if (gv3_gppr_geom_create(&g_mesh, 0, 0, 0, 0) != GPPR_OK)
        return -1;
    rc = gv3_gppr_geom_generate(&g_mesh, &g_desc);
    if (rc != GPPR_OK) {
        gv3_gppr_geom_destroy(&g_mesh);
        call_zero(&g_mesh, (u32)sizeof g_mesh);
        return rc;
    }
    g_bound = 1;
    return 1;
}

u32 gv3_gppr_geom_call_bound(void)
{
    return g_bound;
}

u32 gv3_gppr_geom_call_bound_seed(void)
{
    return g_bound ? g_desc.seed : 0;
}

int gv3_gppr_geom_call_extent(int *origin_mm, int *extent_mm, int *sea_mm, u32 *biome)
{
    if (!g_bound)
        return -1;
    if (origin_mm)
        *origin_mm = g_mesh.origin_mm;
    if (extent_mm)
        *extent_mm = (i32)g_desc.extent_mm;
    if (sea_mm)
        *sea_mm = g_desc.sea_mm;
    if (biome)
        *biome = g_desc.biome;
    return 1;
}

int gv3_gppr_geom_call_sample_height(int x_mm, int z_mm, int *y_mm)
{
    if (!g_bound)
        return -1;
    if (gv3_gppr_geom_sample_height(&g_mesh, x_mm, z_mm, y_mm) != GPPR_OK)
        return -1;
    return 1;
}

int gv3_gppr_geom_call_height_range(int *ymin_mm, int *ymax_mm)
{
    u32 i, n;
    int y;
    if (!g_bound || !g_mesh.height || !g_mesh.grid)
        return -1;
    n = (g_mesh.grid + 1u) * (g_mesh.grid + 1u);
    y = g_mesh.height[0];
    if (ymin_mm)
        *ymin_mm = y;
    if (ymax_mm)
        *ymax_mm = y;
    for (i = 1; i < n; i++) {
        y = g_mesh.height[i];
        if (ymin_mm && y < *ymin_mm)
            *ymin_mm = y;
        if (ymax_mm && y > *ymax_mm)
            *ymax_mm = y;
    }
    return 1;
}

u32 gv3_gppr_geom_call_nparts(void)
{
    return g_bound ? g_mesh.nparts : 0;
}

u32 gv3_gppr_geom_call_ninst(void)
{
    return g_bound ? g_mesh.ninst : 0;
}

int gv3_gppr_geom_call_part_aabb(u32 i, u32 *kind, int *x0, int *y0, int *z0, int *x1, int *y1,
                                 int *z1)
{
    GpprPart p;
    GpprVert v;
    u32 n;
    if (!g_bound)
        return -1;
    if (gv3_gppr_geom_part(&g_mesh, i, &p) != GPPR_OK)
        return -1;
    if (!p.nverts)
        return -1;
    if (gv3_gppr_geom_vert(&g_mesh, p.vert0, &v) != GPPR_OK)
        return -1;
    if (kind)
        *kind = p.kind;
    if (x0)
        *x0 = v.x;
    if (y0)
        *y0 = v.y;
    if (z0)
        *z0 = v.z;
    if (x1)
        *x1 = v.x;
    if (y1)
        *y1 = v.y;
    if (z1)
        *z1 = v.z;
    for (n = 1; n < p.nverts; n++) {
        if (gv3_gppr_geom_vert(&g_mesh, p.vert0 + n, &v) != GPPR_OK)
            return -1;
        if (x0 && v.x < *x0)
            *x0 = v.x;
        if (y0 && v.y < *y0)
            *y0 = v.y;
        if (z0 && v.z < *z0)
            *z0 = v.z;
        if (x1 && v.x > *x1)
            *x1 = v.x;
        if (y1 && v.y > *y1)
            *y1 = v.y;
        if (z1 && v.z > *z1)
            *z1 = v.z;
    }
    return 1;
}

int gv3_gppr_geom_call_inst(u32 i, u32 *kind, int *x, int *y, int *z)
{
    GpprInst in;
    if (!g_bound)
        return -1;
    if (gv3_gppr_geom_inst(&g_mesh, i, &in) != GPPR_OK)
        return -1;
    if (kind)
        *kind = in.kind;
    if (x)
        *x = in.x;
    if (y)
        *y = in.y;
    if (z)
        *z = in.z;
    return 1;
}
