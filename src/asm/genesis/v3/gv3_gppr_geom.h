/* Original procedural 3D geometry for Genesis GPPR. Kernel32 only, no CRT.
   Additive extension of bounded GPWR cube meshes. From a u32 seed and a
   compact world description this module emits real vertex/index buffers:
   heightfield/coastline terrain with cliffs, irregular fractured rocks,
   bounded ruin/architecture pieces, and simple vegetation meshes plus
   placement instances.

   Same seed yields the same mesh SHA-256. Capacity overflow fails closed.
   OBJ text is a debug artifact; the in-memory mesh API is the consumer
   surface for later GPPR material/render modules.

   Isolated geometry PASS is not Mind/IDE completion, photorealism, or
   unrestricted 3D. Parent CMake/Mind wiring is required before canonical
   genesis.exe can expose these APIs.
*/
#ifndef GV3_GPPR_GEOM_H
#define GV3_GPPR_GEOM_H
#include "gv3.h"

typedef int i32;

enum {
    GPPR_OK = 1,
    GPPR_ABSTAIN = 0,
    GPPR_INVALID = -1,
    GPPR_CAPACITY = -2,
    GPPR_MISSING = -3,
    GPPR_IO = -4,
    GPPR_OOM = -5,
    GPPR_DEGENERATE = -6
};

enum {
    GPPR_KIND_NONE = 0,
    GPPR_KIND_TERRAIN = 1,
    GPPR_KIND_CLIFF = 2,
    GPPR_KIND_ROCK = 3,
    GPPR_KIND_RUIN = 4,
    GPPR_KIND_VEG = 5
};

enum {
    GPPR_VEG_NONE = 0,
    GPPR_VEG_TREE = 1,
    GPPR_VEG_SHRUB = 2
};

enum {
    GPPR_BIOME_COAST = 1,
    GPPR_BIOME_HIGHLAND = 2,
    GPPR_BIOME_RUIN = 3
};

enum {
    GPPR_GRID_MIN = 8,
    GPPR_GRID_MAX = 48,
    GPPR_GRID_DEFAULT = 24,
    GPPR_MAX_VERTS = 16384,
    GPPR_MAX_TRIS = 32768,
    GPPR_MAX_PARTS = 128,
    GPPR_MAX_INST = 256,
    GPPR_MAX_ROCKS = 16,
    GPPR_MAX_RUINS = 8,
    GPPR_OBJ_MAX = 4194304,
    GPPR_MM_ONE = 1000
};

typedef struct {
    i32 x;
    i32 y;
    i32 z;
    i32 nx;
    i32 ny;
    i32 nz;
    u32 u;
    u32 v;
} GpprVert;

typedef struct {
    u32 i0;
    u32 i1;
    u32 i2;
} GpprTri;

typedef struct {
    u32 kind;
    u32 vert0;
    u32 nverts;
    u32 tri0;
    u32 ntris;
} GpprPart;

typedef struct {
    i32 x;
    i32 y;
    i32 z;
    i32 yaw_deg;
    u32 kind;
    u32 part;
} GpprInst;

typedef struct {
    u32 seed;
    u32 biome;
    u32 grid;
    u32 extent_mm;
    i32 sea_mm;
    u32 rock_count;
    u32 ruin_count;
    u32 veg_count;
    u32 cliff_mm;
} GpprDesc;

typedef struct {
    u32 nverts;
    u32 ntris;
    u32 nparts;
    u32 ninst;
    u32 cap_verts;
    u32 cap_tris;
    u32 cap_parts;
    u32 cap_inst;
    u32 grid;
    u32 seed;
    i32 cell_mm;
    i32 origin_mm;
    GpprVert *vert;
    GpprTri *tri;
    GpprPart *part;
    GpprInst *inst;
    i32 *height;
    u32 owned;
    u8 sha256[32];
} GpprMesh;

int gv3_gppr_geom_default_desc(u32 seed, GpprDesc *out);
int gv3_gppr_geom_create(GpprMesh *m, u32 max_verts, u32 max_tris, u32 max_parts, u32 max_inst);
void gv3_gppr_geom_destroy(GpprMesh *m);

/* Generate a complete original world mesh from seed/description.
   Overwrites any previous contents of m. Capacity overflow fails closed
   and leaves m empty but allocated.
*/
int gv3_gppr_geom_generate(GpprMesh *m, const GpprDesc *d);

int gv3_gppr_geom_counts(const GpprMesh *m, u32 *nverts, u32 *ntris, u32 *nparts, u32 *ninst);
int gv3_gppr_geom_vert(const GpprMesh *m, u32 i, GpprVert *out);
int gv3_gppr_geom_tri(const GpprMesh *m, u32 i, GpprTri *out);
int gv3_gppr_geom_part(const GpprMesh *m, u32 i, GpprPart *out);
int gv3_gppr_geom_inst(const GpprMesh *m, u32 i, GpprInst *out);
int gv3_gppr_geom_sample_height(const GpprMesh *m, i32 x_mm, i32 z_mm, i32 *y_mm);

int gv3_gppr_geom_hash(const GpprMesh *m, u8 sha256[32]);
int gv3_gppr_geom_hash_hex(const GpprMesh *m, char *out, u32 cap);
int gv3_gppr_geom_obj(const GpprMesh *m, char *out, u32 cap, u32 *written);

int gv3_gppr_geom_photoreal_claimed(void);
int gv3_gppr_geom_unrestricted_3d_claimed(void);

#endif
