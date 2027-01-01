/* Original UV-aware mesh artwork bake. Kernel32 only, no CRT.
   Binds a bounded triangle mesh that carries per-vertex UV coordinates, then
   rasterizes original artwork into the mesh UV domain.

   Coverage follows triangle UV islands, including disconnected islands and
   seams where shared 3D edges split in UV. Uncovered texels stay unchanged.
   Artwork is evaluated from UV, not from a full-image XY fill.

   UV values are unsigned fixed-point: 0 = 0.0, GV3_MESH_UV_ONE = 1.0 inclusive.
   Either UV winding is accepted. Zero UV area or zero 3D area is degenerate.
   Missing UVs, out-of-range UVs, oversize meshes, and invalid indices fail closed.

   This is not a production CS2 skin pipeline, Workshop exporter, UV painter,
   or general generative artwork engine.
   Parent CMake/Mind wiring is required before canonical genesis.exe can expose these APIs.
*/
#ifndef GV3_UVMESH_H
#define GV3_UVMESH_H
#include "gv3.h"

typedef int i32;

enum {
    GV3_MESH_OK = 1,
    GV3_MESH_INVALID = -1,
    GV3_MESH_CAPACITY = -2,
    GV3_MESH_UNSUPPORTED = -4,
    GV3_MESH_OOM = -5,
    GV3_MESH_DEGENERATE = -6,
    GV3_MESH_NO_UV = -8
};

enum {
    GV3_MESH_UV_SHIFT = 16,
    GV3_MESH_UV_ONE = 65536,
    GV3_MESH_MAX_VERTS = 512,
    GV3_MESH_MAX_TRIS = 512,
    GV3_MESH_MAX_DIM = 256,
    GV3_MESH_MAX_PIXELS = 65536,
    GV3_MESH_BPP_GRAY = 1,
    GV3_MESH_BPP_RGB = 3
};

enum {
    GV3_MESH_ART_NONE = 0,
    GV3_MESH_ART_SOLID = 1,
    GV3_MESH_ART_CHECKER = 2,
    GV3_MESH_ART_STRIPES = 3,
    GV3_MESH_ART_GRADIENT = 4,
    GV3_MESH_ART_LATTICE = 5
};

typedef struct {
    i32 x;
    i32 y;
    i32 z;
} Gv3MeshPos;

typedef struct {
    u32 u;
    u32 v;
} Gv3MeshUv;

typedef struct {
    u32 i0;
    u32 i1;
    u32 i2;
} Gv3MeshTri;

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
} Gv3UvMeshTex;

typedef struct {
    u32 nverts;
    u32 ntris;
    u32 has_uv;
    u32 bound;
    const Gv3MeshPos *pos;
    const Gv3MeshUv *uv;
    const Gv3MeshTri *tri;
} Gv3UvMesh;

int gv3_uvmesh_art_supported(u32 op);

int gv3_uvmesh_tex_create(Gv3UvMeshTex *t, u32 w, u32 h, u32 bpp);
void gv3_uvmesh_tex_destroy(Gv3UvMeshTex *t);
int gv3_uvmesh_tex_clear(Gv3UvMeshTex *t, u32 r, u32 g, u32 b);
int gv3_uvmesh_tex_pixel(const Gv3UvMeshTex *t, u32 x, u32 y, u32 *r, u32 *g, u32 *b);
int gv3_uvmesh_tex_fnv64(const Gv3UvMeshTex *t, u64 *out);

/* Documented texel-center UV and UV-to-pixel maps used by independent checks.
   Texel (x,y) samples u = (2*x+1)*GV3_MESH_UV_ONE / (2*w), v similarly.
   Pattern pixel = min(dim-1, (uv * dim) / GV3_MESH_UV_ONE); uv==GV3_MESH_UV_ONE maps to dim-1.
*/
int gv3_uvmesh_texel_uv(u32 w, u32 h, u32 x, u32 y, u32 *u, u32 *v);
int gv3_uvmesh_uv_to_pixel(u32 dim, u32 uv, u32 *pix);

/* Bind a bounded indexed triangle mesh. has_uv must be nonzero and uv must be non-null.
   Positions, UVs, and triangles are borrowed; the caller retains ownership.
*/
int gv3_uvmesh_bind(Gv3UvMesh *m, u32 nverts, u32 ntris, const Gv3MeshPos *pos, const Gv3MeshUv *uv,
                    const Gv3MeshTri *tri, u32 has_uv);
int gv3_uvmesh_validate(const Gv3UvMesh *m);

/* Documented original artwork operators. Coordinates are UV-mapped pattern pixels.
   CHECKER/STRIPES/LATTICE cell or period must be in 1..64.
   SOLID p0 is packed 0x00RRGGBB. CHECKER p1 is packed light; dark is 0x00202020.
   STRIPES p1 is packed color A; color B is 0x00E8E0D0.
*/
int gv3_uvmesh_eval_art(u32 op, u32 seed, u32 p0, u32 p1, u32 w, u32 h, u32 x, u32 y, u32 *r, u32 *g,
                        u32 *b);

/* Bake artwork onto the mesh UV domain. Covered texel centers receive UV-evaluated
   artwork. Uncovered texels are left unchanged. Overlapping islands use last-write.
*/
int gv3_uvmesh_bake(Gv3UvMeshTex *t, const Gv3UvMesh *m, u32 op, u32 seed, u32 p0, u32 p1);

#endif
