/* Original UV-aware texture raster. Kernel32 only, no CRT.
   Maps covered texels through the 0..1 UV domain, then evaluates an R10
   procedural operator so pixels follow UV coverage rather than image XY fill.

   Uncovered texels are left unchanged.
   UV values are unsigned fixed-point: 0 = 0.0, GV3_UV_ONE = 1.0 inclusive.
   Triangle winding must be counter-clockwise (positive signed UV area).
   Clockwise triangles are inverted and fail closed. Zero-area is degenerate.

   This is not a UV painter, Workshop exporter, Skin Studio, or generative art engine.
   Parent CMake/Mind wiring is required before canonical genesis.exe can expose these APIs.
*/
#ifndef GV3_UVTEX_H
#define GV3_UVTEX_H
#include "gv3_texture.h"

enum {
    GV3_UV_OK = 1,
    GV3_UV_INVALID = -1,
    GV3_UV_CAPACITY = -2,
    GV3_UV_UNSUPPORTED = -4,
    GV3_UV_OOM = -5,
    GV3_UV_DEGENERATE = -6,
    GV3_UV_INVERTED = -7
};

enum {
    GV3_UV_SHIFT = 16,
    GV3_UV_ONE = 65536,
    GV3_UV_MAX_VERTS = 4096
};

typedef struct {
    u32 u;
    u32 v;
} Gv3UvPt;

typedef struct {
    u32 u0;
    u32 v0;
    u32 u1;
    u32 v1;
} Gv3UvRect;

int gv3_uvtex_op_supported(u32 op);

/* Documented texel-center UV and UV-to-pixel maps used by independent checks.
   Texel (x,y) samples u = (2*x+1)*GV3_UV_ONE / (2*w), v similarly.
   Pattern pixel = min(dim-1, (uv * dim) / GV3_UV_ONE); uv==GV3_UV_ONE maps to dim-1.
*/
int gv3_uvtex_texel_uv(u32 w, u32 h, u32 x, u32 y, u32 *u, u32 *v);
int gv3_uvtex_uv_to_pixel(u32 dim, u32 uv, u32 *pix);

/* Axis-aligned UV island. Requires u0 < u1, v0 < v1, all coords in 0..GV3_UV_ONE.
   Texel centers inside the closed rectangle are covered.
*/
int gv3_uvtex_rect(Gv3TexBuf *b, const Gv3UvRect *island, u32 op, u32 seed, u32 p0, u32 p1);

/* Indexed UV triangle. Indices must be < nverts and nverts in 1..GV3_UV_MAX_VERTS.
   Covered texel centers include triangle edges.
*/
int gv3_uvtex_triangle(Gv3TexBuf *b, const Gv3UvPt *verts, u32 nverts, u32 i0, u32 i1, u32 i2,
                       u32 op, u32 seed, u32 p0, u32 p1);

#endif
