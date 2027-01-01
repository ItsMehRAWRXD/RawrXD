/* Original integer material shading. Kernel32 only, no CRT.
   Self-contained RGB8 buffers with runtime-checked dimensions.
   Shades bounded matte, metal, and glass-like surfaces using original
   integer BRDF-style terms: diffuse, specular highlight, and roughness.

   Unknown materials, invalid parameters, zero-length vectors, colors
   above 255, oversize buffers, and VirtualAlloc failure fail closed.

   This is integer appearance shading, not photorealistic rendering,
   a Workshop skin, or a claim of Mind wiring.
   Parent wiring of these sources is required before canonical genesis.exe
   can expose them.
*/
#ifndef GV3_MATERIAL_H
#define GV3_MATERIAL_H
#include "gv3.h"

enum {
    GV3_MAT_OK = 1,
    GV3_MAT_INVALID = -1,
    GV3_MAT_CAPACITY = -2,
    GV3_MAT_UNSUPPORTED = -4,
    GV3_MAT_OOM = -5
};

enum {
    GV3_MAT_KIND_NONE = 0,
    GV3_MAT_KIND_MATTE = 1,
    GV3_MAT_KIND_METAL = 2,
    GV3_MAT_KIND_GLASS = 3
};

enum {
    GV3_MAT_MAX_DIM = 4096,
    GV3_MAT_MAX_PIXELS = 16777216,
    GV3_MAT_BPP_RGB = 3,
    GV3_MAT_COORD_LIM = 16384,
    GV3_MAT_Q8 = 256
};

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
} Gv3MatBuf;

/* Integer 3-vector. Components must satisfy |c| <= GV3_MAT_COORD_LIM. */
typedef struct {
    i64 x;
    i64 y;
    i64 z;
} Gv3MatVec;

/* Bounded material. kind is MATTE, METAL, or GLASS.
   albedo and roughness are 0..255. opacity is 0..255.
   MATTE and METAL ignore opacity for mixing and write opaque shaded RGB.
   GLASS mixes the shaded surface with the supplied background using
   opacity raised toward 255 by the integer Fresnel term.
*/
typedef struct {
    u32 kind;
    u32 albedo_r;
    u32 albedo_g;
    u32 albedo_b;
    u32 roughness;
    u32 opacity;
} Gv3Material;

/* Shared light, view, ambient, and background for a shade call.
   Light and view must be valid non-zero vectors.
   Color channels are 0..255.
*/
typedef struct {
    Gv3MatVec l;
    Gv3MatVec v;
    u32 light_r;
    u32 light_g;
    u32 light_b;
    u32 amb_r;
    u32 amb_g;
    u32 amb_b;
    u32 bg_r;
    u32 bg_g;
    u32 bg_b;
} Gv3MatLight;

int gv3_mat_kind_supported(u32 kind);
int gv3_mat_create(Gv3MatBuf *b, u32 w, u32 h);
void gv3_mat_destroy(Gv3MatBuf *b);

/* Non-owning wrap of an existing RGB8 plane. nbytes must equal w*h*3. */
int gv3_mat_bind_rgb(Gv3MatBuf *b, u8 *px, u32 w, u32 h, u32 nbytes);

int gv3_mat_fill_rgb(Gv3MatBuf *b, u32 r, u32 g, u32 bl);
int gv3_mat_pixel(const Gv3MatBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl);
int gv3_mat_set_pixel(Gv3MatBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl);
int gv3_mat_fnv64(const Gv3MatBuf *b, u64 *out);

int gv3_mat_params_ok(const Gv3Material *m);
int gv3_mat_light_ok(const Gv3MatLight *lit);

/* Documented integer helpers used by independent pixel checks.
   isqrt is floor(sqrt(x)).
   Normalize maps a valid vector to Q8:
     len = isqrt(x*x+y*y+z*z); qx = (x*256)/len with C toward-zero division.
*/
u32 gv3_mat_isqrt(u64 x);
int gv3_mat_norm_q8(const Gv3MatVec *in, Gv3MatVec *out);

/* Sphere sample normal at canvas pixel (x,y) for disk center (cx,cy),
   radius >= 1. Canvas y increases downward:
     nx = x - cx, ny = cy - y, d2 = nx*nx+ny*ny
     covered when d2 <= radius*radius
     nz = isqrt(radius*radius - d2)
     N = (nx, ny, nz)
   Uncovered samples fail closed with GV3_MAT_INVALID.
*/
int gv3_mat_sphere_normal(i64 cx, i64 cy, u32 radius, i64 x, i64 y, Gv3MatVec *n);

/* Documented BRDF-style terms, all 0..255 except exponents derived below.
   After Q8 normalize of N, L, V:
     ndotl = 0 if N·L <= 0 else min(255, (N·L)/256)
     ndotv = 0 if N·V <= 0 else min(255, (N·V)/256)
     H = L+V in Q8; if H is zero then ndoth = 0 else
     ndoth = 0 if N·H <= 0 else min(255, (N·H)/256)
   diffuse = ndotl
   exp = 2 + ((255-roughness)*46)/255
   spec starts at 255; repeat exp times: spec = (spec * ndoth) / 255
   fresnel = ((255-ndotv)*(255-ndotv))/255

   Kind coefficients (original integer weights):
     MATTE: k_diff=208, k_spec=24,  spec tint 255,255,255
     METAL: k_diff=28,  k_spec=230, spec tint = albedo
     GLASS: k_diff=12,  k_spec=180, spec tint 255,255,255
*/
int gv3_mat_terms(const Gv3Material *m, const Gv3MatVec *n, const Gv3MatVec *l,
                  const Gv3MatVec *v, u32 *ndotl, u32 *ndoth, u32 *ndotv,
                  u32 *diff, u32 *spec, u32 *fresnel, u32 *k_diff, u32 *k_spec);

/* Evaluate one shaded RGB8 sample. Documented combination:
     amb_c = (albedo_c * amb_c_in) / 255
     GLASS: amb_c = amb_c / 4
     diff_c = (albedo_c * light_c * diffuse * k_diff) / (255*255*255)
     spec_c = (tint_c * light_c * spec * k_spec) / (255*255*255)
     GLASS: spec_c = spec_c + ((255-spec_c)*fresnel)/255
     surf_c = min(255, amb_c + diff_c + spec_c)
     MATTE/METAL: out_c = surf_c
     GLASS:
       op_eff = opacity + ((255-opacity)*fresnel)/255
       out_c = (surf_c * op_eff + bg_c * (255-op_eff)) / 255
*/
int gv3_mat_eval(const Gv3Material *m, const Gv3MatVec *n, const Gv3MatLight *lit,
                 u32 *out_r, u32 *out_g, u32 *out_b);

/* Inclusive integer rectangle, order independent. Covered samples receive
   the evaluated color for the supplied constant normal. Uncovered canvas
   pixels are left unchanged. Fully clipped rectangles succeed without writes.
*/
int gv3_mat_shade_rect(Gv3MatBuf *b, const Gv3Material *m, const Gv3MatLight *lit,
                       const Gv3MatVec *n, i64 x0, i64 y0, i64 x1, i64 y1);

/* Filled integer disk. Each covered pixel uses gv3_mat_sphere_normal.
   Out-of-canvas samples are clipped. radius 0 fails closed.
*/
int gv3_mat_shade_disk(Gv3MatBuf *b, const Gv3Material *m, const Gv3MatLight *lit,
                       i64 cx, i64 cy, u32 radius);

#endif
