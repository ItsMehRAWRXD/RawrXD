/* Original integer lighting, contact shadows, and perspective. Kernel32 only, no CRT.
   Self-contained RGB8 buffers. Ambient plus directional Lambert lighting, hard
   or soft contact shadows on a ground plane, and pinhole perspective of a
   bounded set of spheres and axis-aligned boxes.

   Does not include gv3_shape, gv3_scene, gv3_texture, or gv3_art_compose.
   Does not copy Workshop skins. Does not claim high-quality generative artwork.
   Parent Mind wiring is required before canonical genesis.exe can expose this.

   Fail closed:
     Invalid lights (zero direction, channel or intensity above 255) -> GV3_LIGHT_INVALID
     Oversize buffers or too many shapes -> GV3_LIGHT_CAPACITY
     Unknown shadow, shape, or ground modes -> GV3_LIGHT_UNSUPPORTED
     Degenerate camera, shapes, or coordinates -> GV3_LIGHT_INVALID
*/
#ifndef GV3_LIGHT_H
#define GV3_LIGHT_H
#include "gv3.h"

enum {
    GV3_LIGHT_OK = 1,
    GV3_LIGHT_INVALID = -1,
    GV3_LIGHT_CAPACITY = -2,
    GV3_LIGHT_UNSUPPORTED = -4,
    GV3_LIGHT_OOM = -5
};

enum {
    GV3_LIGHT_SHADOW_NONE = 0,
    GV3_LIGHT_SHADOW_HARD = 1,
    GV3_LIGHT_SHADOW_SOFT = 2
};

enum {
    GV3_LIGHT_SHAPE_NONE = 0,
    GV3_LIGHT_SHAPE_SPHERE = 1,
    GV3_LIGHT_SHAPE_BOX = 2
};

enum {
    GV3_LIGHT_GROUND_OFF = 0,
    GV3_LIGHT_GROUND_ON = 1
};

enum {
    GV3_LIGHT_HIT_NONE = 0,
    GV3_LIGHT_HIT_GROUND = 1,
    GV3_LIGHT_HIT_SPHERE = 2,
    GV3_LIGHT_HIT_BOX = 3
};

enum {
    GV3_LIGHT_MAX_DIM = 4096,
    GV3_LIGHT_MAX_PIXELS = 16777216,
    GV3_LIGHT_BPP_RGB = 3,
    GV3_LIGHT_MAX_SHAPES = 16,
    GV3_LIGHT_COORD_LIM = 4096,
    GV3_LIGHT_MAX_RADIUS = 1024,
    GV3_LIGHT_MAX_FOCAL = 4096,
    GV3_LIGHT_MAX_SOFT = 8,
    GV3_LIGHT_SOFT_SAMPLES = 9
};

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
} Gv3LightBuf;

/* Integer pinhole camera. Eye (ox,oy,oz). Pixel ray:
     dx = px - cx
     dy = cy - py
     dz = focal
   Screen y grows downward. focal must be 1..GV3_LIGHT_MAX_FOCAL.
*/
typedef struct {
    i64 ox;
    i64 oy;
    i64 oz;
    i64 focal;
    i64 cx;
    i64 cy;
} Gv3LightCam;

/* Ambient intensity 0..255. Directional (lx,ly,lz) points toward the light
   and must be nonzero. dir is 0..255. Light color channels 0..255.
   SHADOW_NONE / HARD / SOFT. Unknown shadow modes fail closed.
   SOFT uses soft_r in 1..GV3_LIGHT_MAX_SOFT. HARD and NONE ignore soft_r.
*/
typedef struct {
    u32 amb;
    i64 lx;
    i64 ly;
    i64 lz;
    u32 dir;
    u32 lr;
    u32 lg;
    u32 lb;
    u32 shadow;
    u32 soft_r;
} Gv3LightRig;

/* SPHERE: center (x,y,z), radius r in 1..GV3_LIGHT_MAX_RADIUS.
   BOX: inclusive AABB (x,y,z)..(x1,y1,z1) with positive volume.
   Albedo channels 0..255. Unknown kinds fail closed.
*/
typedef struct {
    u32 kind;
    i64 x;
    i64 y;
    i64 z;
    i64 r;
    i64 x1;
    i64 y1;
    i64 z1;
    u32 ar;
    u32 ag;
    u32 ab;
} Gv3LightShape;

typedef struct {
    Gv3LightCam cam;
    Gv3LightRig rig;
    u32 ground;
    i64 gy;
    u32 gr;
    u32 gg;
    u32 gb;
    u32 bg_r;
    u32 bg_g;
    u32 bg_b;
    u32 nshape;
    Gv3LightShape shape[GV3_LIGHT_MAX_SHAPES];
} Gv3LightScene;

typedef struct {
    u32 hit;
    u32 shape;
    i64 px;
    i64 py;
    i64 pz;
    i64 nx;
    i64 ny;
    i64 nz;
    u32 r;
    u32 g;
    u32 b;
    u32 vis;
    u32 lambert;
} Gv3LightHit;

int gv3_light_shadow_supported(u32 mode);
int gv3_light_shape_supported(u32 kind);
int gv3_light_ground_supported(u32 mode);

int gv3_light_create(Gv3LightBuf *b, u32 w, u32 h);
void gv3_light_destroy(Gv3LightBuf *b);
int gv3_light_bind_rgb(Gv3LightBuf *b, u8 *px, u32 w, u32 h, u32 nbytes);
int gv3_light_fill_rgb(Gv3LightBuf *b, u32 r, u32 g, u32 bl);
int gv3_light_pixel(const Gv3LightBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl);
int gv3_light_set_pixel(Gv3LightBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl);
int gv3_light_fnv64(const Gv3LightBuf *b, u64 *out);

/* Documented integer helpers used by independent pixel checks. */
u64 gv3_light_isqrt(u64 n);
int gv3_light_validate_rig(const Gv3LightRig *rig);
int gv3_light_validate_scene(const Gv3LightScene *sc);
int gv3_light_project(const Gv3LightCam *cam, i64 x, i64 y, i64 z, i64 *sx, i64 *sy);
int gv3_light_lambert(i64 nx, i64 ny, i64 nz, i64 lx, i64 ly, i64 lz, u32 *out);
int gv3_light_shade(u32 ar, u32 ag, u32 ab, u32 amb, u32 dir, u32 lambert, u32 vis, u32 lr, u32 lg,
                    u32 lb, u32 *r, u32 *g, u32 *bl);

/* Soft-shadow basis, documented:
     axis starts as (1,0,0). If abs(ly)<abs(lx) and abs(ly)<=abs(lz), axis is
     (0,1,0). Else if abs(lz)<abs(lx) and abs(lz)<abs(ly), axis is (0,0,1).
     U = L x axis, V = L x U
     um = max(1, max abs component of U); vm likewise
     U' = trunc(U * 64 / um); V' = trunc(V * 64 / vm)
     For sample (sx,sy) in {-1,0,1} x {-1,0,1}:
       D = L*64 + sx*soft_r*U' + sy*soft_r*V'
     Visibility vis = trunc(clear_count * 255 / 9).
     HARD uses a single ray along L. NONE uses vis=255.
*/
int gv3_light_soft_basis(i64 lx, i64 ly, i64 lz, i64 *ux, i64 *uy, i64 *uz, i64 *vx, i64 *vy, i64 *vz);

int gv3_light_trace(const Gv3LightScene *sc, u32 px, u32 py, Gv3LightHit *hit);
int gv3_light_render(Gv3LightBuf *b, const Gv3LightScene *sc);

#endif
