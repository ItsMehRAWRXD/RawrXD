/* CPU software photoreal-oriented renderer core for GPPR.
   Kernel32 only, no CRT. Integer software ray march of a bounded local
   test scene: heightfield coast, water plane, and ruin columns.

   Reuses gv3_light integer Lambert, shade, rig validation, isqrt, and
   soft-shadow basis. Does not rewrite gv3_light.

   Photoreal-oriented appearance only. Does not claim reference-image
   quality, unrestricted 3D, GPU backends, or product-path wiring.

   Fail closed:
     Invalid camera, mode, lights, or framebuffer -> GPPR_INVALID
     Oversize buffers -> GPPR_CAPACITY
     Unknown mode or flags -> GPPR_UNSUPPORTED
     VirtualAlloc failure -> GPPR_OOM
*/
#ifndef GV3_GPPR_RENDER_H
#define GV3_GPPR_RENDER_H
#include "gv3_light.h"

enum {
    GPPR_OK = 1,
    GPPR_INVALID = -1,
    GPPR_CAPACITY = -2,
    GPPR_UNSUPPORTED = -4,
    GPPR_OOM = -5,
    GPPR_IO = -6
};

enum {
    GPPR_MODE_PREDICTIVE = 1,
    GPPR_MODE_REALTIME = 2
};

enum {
    GPPR_FX_WATER = 1,
    GPPR_FX_SHADOW = 2,
    GPPR_FX_FOG = 4,
    GPPR_FX_DEFAULT = 7
};

enum {
    GPPR_MAX_DIM = 1024,
    GPPR_MAX_PIXELS = 1048576,
    GPPR_BPP_RGB = 3,
    GPPR_HF_N = 48,
    GPPR_HF_CELL = 12,
    GPPR_MAX_COL = 32,
    GPPR_COORD_LIM = 4096,
    GPPR_PATH = 260
};

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
} GpprFb;

typedef struct {
    i64 ox;
    i64 oy;
    i64 oz;
    i64 focal;
    i64 cx;
    i64 cy;
} GpprCam;

typedef struct {
    u32 seed;
    u32 mode;
    u32 fx;
    u32 w;
    u32 h;
    GpprCam cam;
} GpprRenderReq;

typedef struct {
    u32 seed;
    u32 water_y;
    u32 ncol;
    u8 height[GPPR_HF_N * GPPR_HF_N];
    i64 col[GPPR_MAX_COL][6];
    u32 cr[GPPR_MAX_COL];
    u32 cg[GPPR_MAX_COL];
    u32 cb[GPPR_MAX_COL];
    u64 fingerprint;
} GpprWorld;

int gv3_gppr_mode_supported(u32 mode);
int gv3_gppr_fx_supported(u32 fx);

int gv3_gppr_fb_create(GpprFb *b, u32 w, u32 h);
void gv3_gppr_fb_destroy(GpprFb *b);
int gv3_gppr_fb_pixel(const GpprFb *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl);

int gv3_gppr_default_cam(GpprCam *cam, u32 w, u32 h);
int gv3_gppr_world_generate(u32 seed, GpprWorld *world);
u32 gv3_gppr_geom_mesh_in_renderer(void);
u32 gv3_gppr_mat_maps_in_renderer(void);

int gv3_gppr_render_scene(GpprFb *b, const GpprRenderReq *req);
int gv3_gppr_render_world(GpprFb *b, const GpprWorld *world, const GpprRenderReq *req);

int gv3_gppr_write_bmp(const char *path, const GpprFb *b);
int gv3_gppr_write_ppm(const char *path, const GpprFb *b);
int gv3_gppr_read_bmp(const char *path, GpprFb *b);

int gv3_gppr_frame_sha256(const GpprFb *b, u8 *out32);
u64 gv3_gppr_frame_fnv64(const GpprFb *b);
int gv3_gppr_pixel_diff(const GpprFb *a, const GpprFb *c, u32 *ndiff, u32 *sumabs);

#endif
