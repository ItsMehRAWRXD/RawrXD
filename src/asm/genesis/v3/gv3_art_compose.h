/* Original layered visual composition. Kernel32 only, no CRT.
   Self-contained RGB8/GRAY8 buffers with runtime-checked dimensions.
   Does not include or depend on gv3_texture dimension macros.

   Integer value-noise and fractal detail only. Unknown blend modes,
   mismatched layer sizes, and oversize buffers fail closed.
   Mask 0 leaves the destination pixel unchanged.

   This is not a generative art engine, UV painter, Workshop exporter, or skin studio.
   Parent wiring of these sources is required before canonical genesis.exe can expose them.
*/
#ifndef GV3_ART_COMPOSE_H
#define GV3_ART_COMPOSE_H
#include "gv3.h"

enum {
    GV3_CMP_OK = 1,
    GV3_CMP_INVALID = -1,
    GV3_CMP_CAPACITY = -2,
    GV3_CMP_UNSUPPORTED = -4,
    GV3_CMP_OOM = -5
};

enum {
    GV3_CMP_MAX_DIM = 256,
    GV3_CMP_MAX_PIXELS = 65536,
    GV3_CMP_BPP_GRAY = 1,
    GV3_CMP_BPP_RGB = 3,
    GV3_CMP_OCTAVES = 4,
    GV3_CMP_BASE_CELL = 16
};

enum {
    GV3_CMP_BLEND_OVER = 1,
    GV3_CMP_BLEND_MUL = 2,
    GV3_CMP_BLEND_ADD = 3
};

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
} Gv3ArtBuf;

typedef struct {
    u32 w;
    u32 h;
    u32 bytes;
    u8 *px;
    u32 owned;
} Gv3ArtMask;

int gv3_art_create(Gv3ArtBuf *b, u32 w, u32 h, u32 bpp);
void gv3_art_destroy(Gv3ArtBuf *b);

/* Non-owning wrap of an existing RGB8 plane. nbytes must equal w*h*3.
   Dimensions are checked at runtime against this module's limits. */
int gv3_art_bind_rgb(Gv3ArtBuf *b, u8 *px, u32 w, u32 h, u32 nbytes);

int gv3_art_fill_rgb(Gv3ArtBuf *b, u32 r, u32 g, u32 bl);
int gv3_art_pixel(const Gv3ArtBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl);
int gv3_art_set_pixel(Gv3ArtBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl);
int gv3_art_fnv64(const Gv3ArtBuf *b, u64 *out);

int gv3_art_mask_create(Gv3ArtMask *m, u32 w, u32 h);
void gv3_art_mask_destroy(Gv3ArtMask *m);
int gv3_art_mask_fill(Gv3ArtMask *m, u32 v);
int gv3_art_mask_sample(const Gv3ArtMask *m, u32 x, u32 y, u32 *v);

/* Inclusive integer rectangle. Covered samples receive 255; others 0. */
int gv3_art_mask_rect(Gv3ArtMask *m, u32 x0, u32 y0, u32 x1, u32 y1);

/* Disk centered at (cx,cy) with integer radius. Covered if dx*dx+dy*dy <= r*r. */
int gv3_art_mask_disk(Gv3ArtMask *m, u32 cx, u32 cy, u32 r);

/* Documented integer generators used by independent pixel checks.
   hash2 mixes seed and signed lattice coordinates.
   value_noise uses lattice hash and bilinear lerp in 0..255; cell in 1..64.
   fractal_detail sums GV3_CMP_OCTAVES octaves with weights 8,4,2,1 and
   cells 16,8,4,2. Color map: r=n, g=min(255,(n*3+64)/4), b=192-n/4.
*/
u32 gv3_art_hash2(u32 seed, i64 x, i64 y);
u32 gv3_art_value_noise(u32 seed, u32 cell, u32 x, u32 y);
u32 gv3_art_fractal_detail(u32 seed, u32 x, u32 y);
int gv3_art_eval_detail_rgb(u32 seed, u32 x, u32 y, u32 *r, u32 *g, u32 *bl);
int gv3_art_fill_fractal(Gv3ArtBuf *b, u32 seed);

/* dest = blend(dest, src, mask, opacity). opacity and mask are 0..255.
   Coverage 0 leaves dest unchanged. src, dest and mask must share w/h.
   dest and src must be RGB8. */
int gv3_art_compose(Gv3ArtBuf *dest, const Gv3ArtBuf *src, const Gv3ArtMask *mask,
                    u32 blend, u32 opacity);

#endif
