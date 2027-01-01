/* Original procedural texture synthesis. Kernel32 only, no CRT.
   Integer RGB8/GRAY8 buffers allocated with VirtualAlloc at the requested size.
   Original pattern operators only.
   Unknown operators, unsupported channel layouts, overflow, oversize buffers,
   and VirtualAlloc failure fail closed.

   This is not a generative art engine, UV painter, Workshop exporter, or skin studio.
   Parent wiring of these sources is required before canonical genesis.exe can expose them.
*/
#ifndef GV3_TEXTURE_H
#define GV3_TEXTURE_H
#include "gv3.h"

enum {
    GV3_TEX_OK = 1,
    GV3_TEX_INVALID = -1,
    GV3_TEX_CAPACITY = -2,
    GV3_TEX_UNSUPPORTED = -4,
    GV3_TEX_OOM = -5
};

enum {
    GV3_TEX_OP_NONE = 0,
    GV3_TEX_OP_SOLID = 1,
    GV3_TEX_OP_CHECKER = 2,
    GV3_TEX_OP_STRIPES = 3,
    GV3_TEX_OP_GRADIENT = 4,
    GV3_TEX_OP_VALUE_NOISE = 5
};

enum {
    GV3_TEX_MAX_DIM = 4096,
    GV3_TEX_MAX_PIXELS = 16777216,
    GV3_TEX_BPP_GRAY = 1,
    GV3_TEX_BPP_RGB = 3
};

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
} Gv3TexBuf;

int gv3_tex_op_supported(u32 op);
int gv3_tex_create(Gv3TexBuf *b, u32 w, u32 h, u32 bpp);
void gv3_tex_destroy(Gv3TexBuf *b);
int gv3_tex_fill(Gv3TexBuf *b, u32 op, u32 seed, u32 p0, u32 p1);
int gv3_tex_pixel(const Gv3TexBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl);
int gv3_tex_fnv64(const Gv3TexBuf *b, u64 *out);

/* Documented integer generators used by independent pixel checks.
   Coordinates are pixel indices. Cell and period must be in 1..64.
   SOLID p0 is packed 0x00RRGGBB. CHECKER p1 is packed light color; dark is 0x00202020.
   STRIPES p1 is packed color A; color B is 0x00E8E0D0.
   VALUE_NOISE uses integer lattice hash and bilinear lerp in 0..255.
*/
u32 gv3_tex_hash2(u32 seed, i64 x, i64 y);
int gv3_tex_eval_op(u32 op, u32 seed, u32 p0, u32 p1, u32 w, u32 h, u32 x, u32 y, u32 *r, u32 *g, u32 *bl);

#endif
