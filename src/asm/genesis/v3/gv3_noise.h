/* Original procedural detail and advanced integer noise. Kernel32 only, no CRT.
   Integer RGB8/GRAY8 buffers allocated with VirtualAlloc at the requested size.
   Deterministic value noise, gradient-style noise, fBm octaves, ridged
   multifractal, and domain-warped fBm. Independent of gv3_art_compose.

   Unknown operators, unsupported channel layouts, invalid cell/octave
   parameters, overflow, oversize buffers, and VirtualAlloc failure fail closed.

   This is not a generative art engine, UV painter, Workshop exporter, or skin studio.
   Parent wiring of these sources is required before canonical genesis.exe can expose them.
   High-quality artwork and Mind wiring are not claimed.
*/
#ifndef GV3_NOISE_H
#define GV3_NOISE_H
#include "gv3.h"

enum {
    GV3_NOISE_OK = 1,
    GV3_NOISE_INVALID = -1,
    GV3_NOISE_CAPACITY = -2,
    GV3_NOISE_UNSUPPORTED = -4,
    GV3_NOISE_OOM = -5
};

enum {
    GV3_NOISE_OP_NONE = 0,
    GV3_NOISE_OP_VALUE = 1,
    GV3_NOISE_OP_GRADIENT = 2,
    GV3_NOISE_OP_FBM = 3,
    GV3_NOISE_OP_RIDGED = 4,
    GV3_NOISE_OP_WARP = 5
};

enum {
    GV3_NOISE_MAX_DIM = 4096,
    GV3_NOISE_MAX_PIXELS = 16777216,
    GV3_NOISE_BPP_GRAY = 1,
    GV3_NOISE_BPP_RGB = 3,
    GV3_NOISE_MIN_CELL = 1,
    GV3_NOISE_MAX_CELL = 64,
    GV3_NOISE_MAX_OCTAVES = 8
};

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
} Gv3NoiseBuf;

int gv3_noise_op_supported(u32 op);
int gv3_noise_create(Gv3NoiseBuf *b, u32 w, u32 h, u32 bpp);
void gv3_noise_destroy(Gv3NoiseBuf *b);
int gv3_noise_fill(Gv3NoiseBuf *b, u32 op, u32 seed, u32 p0, u32 p1);
int gv3_noise_pixel(const Gv3NoiseBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl);
int gv3_noise_fnv64(const Gv3NoiseBuf *b, u64 *out);

/* Documented integer generators used by independent pixel checks.
   Coordinates are signed pixel indices so domain warp may sample outside
   the canvas. Cell must be in 1..64. Octaves must be in 1..8.

   hash2 mixes seed and signed lattice coordinates. Mixer is local to this
   module and is not gv3_tex_hash2 or gv3_art_hash2.

   VALUE: lattice hash & 255, bilinear cell-space weights
     fx = floor_mod(x, cell), fy = floor_mod(y, cell)
     w00=(cell-fx)*(cell-fy), w10=fx*(cell-fy), w01=(cell-fx)*fy, w11=fx*fy
     n = (v00*w00 + v10*w10 + v01*w01 + v11*w11) / (cell*cell)

   GRADIENT: 8-way signed gradient from hash&7
     0:(1,0) 1:(-1,0) 2:(0,1) 3:(0,-1) 4:(1,1) 5:(1,-1) 6:(-1,1) 7:(-1,-1)
     Q8 offset t = (floor_mod * 256) / cell
     fade(t) = ((t*t)/256) * (768-2*t) / 256 for t in 0..255
     corner dots use Q8 offsets; bilinear lerp in Q8
     map: clamp n to [-256,256], then (n+256)*255/512

   FBM: octaves of GRADIENT, base cell p0, octave count p1.
     nseed = seed + oct * 0x9E3779B9u, weight starts 128 and halves,
     cell halves while > 1, result = acc / sumw.

   RIDGED: octaves of ridge(GRADIENT), ridge(n)=0 if |n-128|>=128 else
     255-2*|n-128|. Same octave schedule as FBM.

   WARP: ox = VALUE(seed^0x51ED51EDu), oy = VALUE(seed^0xA17A17A1u)
     dx = ox-128, dy = oy-128
     sx = x + floor((dx*cell)/128), sy = y + floor((dy*cell)/128)
     n = FBM(seed, cell, octaves, sx, sy)

   fill p0/p1:
     VALUE, GRADIENT: p0=cell, p1 unused
     FBM, RIDGED, WARP: p0=cell, p1=octaves

   RGB8 color map (distinct from other genesis modules):
     r = n, g = (n*5+80)/6, b = 220 - n/5, each clamped to 0..255
   GRAY8 stores the scalar noise sample n.
*/
u32 gv3_noise_hash2(u32 seed, i64 x, i64 y);
u32 gv3_noise_value(u32 seed, u32 cell, i64 x, i64 y);
u32 gv3_noise_gradient(u32 seed, u32 cell, i64 x, i64 y);
u32 gv3_noise_fbm(u32 seed, u32 cell, u32 octaves, i64 x, i64 y);
u32 gv3_noise_ridged(u32 seed, u32 cell, u32 octaves, i64 x, i64 y);
u32 gv3_noise_warp(u32 seed, u32 cell, u32 octaves, i64 x, i64 y);
int gv3_noise_eval(u32 op, u32 seed, u32 p0, u32 p1, i64 x, i64 y, u32 *n);
int gv3_noise_map_rgb(u32 n, u32 *r, u32 *g, u32 *bl);

#endif
