/* Original artistic style generation. Kernel32 only, no CRT.
   Renders RGB8 artwork from a bounded style spec: palette, stroke/geometry
   family, density, and contrast. Two distinct valid specs are intended to
   produce independently distinguishable images.

   Does not select a predefined bitmap. Does not copy Workshop skins.
   Does not claim general high-quality generative artwork or blind aesthetic
   scores. Parent Mind wiring is not part of this package.
   Parent wiring of these sources is required before canonical genesis.exe
   can expose them.

   Fail closed:
     Unknown palette or family -> GV3_STYLE_UNSUPPORTED
     Density 0, contrast 0, or values above 255 -> GV3_STYLE_INVALID
     Oversize buffers -> GV3_STYLE_CAPACITY
     Null, zero-size, or malformed buffers -> GV3_STYLE_INVALID
*/
#ifndef GV3_ART_STYLE_H
#define GV3_ART_STYLE_H
#include "gv3.h"

enum {
    GV3_STYLE_OK = 1,
    GV3_STYLE_INVALID = -1,
    GV3_STYLE_CAPACITY = -2,
    GV3_STYLE_UNSUPPORTED = -4,
    GV3_STYLE_OOM = -5
};

enum {
    GV3_STYLE_PAL_NONE = 0,
    GV3_STYLE_PAL_INK = 1,
    GV3_STYLE_PAL_EMBER = 2,
    GV3_STYLE_PAL_MOSS = 3,
    GV3_STYLE_PAL_DUSK = 4
};

enum {
    GV3_STYLE_FAM_NONE = 0,
    GV3_STYLE_FAM_LINE = 1,
    GV3_STYLE_FAM_DISK = 2,
    GV3_STYLE_FAM_CHEVRON = 3,
    GV3_STYLE_FAM_HATCH = 4
};

enum {
    GV3_STYLE_MAX_DIM = 256,
    GV3_STYLE_MAX_PIXELS = 65536,
    GV3_STYLE_BPP_RGB = 3
};

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
} Gv3StyleBuf;

/* Bounded style. palette and family must be a supported nonzero id.
   density and contrast are 1..255. density 0 or contrast 0 is contradictory.
   seed offsets the lattice and does not select a canned bitmap.
*/
typedef struct {
    u32 palette;
    u32 family;
    u32 density;
    u32 contrast;
    u32 seed;
} Gv3ArtStyleSpec;

int gv3_style_palette_supported(u32 palette);
int gv3_style_family_supported(u32 family);

/* Validate spec. Unknown palette/family -> UNSUPPORTED.
   Null spec, density 0, contrast 0, or density/contrast > 255 -> INVALID.
*/
int gv3_style_spec_check(const Gv3ArtStyleSpec *s);

int gv3_style_create(Gv3StyleBuf *b, u32 w, u32 h);
void gv3_style_destroy(Gv3StyleBuf *b);

/* Non-owning wrap of an existing RGB8 plane. nbytes must equal w*h*3. */
int gv3_style_bind_rgb(Gv3StyleBuf *b, u8 *px, u32 w, u32 h, u32 nbytes);

int gv3_style_fill_rgb(Gv3StyleBuf *b, u32 r, u32 g, u32 bl);
int gv3_style_pixel(const Gv3StyleBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl);
int gv3_style_set_pixel(Gv3StyleBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl);
int gv3_style_fnv64(const Gv3StyleBuf *b, u64 *out);

/* Documented integer generators used by independent pixel checks.

   Palettes (bg then fg), all channels 0..255:
     INK   bg 18,20,24     fg 228,232,236
     EMBER bg 28,12,8      fg 232,88,36
     MOSS  bg 10,22,14     fg 72,168,88
     DUSK  bg 14,12,32     fg 176,112,208

   cell = 8 + ((255 - density) * 24) / 255     density in 1..255
   stroke = 1 + cell / 8                       cell is then in 8..32
   ox = seed % cell
   oy = (seed / 17) % cell

   Contrast mix, per channel:
     fg >= bg: bg + ((fg - bg) * contrast) / 255
     fg <  bg: bg - ((bg - fg) * contrast) / 255
   Covered samples use the mixed fg. Uncovered samples use bg.

   Local lattice coordinates:
     sx = (x + ox) % cell
     sy = (y + oy) % cell

   LINE:    covered iff sx < stroke
   DISK:    cx = cy = cell / 2, rad = cell / 3 (at least 1)
            dx = |sx - cx|, dy = |sy - cy|
            covered iff dx*dx + dy*dy <= rad*rad
   CHEVRON: half = cell / 2
            m1 = sx + sy
            m2 = (cell - 1 - sx) + sy
            d1 = |m1 - half|, d2 = |m2 - half|
            covered iff d1 < stroke OR d2 < stroke
   HATCH:   covered iff sx < stroke OR sy < stroke
*/
int gv3_style_palette_rgb(u32 palette, u32 *bg_r, u32 *bg_g, u32 *bg_b,
                          u32 *fg_r, u32 *fg_g, u32 *fg_b);
u32 gv3_style_cell(u32 density);
u32 gv3_style_stroke(u32 cell);
int gv3_style_cover(const Gv3ArtStyleSpec *s, u32 x, u32 y, u32 *hit);
int gv3_style_eval_rgb(const Gv3ArtStyleSpec *s, u32 x, u32 y,
                       u32 *r, u32 *g, u32 *bl);

/* Fill dest from spec. dest must be a valid RGB8 buffer. Spec is checked
   with gv3_style_spec_check before any dest write. Unknown styles and
   contradictory specs fail closed and leave dest pixels unchanged.
*/
int gv3_style_render(Gv3StyleBuf *dest, const Gv3ArtStyleSpec *s);

#endif
