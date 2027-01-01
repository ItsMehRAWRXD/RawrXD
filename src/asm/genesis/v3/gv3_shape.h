/* Original integer geometric rasterization. Kernel32 only, no CRT.
   Self-contained RGB8 buffers with runtime-checked dimensions.
   Does not include or depend on gv3_texture or gv3_art_compose macros.

   Filled and stroked rectangles, circles, triangles, and thick lines.
   Pixel coverage uses only integer arithmetic. Out-of-canvas pixels are
   clipped and not written. Unknown kinds or modes, degenerate geometry,
   colors above 255, coordinates beyond GV3_SHAPE_COORD_LIM, oversize
   buffers, and VirtualAlloc failure fail closed.

   This is geometric rasterization, not a claim of general artwork.
   Parent wiring of these sources is required before canonical genesis.exe
   can expose them.
*/
#ifndef GV3_SHAPE_H
#define GV3_SHAPE_H
#include "gv3.h"

enum {
    GV3_SHAPE_OK = 1,
    GV3_SHAPE_INVALID = -1,
    GV3_SHAPE_CAPACITY = -2,
    GV3_SHAPE_UNSUPPORTED = -4,
    GV3_SHAPE_OOM = -5
};

enum {
    GV3_SHAPE_KIND_NONE = 0,
    GV3_SHAPE_KIND_RECT = 1,
    GV3_SHAPE_KIND_CIRCLE = 2,
    GV3_SHAPE_KIND_TRIANGLE = 3,
    GV3_SHAPE_KIND_LINE = 4
};

enum {
    GV3_SHAPE_MODE_FILL = 1,
    GV3_SHAPE_MODE_STROKE = 2
};

enum {
    GV3_SHAPE_MAX_DIM = 4096,
    GV3_SHAPE_MAX_PIXELS = 16777216,
    GV3_SHAPE_BPP_RGB = 3,
    GV3_SHAPE_MAX_THICK = 64,
    GV3_SHAPE_COORD_LIM = 16384
};

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
} Gv3ShapeBuf;

/* Integer shape descriptor.
   RECT fill/stroke: corners (x0,y0) and (x1,y1), order independent, inclusive.
   CIRCLE fill/stroke: center (x0,y0), outer radius x1 (must be >= 1).
   TRIANGLE fill/stroke: vertices (x0,y0), (x1,y1), (x2,y2); zero area fails.
   LINE stroke only: endpoints (x0,y0) and (x1,y1); FILL mode fails closed.
   STROKE thickness is 1..GV3_SHAPE_MAX_THICK. FILL ignores thickness.
   Color channels r,g,b are 0..255.
*/
typedef struct {
    u32 kind;
    u32 mode;
    i64 x0;
    i64 y0;
    i64 x1;
    i64 y1;
    i64 x2;
    i64 y2;
    u32 thickness;
    u32 r;
    u32 g;
    u32 b;
} Gv3Shape;

int gv3_shape_kind_supported(u32 kind);
int gv3_shape_mode_supported(u32 mode);
int gv3_shape_create(Gv3ShapeBuf *b, u32 w, u32 h);
void gv3_shape_destroy(Gv3ShapeBuf *b);

/* Non-owning wrap of an existing RGB8 plane. nbytes must equal w*h*3. */
int gv3_shape_bind_rgb(Gv3ShapeBuf *b, u8 *px, u32 w, u32 h, u32 nbytes);

int gv3_shape_fill_rgb(Gv3ShapeBuf *b, u32 r, u32 g, u32 bl);
int gv3_shape_pixel(const Gv3ShapeBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl);
int gv3_shape_set_pixel(Gv3ShapeBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl);
int gv3_shape_fnv64(const Gv3ShapeBuf *b, u64 *out);

/* Documented integer coverage used by independent pixel checks.
   Pixel centers are integer coordinates. Coverage is 1 or 0 in *hit.

   Filled RECT: min(x0,x1) <= x <= max(x0,x1) and min(y0,y1) <= y <= max(y0,y1).
   Stroked RECT thickness t: inside the filled rect, and not inside the
   inclusive inner rect inset by t. If the inset is empty, the whole rect
   is covered.

   Filled CIRCLE: dx*dx+dy*dy <= rad*rad.
   Stroked CIRCLE thickness t: inner = rad > t ? rad-t : 0;
   inner*inner <= dx*dx+dy*dy <= rad*rad.

   Filled TRIANGLE: vertices are ordered CCW; a sample is covered when all
   three edge functions are >= 0. Edge(a,b,p) = (bx-ax)*(py-ay)-(by-ay)*(px-ax).
   Zero signed area fails closed.

   LINE and stroked TRIANGLE thickness t: covered when the sample lies on
   any documented thick segment. For segment AB and sample P:
     AP = P-A, AB = B-A, len2 = AB·AB, dot = AP·AB, cross = AB.x*AP.y-AB.y*AP.x.
     If len2 == 0, covered iff AP·AP <= t*t.
     Else if dot < 0, covered iff AP·AP <= t*t.
     Else if dot > len2, covered iff BP·BP <= t*t.
     Else covered iff cross*cross <= t*t*len2.
*/
int gv3_shape_cover(const Gv3Shape *s, i64 x, i64 y, u32 *hit);

int gv3_shape_draw(Gv3ShapeBuf *b, const Gv3Shape *s);
int gv3_shape_rect(Gv3ShapeBuf *b, i64 x0, i64 y0, i64 x1, i64 y1, u32 mode, u32 thickness,
                   u32 r, u32 g, u32 bl);
int gv3_shape_circle(Gv3ShapeBuf *b, i64 cx, i64 cy, u32 radius, u32 mode, u32 thickness,
                     u32 r, u32 g, u32 bl);
int gv3_shape_triangle(Gv3ShapeBuf *b, i64 x0, i64 y0, i64 x1, i64 y1, i64 x2, i64 y2,
                       u32 mode, u32 thickness, u32 r, u32 g, u32 bl);
int gv3_shape_line(Gv3ShapeBuf *b, i64 x0, i64 y0, i64 x1, i64 y1, u32 thickness,
                   u32 r, u32 g, u32 bl);

#endif
