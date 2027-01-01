/* Bounded graphics, geometry and shader intelligence. Kernel32 only, no CRT.
   Parent Mind wiring includes this header. gv3.h is intentionally unchanged.

   Supported shader dialect is gv3.mat only (unlit, lambert).
   Unknown dialects fail closed. Generative artwork requests abstain.
   Color conversions use integer Rec.601 luma and integer HSV.
   Geometry evaluates integer 2D affine maps.
*/
#ifndef GV3_VISION_IR_H
#define GV3_VISION_IR_H
#include "gv3.h"

enum {
    GV3_VIS_OK = 1,
    GV3_VIS_UNKNOWN = 0,
    GV3_VIS_INVALID = -1,
    GV3_VIS_CAPACITY = -2,
    GV3_VIS_ABSTAIN = -3,
    GV3_VIS_UNSUPPORTED = -4
};

enum { GV3_SHD_NONE = 0, GV3_SHD_UNLIT = 1, GV3_SHD_LAMBERT = 2 };

typedef struct {
    u32 dialect;
    u32 albedo_r, albedo_g, albedo_b;
    u32 opacity;
    u32 roughness;
    u32 parsed;
    char name[32];
} Gv3ShaderMat;

int gv3_shader_parse(const char *text, Gv3ShaderMat *out);
int gv3_shader_eval(const Gv3ShaderMat *mat, u32 intensity, u32 *r, u32 *g, u32 *b);
int gv3_geom_affine_i64(i64 x, i64 y, i64 a, i64 b, i64 c, i64 d, i64 tx, i64 ty, i64 *ox, i64 *oy);
int gv3_geom_eval_desc(const char *text, i64 *ox, i64 *oy);
int gv3_color_luma(u32 r, u32 g, u32 b, u32 *y);
int gv3_color_rgb_to_hsv(u32 r, u32 g, u32 b, u32 *h, u32 *s, u32 *v);
int gv3_color_rgb_to_ycbcr(u32 r, u32 g, u32 b, u32 *y, u32 *cb, u32 *cr);
int gv3_vision_graphics_ask(const char *text, char *answer, u32 cap);

#endif
