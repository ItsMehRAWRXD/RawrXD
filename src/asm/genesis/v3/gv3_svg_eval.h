/* Independent HTML/SVG structural and raster scoring. Kernel32 only, no CRT.
   Checks well-formed markup, named flamingo/bicycle parts, and pixel proxies
   for flamingo body/neck, two wheels, pedals, and riding spatial relations.

   A pink rectangle with labels is not a recognizable flamingo. Scores are
   engineering proxies, not a photoreal PASS.
*/
#ifndef GV3_SVG_EVAL_H
#define GV3_SVG_EVAL_H
#include "gv3.h"
#include "gv3_svg_gen.h"

enum {
    GV3_SVGE_OK = 1,
    GV3_SVGE_INVALID = -1,
    GV3_SVGE_CAPACITY = -2,
    GV3_SVGE_UNSUPPORTED = -4,
    GV3_SVGE_OOM = -5,
    GV3_SVGE_MISSING = -6,
    GV3_SVGE_MALFORMED = -7,
    GV3_SVGE_REJECT = -9,
    GV3_SVGE_UNVERIFIED = -10
};

typedef struct {
    int status;
    u32 well_formed;
    u32 named_flamingo;
    u32 named_bicycle;
    u32 named_wheels;
    u32 named_pedals;
    u32 flamingo_pixels;
    u32 neck_pixels;
    u32 wheel_rings;
    u32 pedal_hits;
    u32 riding_spatial;
    u32 rectangle_reject;
    u32 recognizable;
    u32 engineering_score;
    char reason[96];
} Gv3SvgScore;

int gv3_svg_eval_markup(const char *svg, const char *html, Gv3SvgScore *out);
int gv3_svg_eval_raster(const u8 *rgb, u32 w, u32 h, Gv3SvgScore *out);
int gv3_svg_eval_files(const char *svg_path, const char *html_path, const u8 *rgb, u32 w, u32 h,
                       Gv3SvgScore *out);

#endif
