/* Prompt-only HTML/SVG scene generation. Kernel32 only, no CRT.
   Grounds a textual request such as a flamingo riding a bicycle into an
   original vector scene, then emits well-formed SVG and wrapping HTML.

   The generator does not load illustrations, GIFs, templates, or chat SVG.
   Unknown or unsafe prompts abstain. Parent Mind wiring is not part of
   this package. B1-12 raster scoring remains in gv3_visual_eval.

   Fail closed:
     Empty/malformed prompt -> GV3_SVG_INVALID
     Copy/template/photoreal requests -> GV3_SVG_ABSTAIN
     Recognized but unsupported scene -> GV3_SVG_UNSUPPORTED
*/
#ifndef GV3_SVG_GEN_H
#define GV3_SVG_GEN_H
#include "gv3.h"

enum {
    GV3_SVG_OK = 1,
    GV3_SVG_UNKNOWN = 0,
    GV3_SVG_INVALID = -1,
    GV3_SVG_CAPACITY = -2,
    GV3_SVG_ABSTAIN = -3,
    GV3_SVG_UNSUPPORTED = -4,
    GV3_SVG_OOM = -5,
    GV3_SVG_IO = -6
};

enum {
    GV3_SVG_W = 256,
    GV3_SVG_H = 160,
    GV3_SVG_PATH = 260,
    GV3_SVG_REASON = 96,
    GV3_SVG_MAX_PROMPT = 512
};

typedef struct {
    int status;
    u32 w;
    u32 h;
    u32 named_flamingo;
    u32 named_bicycle;
    u32 named_wheels;
    u32 named_pedals;
    u32 named_riding;
    u8 *rgb;
    u32 rgb_bytes;
    char svg_path[GV3_SVG_PATH];
    char html_path[GV3_SVG_PATH];
    char ppm_path[GV3_SVG_PATH];
    char reason[GV3_SVG_REASON];
} Gv3SvgResult;

int gv3_svg_result_clear(Gv3SvgResult *r);
void gv3_svg_result_destroy(Gv3SvgResult *r);
int gv3_svg_from_prompt(const char *prompt, const char *out_dir, Gv3SvgResult *out);
int gv3_svg_fill_scene_from_prompt(const char *prompt, void *scene_out);

#endif
