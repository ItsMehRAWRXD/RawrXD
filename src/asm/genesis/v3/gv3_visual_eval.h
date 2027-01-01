/* Independent visual quality evaluation against a structured visual spec.
   Kernel32 only, no CRT.

   Scores a generated RGB image with independent checks:
     dimensions, palette adherence, spatial relations, contrast and detail
     proxies, and originality versus a supplied reference.

   A byte-identical copy of the reference is rejected.
   Missing images, dimension or byte-size mismatch, and unsupported formats
   fail closed.

   engineering_score is the integer average of the independent proxy checks.
   It is not a blind human rating and must not be reported as 85/100.
   This module does not claim frontier artwork quality.
   Parent Mind wiring is not part of this package.

   Fail closed:
     Null, empty, or unusable buffers -> GV3_VE_INVALID
     Missing image or reference file -> GV3_VE_MISSING
     Image/spec or image/reference size mismatch -> GV3_VE_MISMATCH
     Non-P6 / non-RGB8 payload -> GV3_VE_UNSUPPORTED
     Oversize dimensions or file -> GV3_VE_CAPACITY
     Byte-identical reference copy -> GV3_VE_COPY
     Threshold failure after a completed score -> GV3_VE_REJECT
*/
#ifndef GV3_VISUAL_EVAL_H
#define GV3_VISUAL_EVAL_H
#include "gv3.h"

enum {
    GV3_VE_OK = 1,
    GV3_VE_UNKNOWN = 0,
    GV3_VE_INVALID = -1,
    GV3_VE_CAPACITY = -2,
    GV3_VE_UNSUPPORTED = -4,
    GV3_VE_OOM = -5,
    GV3_VE_MISSING = -6,
    GV3_VE_MISMATCH = -7,
    GV3_VE_COPY = -8,
    GV3_VE_REJECT = -9
};

enum {
    GV3_VE_FMT_NONE = 0,
    GV3_VE_FMT_RGB8 = 1,
    GV3_VE_FMT_PPM_P6 = 2,
    GV3_VE_FMT_UNSUPPORTED = 3
};

enum {
    GV3_VE_MAX_DIM = 256,
    GV3_VE_MAX_PIXELS = 65536,
    GV3_VE_BPP_RGB = 3,
    GV3_VE_MAX_PAL = 16,
    GV3_VE_MAX_OBJ = 8,
    GV3_VE_MAX_REL = 8,
    GV3_VE_MAX_FILE = 1048576,
    GV3_VE_REASON = 96
};

enum {
    GV3_VE_REL_NONE = 0,
    GV3_VE_REL_LEFT_OF = 1,
    GV3_VE_REL_RIGHT_OF = 2,
    GV3_VE_REL_ABOVE = 3,
    GV3_VE_REL_BELOW = 4,
    GV3_VE_REL_CENTER = 5,
    GV3_VE_REL_ON = 6,
    GV3_VE_REL_INSIDE = 7,
    GV3_VE_REL_BESIDE = 8
};

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
    u32 fmt;
} Gv3VeBuf;

typedef struct {
    u32 used;
    u32 r;
    u32 g;
    u32 b;
    u32 tol;
    u32 min_cover;
} Gv3VeObject;

typedef struct {
    u32 kind;
    u32 a;
    u32 b;
} Gv3VeRel;

typedef struct {
    u32 expect_w;
    u32 expect_h;
    u32 npal;
    u32 pal_r[GV3_VE_MAX_PAL];
    u32 pal_g[GV3_VE_MAX_PAL];
    u32 pal_b[GV3_VE_MAX_PAL];
    u32 pal_tol;
    u32 min_pal_hit;
    u32 min_contrast;
    u32 min_detail;
    u32 nobj;
    Gv3VeObject obj[GV3_VE_MAX_OBJ];
    u32 nrel;
    Gv3VeRel rel[GV3_VE_MAX_REL];
    u32 require_original;
    u32 min_orig_diff;
    u32 parsed;
} Gv3VeSpec;

typedef struct {
    u32 dim_score;
    u32 palette_score;
    u32 spatial_score;
    u32 contrast_score;
    u32 detail_score;
    u32 originality_score;
    u32 engineering_score;
    u32 accepted;
    u32 identical_copy;
    u32 pal_hit_pct;
    u32 luma_min;
    u32 luma_max;
    u32 contrast;
    u32 detail;
    u32 orig_diff_pct;
    u32 img_w;
    u32 img_h;
    u32 found[GV3_VE_MAX_OBJ];
    u32 cover[GV3_VE_MAX_OBJ];
    i64 cx[GV3_VE_MAX_OBJ];
    i64 cy[GV3_VE_MAX_OBJ];
    i64 xmin[GV3_VE_MAX_OBJ];
    i64 ymin[GV3_VE_MAX_OBJ];
    i64 xmax[GV3_VE_MAX_OBJ];
    i64 ymax[GV3_VE_MAX_OBJ];
    u32 rel_hit[GV3_VE_MAX_REL];
    u64 img_fnv;
    u64 ref_fnv;
    int status;
    char reason[GV3_VE_REASON];
} Gv3VeScore;

int gv3_ve_buf_clear(Gv3VeBuf *b);
int gv3_ve_buf_create(Gv3VeBuf *b, u32 w, u32 h);
void gv3_ve_buf_destroy(Gv3VeBuf *b);
int gv3_ve_buf_bind(Gv3VeBuf *b, u8 *px, u32 w, u32 h, u32 nbytes);
int gv3_ve_detect_format(const u8 *in, u32 n, u32 *fmt_out);
int gv3_ve_load_ppm_mem(const u8 *in, u32 n, Gv3VeBuf *out);
int gv3_ve_load_file(const char *path, Gv3VeBuf *out);
int gv3_ve_fnv64(const Gv3VeBuf *b, u64 *out);

int gv3_ve_spec_clear(Gv3VeSpec *s);
int gv3_ve_spec_set_dims(Gv3VeSpec *s, u32 w, u32 h);
int gv3_ve_spec_set_palette_gate(Gv3VeSpec *s, u32 pal_tol, u32 min_pal_hit);
int gv3_ve_spec_set_proxy_gate(Gv3VeSpec *s, u32 min_contrast, u32 min_detail);
int gv3_ve_spec_set_original_gate(Gv3VeSpec *s, u32 require_original, u32 min_orig_diff);
int gv3_ve_spec_add_pal(Gv3VeSpec *s, u32 r, u32 g, u32 b);
int gv3_ve_spec_add_obj(Gv3VeSpec *s, u32 r, u32 g, u32 b, u32 tol, u32 min_cover, u32 *id_out);
int gv3_ve_spec_add_rel(Gv3VeSpec *s, u32 kind, u32 a, u32 b);
int gv3_ve_spec_validate(Gv3VeSpec *s);

int gv3_ve_eval(const Gv3VeBuf *img, const Gv3VeSpec *spec, const Gv3VeBuf *ref, Gv3VeScore *out);
int gv3_ve_eval_files(const char *img_path, const Gv3VeSpec *spec, const char *ref_path, Gv3VeScore *out);
int gv3_ve_score_creature_ride(const Gv3VeBuf *img, Gv3VeScore *out);

#endif
