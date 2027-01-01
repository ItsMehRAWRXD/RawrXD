/* Bounded multimodal image raster, feature extraction and structural Q&A.
   Kernel32 only, no CRT. Integer proxies only.

   Synthesizes or decodes a bounded RGB8/PPM raster, extracts color-region
   features, and answers a structural question (left-of, presence, counts).

   This is not a general vision model, not photorealistic generation, and
   not a cloud vision API. Parent CMake/Mind wiring is not part of this
   package. Procedural/UV texture modules are independent and unused here.

   Fail closed:
     Null, empty, oversize, or mismatched buffers -> GV3_MM_IMG_INVALID
     Non-P6 / non-RGB8 payload -> GV3_MM_IMG_UNSUPPORTED
     Oversize dimensions or file -> GV3_MM_IMG_CAPACITY
     Missing required regions for a structural question -> GV3_MM_IMG_REJECT
*/
#ifndef GV3_MM_IMAGE_H
#define GV3_MM_IMAGE_H
#include "gv3.h"

enum {
    GV3_MM_IMG_OK = 1,
    GV3_MM_IMG_UNKNOWN = 0,
    GV3_MM_IMG_INVALID = -1,
    GV3_MM_IMG_CAPACITY = -2,
    GV3_MM_IMG_UNSUPPORTED = -4,
    GV3_MM_IMG_OOM = -5,
    GV3_MM_IMG_MISSING = -6,
    GV3_MM_IMG_REJECT = -9
};

enum {
    GV3_MM_IMG_MAX_DIM = 64,
    GV3_MM_IMG_MAX_PIXELS = 4096,
    GV3_MM_IMG_BPP_RGB = 3,
    GV3_MM_IMG_MAX_FILE = 65536,
    GV3_MM_IMG_LABEL = 48,
    GV3_MM_IMG_REASON = 96
};

enum {
    GV3_MM_IMG_Q_RED_LEFT_OF_BLUE = 1,
    GV3_MM_IMG_Q_HAS_RED = 2,
    GV3_MM_IMG_Q_HAS_BLUE = 3,
    GV3_MM_IMG_Q_TWO_REGIONS = 4
};

enum {
    GV3_MM_IMG_ANS_NO = 0,
    GV3_MM_IMG_ANS_YES = 1
};

typedef struct {
    u32 w;
    u32 h;
    u32 bpp;
    u32 bytes;
    u8 *px;
    u32 owned;
} Gv3MmRaster;

typedef struct {
    u32 w;
    u32 h;
    u32 mean_r;
    u32 mean_g;
    u32 mean_b;
    u32 luma_min;
    u32 luma_max;
    u32 contrast;
    u32 n_red;
    u32 n_blue;
    u32 n_dark;
    u32 red_found;
    u32 blue_found;
    i64 red_cx;
    i64 red_cy;
    i64 blue_cx;
    i64 blue_cy;
    u32 red_xmin;
    u32 red_ymin;
    u32 red_xmax;
    u32 red_ymax;
    u32 blue_xmin;
    u32 blue_ymin;
    u32 blue_xmax;
    u32 blue_ymax;
    u64 fnv;
} Gv3MmImgFeat;

int gv3_mm_img_clear(Gv3MmRaster *r);
int gv3_mm_img_create(Gv3MmRaster *r, u32 w, u32 h);
void gv3_mm_img_destroy(Gv3MmRaster *r);
int gv3_mm_img_bind(Gv3MmRaster *r, u8 *px, u32 w, u32 h, u32 nbytes);
int gv3_mm_img_fill(Gv3MmRaster *r, u32 red, u32 green, u32 blue);
int gv3_mm_img_set(Gv3MmRaster *r, u32 x, u32 y, u32 red, u32 green, u32 blue);
int gv3_mm_img_get(const Gv3MmRaster *r, u32 x, u32 y, u32 *red, u32 *green, u32 *blue);
int gv3_mm_img_fnv64(const Gv3MmRaster *r, u64 *out);

/* Bounded procedural synthesis: dark field, red rect on the left, blue rect
   on the right. Not photorealistic generation. */
int gv3_mm_img_synth_two_blobs(Gv3MmRaster *r, u32 w, u32 h);

int gv3_mm_img_load_ppm_mem(const u8 *in, u32 n, Gv3MmRaster *out);
int gv3_mm_img_load_ppm_file(const char *path, Gv3MmRaster *out);
int gv3_mm_img_save_ppm_file(const Gv3MmRaster *r, const char *path);

int gv3_mm_img_extract(const Gv3MmRaster *r, Gv3MmImgFeat *feat);
int gv3_mm_img_ask(const Gv3MmImgFeat *feat, u32 qid, u32 *yes_out);
int gv3_mm_img_label(const Gv3MmImgFeat *feat, char *out, u32 cap);

#endif
