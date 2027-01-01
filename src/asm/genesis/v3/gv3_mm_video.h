/* Bounded multimodal video frame sequence and temporal change recovery.
   Kernel32 only, no CRT. Integer proxies only.

   Represents a short RGB8 frame sequence, synthesizes a moving blob, and
   recovers centroid displacement between the first and last frames.

   This is not a video codec, not photorealistic generation, and not a
   general video understanding model. Parent wiring is not part of this
   package.

   Fail closed:
     Null, empty, or oversize sequences -> GV3_MM_VID_INVALID / CAPACITY
     Missing blob on a required frame -> GV3_MM_VID_REJECT
     Dimension mismatch across frames -> GV3_MM_VID_INVALID
*/
#ifndef GV3_MM_VIDEO_H
#define GV3_MM_VIDEO_H
#include "gv3_mm_image.h"

enum {
    GV3_MM_VID_OK = 1,
    GV3_MM_VID_UNKNOWN = 0,
    GV3_MM_VID_INVALID = -1,
    GV3_MM_VID_CAPACITY = -2,
    GV3_MM_VID_UNSUPPORTED = -4,
    GV3_MM_VID_OOM = -5,
    GV3_MM_VID_REJECT = -9
};

enum {
    GV3_MM_VID_MAX_FRAMES = 8,
    GV3_MM_VID_BLOB = 6
};

enum {
    GV3_MM_VID_DIR_NONE = 0,
    GV3_MM_VID_DIR_LEFT = 1,
    GV3_MM_VID_DIR_RIGHT = 2,
    GV3_MM_VID_DIR_STILL = 3
};

typedef struct {
    u32 nframes;
    u32 w;
    u32 h;
    Gv3MmRaster frames[GV3_MM_VID_MAX_FRAMES];
} Gv3MmVideo;

typedef struct {
    u32 nframes;
    u32 blob_found_first;
    u32 blob_found_last;
    i64 cx0;
    i64 cy0;
    i64 cx1;
    i64 cy1;
    i64 dx;
    i64 dy;
    u32 direction;
    u32 changed;
} Gv3MmVidChange;

int gv3_mm_vid_clear(Gv3MmVideo *v);
void gv3_mm_vid_destroy(Gv3MmVideo *v);
int gv3_mm_vid_create(Gv3MmVideo *v, u32 nframes, u32 w, u32 h);

/* Bounded synthesis: red square blob starts near the left and steps right. */
int gv3_mm_vid_synth_moving_blob(Gv3MmVideo *v, u32 nframes, u32 w, u32 h);

int gv3_mm_vid_blob_centroid(const Gv3MmRaster *r, i64 *cx, i64 *cy, u32 *n_out);
int gv3_mm_vid_recover_change(const Gv3MmVideo *v, Gv3MmVidChange *out);
int gv3_mm_vid_save_frame_ppm(const Gv3MmVideo *v, u32 index, const char *path);

#endif
