/* Bounded native multimodal ingestion for BigDaddyG2 BD06.
   Kernel32 only, no CRT.

   Reuses existing gv3_media decode/measure, gv3_vision_ir geometry,
   gv3_mm_* bounded raster/audio/video, GPWR cache/mesh, and GPPR BMP
   readers. This package does not replace those modules.

   Supported native payloads:
     Image: 24-bpp BMP (Genesis decoder), PPM P6, PNG, JPEG
     Audio: RIFF/WAVE PCM 8- or 16-bit
     Video: GV3V bounded frame container (not MP4/AVI)
     Geometry: Wavefront OBJ text, gv3.geom descriptors, GPPR mesh records

   Not claimed: photoreal vision, unrestricted 3D, speech recognition,
   general video codecs, Mind/IDE product-path wiring.

   Fail closed:
     Null, empty, truncated, or mismatched buffers -> GV3_BD_MM_INVALID
     Oversize file, dimension, frame, or mesh -> GV3_BD_MM_CAPACITY
     32-bpp BMP, MP4/AVI, or unknown magic -> GV3_BD_MM_UNSUPPORTED
     Missing required structure for a requested record -> GV3_BD_MM_REJECT
*/
#ifndef GV3_BD_MM_H
#define GV3_BD_MM_H
#include "gv3.h"
#include "gv3_media_sem.h"

enum {
    GV3_BD_MM_OK = 1,
    GV3_BD_MM_UNKNOWN = 0,
    GV3_BD_MM_INVALID = -1,
    GV3_BD_MM_CAPACITY = -2,
    GV3_BD_MM_UNSUPPORTED = -4,
    GV3_BD_MM_OOM = -5,
    GV3_BD_MM_IO = -6,
    GV3_BD_MM_REJECT = -9
};

enum {
    GV3_BD_MM_KIND_NONE = 0,
    GV3_BD_MM_KIND_IMAGE = 1,
    GV3_BD_MM_KIND_AUDIO = 2,
    GV3_BD_MM_KIND_VIDEO = 3,
    GV3_BD_MM_KIND_GEOM = 4
};

enum {
    GV3_BD_MM_MAX_FILE = 1048576,
    GV3_BD_MM_MAX_DIM = 256,
    GV3_BD_MM_MAX_PIXELS = 65536,
    GV3_BD_MM_MAX_FRAMES = 8,
    GV3_BD_MM_MAX_VERTS = 16384,
    GV3_BD_MM_MAX_FACES = 32768,
    GV3_BD_MM_LABEL = 48,
    GV3_BD_MM_PATH = 260
};

typedef struct {
    u32 kind;
    u32 media_kind;
    u32 width;
    u32 height;
    u32 frames;
    u32 bpp;
    u32 rate;
    u32 channels;
    u32 bits;
    u32 samples;
    u32 duration_ms;
    u32 rms;
    u32 peak;
    u32 zc;
    u32 mean_abs;
    u32 verts;
    u32 faces;
    u32 measured;
    u32 mm_feat;
    u32 onset_found;
    u32 onset;
    u32 change_found;
    i64 dx;
    i64 dy;
    i64 geom_ox;
    i64 geom_oy;
    u32 n_red;
    u32 n_blue;
    u32 mean_luma;
    u32 objects;
    u32 edges;
    u32 unique;
    u64 fnv;
    u8 sha256[32];
    char label[GV3_BD_MM_LABEL];
    Gv3MediaSem sem;
} Gv3BdMmRec;

int gv3_bd_mm_clear(Gv3BdMmRec *rec);
int gv3_bd_mm_kind_mem(const u8 *in, u32 n);
int gv3_bd_mm_ingest_mem(const u8 *in, u32 n, Gv3BdMmRec *out);
int gv3_bd_mm_ingest_file(const char *path, Gv3BdMmRec *out);
int gv3_bd_mm_ingest_image_mem(const u8 *in, u32 n, Gv3BdMmRec *out);
int gv3_bd_mm_ingest_audio_mem(const u8 *in, u32 n, Gv3BdMmRec *out);
int gv3_bd_mm_ingest_video_mem(const u8 *in, u32 n, Gv3BdMmRec *out);
int gv3_bd_mm_ingest_geom_mem(const u8 *in, u32 n, Gv3BdMmRec *out);
int gv3_bd_mm_ingest_gppr_bmp_file(const char *path, Gv3BdMmRec *out);
int gv3_bd_mm_ingest_gppr_mesh(u32 seed, Gv3BdMmRec *out);
int gv3_bd_mm_photoreal_claimed(void);
int gv3_bd_mm_unrestricted_vision_claimed(void);
int gv3_bd_mm_unrestricted_3d_claimed(void);

#endif
