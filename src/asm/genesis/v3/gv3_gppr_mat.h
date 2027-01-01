/* Procedural material-map synthesis for Genesis GPPR. Kernel32 only, no CRT.
   Generates albedo, roughness, metallic, normal, and displacement maps from a
   compact kind/seed/wetness description. Reuses gv3_material, gv3_texture,
   and gv3_noise integer foundations. Unknown kinds, invalid wetness, zero or
   oversize maps, and allocation failure fail closed.

   This synthesizes material maps only. It is not a renderer, not photorealistic
   rendering, and not Mind or CMake wiring.
*/
#ifndef GV3_GPPR_MAT_H
#define GV3_GPPR_MAT_H
#include "gv3_material.h"
#include "gv3_texture.h"
#include "gv3_noise.h"

enum {
    GV3_GPPR_MAT_OK = 1,
    GV3_GPPR_MAT_INVALID = -1,
    GV3_GPPR_MAT_CAPACITY = -2,
    GV3_GPPR_MAT_UNSUPPORTED = -4,
    GV3_GPPR_MAT_OOM = -5,
    GV3_GPPR_MAT_IO = -6
};

enum {
    GV3_GPPR_KIND_NONE = 0,
    GV3_GPPR_KIND_STONE = 1,
    GV3_GPPR_KIND_MOSS = 2,
    GV3_GPPR_KIND_SAND = 3,
    GV3_GPPR_KIND_WET_STONE = 4,
    GV3_GPPR_KIND_WATER_SURFACE = 5
};

enum {
    GV3_GPPR_MAT_MAX_DIM = 4096,
    GV3_GPPR_MAT_MAX_PIXELS = 16777216,
    GV3_GPPR_MAT_NAME = 32
};

typedef struct {
    u32 kind;
    u32 seed;
    u32 wetness;
    u32 scale;
} Gv3GpprMatDesc;

typedef struct {
    u32 w;
    u32 h;
    Gv3MatBuf albedo;
    Gv3TexBuf roughness;
    Gv3TexBuf metallic;
    Gv3MatBuf normal;
    Gv3TexBuf displacement;
} Gv3GpprMatMaps;

typedef struct {
    u64 albedo;
    u64 roughness;
    u64 metallic;
    u64 normal;
    u64 displacement;
    u64 set;
} Gv3GpprMatHash;

int gv3_gppr_mat_kind_supported(u32 kind);
int gv3_gppr_mat_kind_from_name(const char *name, u32 *kind);
const char *gv3_gppr_mat_kind_name(u32 kind);
u32 gv3_gppr_mat_base_kind(u32 kind);
int gv3_gppr_mat_desc_default(u32 kind, u32 seed, Gv3GpprMatDesc *d);
int gv3_gppr_mat_desc_ok(const Gv3GpprMatDesc *d);

void gv3_gppr_mat_maps_zero(Gv3GpprMatMaps *maps);
/* maps must be zeroed with gv3_gppr_mat_maps_zero before the first generate. */
int gv3_gppr_mat_generate(const Gv3GpprMatDesc *d, u32 w, u32 h, Gv3GpprMatMaps *maps);
void gv3_gppr_mat_maps_destroy(Gv3GpprMatMaps *maps);
int gv3_gppr_mat_hash_maps(const Gv3GpprMatMaps *maps, Gv3GpprMatHash *out);

int gv3_gppr_mat_write_ppm_rgb(const char *path, const Gv3MatBuf *b);
int gv3_gppr_mat_write_ppm_gray(const char *path, const Gv3TexBuf *b);

#endif
