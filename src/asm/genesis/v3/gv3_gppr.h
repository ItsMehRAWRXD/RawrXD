/* Genesis Procedural Photorealistic Rendering world APIs.
   Kernel32 only, no CRT. Parent may later bind these to GPWR.

   generate / render / cache-key over a world seed. Cache writes only
   under E:\rawrxd_build_tmp\gppr\render\cache.

   Does not claim reference-image quality, unrestricted 3D, GPU backends,
   or Mind/IDE product-path wiring.
*/
#ifndef GV3_GPPR_H
#define GV3_GPPR_H
#include "gv3_gppr_render.h"

enum {
    GPPR_CACHE_KEY = 80,
    GPPR_CACHE_DIR_MAX = 240
};

int gv3_gppr_init(void);
int gv3_gppr_bind_cache(const char *cache_dir);
int gv3_gppr_cache_dir(char *out, u32 cap);

int gv3_gppr_generate(u32 seed, GpprWorld *world);
int gv3_gppr_cache_key(u32 seed, u32 mode, const GpprCam *cam, u32 w, u32 h, u32 fx,
                       char *out, u32 cap);
int gv3_gppr_render(u32 seed, u32 mode, const GpprCam *cam, u32 w, u32 h, GpprFb *fb);
int gv3_gppr_render_fx(u32 seed, u32 mode, u32 fx, const GpprCam *cam, u32 w, u32 h, GpprFb *fb);
int gv3_gppr_render_cached(u32 seed, u32 mode, const GpprCam *cam, u32 w, u32 h, GpprFb *fb,
                           u32 *cache_hit);

int gv3_gppr_gpu_required(void);
int gv3_gppr_unrestricted_3d_claimed(void);
int gv3_gppr_reference_quality_claimed(void);

#endif
