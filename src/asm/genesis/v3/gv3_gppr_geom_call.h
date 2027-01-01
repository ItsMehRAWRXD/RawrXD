/* Geometry call surface for Mind/CMake/renderer. Does not include
   gv3_gppr_geom.h, whose GPPR_* status codes collide with the renderer header. */
#ifndef GV3_GPPR_GEOM_CALL_H
#define GV3_GPPR_GEOM_CALL_H
#include "gv3.h"

int gv3_gppr_geom_call_generate(u32 seed, char *hashhex, u32 cap, u32 *nverts, u32 *ntris,
                                u32 *nparts, u32 *ninst, u32 *biome);

int gv3_gppr_geom_call_bind(u32 seed);
void gv3_gppr_geom_call_unbind(void);
u32 gv3_gppr_geom_call_bound(void);
u32 gv3_gppr_geom_call_bound_seed(void);
int gv3_gppr_geom_call_extent(int *origin_mm, int *extent_mm, int *sea_mm, u32 *biome);
int gv3_gppr_geom_call_sample_height(int x_mm, int z_mm, int *y_mm);
int gv3_gppr_geom_call_height_range(int *ymin_mm, int *ymax_mm);
u32 gv3_gppr_geom_call_nparts(void);
u32 gv3_gppr_geom_call_ninst(void);
int gv3_gppr_geom_call_part_aabb(u32 i, u32 *kind, int *x0, int *y0, int *z0, int *x1, int *y1,
                                 int *z1);
int gv3_gppr_geom_call_inst(u32 i, u32 *kind, int *x, int *y, int *z);

#endif
