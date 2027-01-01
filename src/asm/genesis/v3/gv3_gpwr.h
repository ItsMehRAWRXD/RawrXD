/* Genesis Predictive World Rendering. Kernel32 only, no CRT.
   The Dungeon Master owns world geography and story state. This module
   represents that state visually: environments, weather, portraits, maps,
   persistent reconstruction, predictive neighbor generation, panoramas,
   depth maps, multi-view backdrops, animated layers, and bounded meshes.

   Sunshine is optional and is never required. Pre-rendered imagery does
   not provide unrestricted 3D movement. Isolated PASS is not Mind/IDE
   completion. */
#ifndef GV3_GPWR_H
#define GV3_GPWR_H
#include "gv3.h"
#include "gv3_dm.h"

enum {
    GPWR_OK = 1,
    GPWR_ABSTAIN = 0,
    GPWR_INVALID = -1,
    GPWR_CAPACITY = -2,
    GPWR_MISSING = -3,
    GPWR_IO = -4,
    GPWR_MISMATCH = -5
};

enum {
    GPWR_ENV_NONE = 0,
    GPWR_ENV_VILLAGE = 1,
    GPWR_ENV_FORD = 2,
    GPWR_ENV_CAVE = 3,
    GPWR_ENV_DUNGEON = 4,
    GPWR_ENV_FOREST = 5,
    GPWR_ENV_CASTLE = 6
};

enum {
    GPWR_WX_CLEAR = 0,
    GPWR_WX_RAIN = 1,
    GPWR_WX_FOG = 2,
    GPWR_WX_NIGHT = 3
};

enum {
    GPWR_VIEW_FRONT = 0,
    GPWR_VIEW_LEFT = 1,
    GPWR_VIEW_RIGHT = 2,
    GPWR_VIEW_PANO = 3
};

enum {
    GPWR_NAME = 32,
    GPWR_PATH = 260,
    GPWR_SVG_MAX = 24576,
    GPWR_MESH_MAX = 8192,
    GPWR_ASSET_N = 24,
    GPWR_NEIGH_N = 4,
    GPWR_W = 256,
    GPWR_H = 160,
    GPWR_MAGIC = 0x31525047u,
    GPWR_VER = 1
};

typedef struct {
    u32 used;
    u32 env;
    u32 view;
    u32 weather;
    u32 season;
    u32 threat;
    u32 revealed;
    u32 predicted;
    u64 fingerprint;
    u64 svg_hash;
    char key[GPWR_NAME];
    char svg_path[GPWR_PATH];
} GpwrAsset;

typedef struct {
    u32 magic;
    u32 version;
    u32 seed;
    u32 nasset;
    u32 sunshine_required;
    u32 unrestricted_3d;
    GpwrAsset asset[GPWR_ASSET_N];
} GpwrCache;

int gv3_gpwr_init(void);
int gv3_gpwr_bind(const char *cache_dir);
int gv3_gpwr_env_for_place(const char *place, u32 seed, u32 *env);
const char *gv3_gpwr_env_name(u32 env);
int gv3_gpwr_fingerprint(const DmWorld *w, u32 place, u32 env, u32 view, u32 weather,
                         u32 season, u64 *out);
int gv3_gpwr_generate(const DmWorld *w, u32 place, u32 view, u32 weather, u32 season,
                      char *svg, u32 cap, GpwrAsset *asset);
int gv3_gpwr_revisit(const DmWorld *w, u32 place, u32 view, u32 weather, u32 season,
                     char *svg, u32 cap, GpwrAsset *asset);
int gv3_gpwr_predict(const DmWorld *w, u32 current_place, u32 weather, u32 season, u32 *n_out);
int gv3_gpwr_map(const DmWorld *w, char *svg, u32 cap);
int gv3_gpwr_portrait(const DmWorld *w, u32 npc, char *svg, u32 cap);
int gv3_gpwr_depth(const DmWorld *w, u32 place, u8 *gray, u32 cap, u32 *w_out, u32 *h_out);
int gv3_gpwr_mesh(const DmWorld *w, u32 place, char *obj, u32 cap);
int gv3_gpwr_save(const GpwrCache *c);
int gv3_gpwr_load(GpwrCache *c);
int gv3_gpwr_cache(GpwrCache *out);
u64 gv3_gpwr_hash(const char *s);
int gv3_gpwr_sunshine_required(void);
int gv3_gpwr_unrestricted_3d_claimed(void);

#endif
