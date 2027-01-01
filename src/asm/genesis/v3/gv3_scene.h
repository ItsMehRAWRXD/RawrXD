/* Hierarchical original scene representation. Kernel32 only, no CRT.
   Builds a parent/child tree of groups, shapes, textures and transforms
   from a nested textual spec or a structured node table.

   This module stores, validates and traverses representation only.
   It does not rasterize, copy Workshop skins, or claim high-quality
   generative artwork. Parent Mind wiring is not part of this package.

   Fail closed:
     Empty, malformed, or leftover tokens -> GV3_SCENE_INVALID
     Cyclic parent/child graphs -> GV3_SCENE_CYCLE
     Node, depth, child, name or text oversize -> GV3_SCENE_CAPACITY
     Unknown kinds, geometry or operators -> GV3_SCENE_UNSUPPORTED
*/
#ifndef GV3_SCENE_H
#define GV3_SCENE_H
#include "gv3.h"

enum {
    GV3_SCENE_OK = 1,
    GV3_SCENE_INVALID = -1,
    GV3_SCENE_CAPACITY = -2,
    GV3_SCENE_CYCLE = -3,
    GV3_SCENE_UNSUPPORTED = -4,
    GV3_SCENE_OOM = -5
};

enum {
    GV3_SCENE_KIND_NONE = 0,
    GV3_SCENE_KIND_GROUP = 1,
    GV3_SCENE_KIND_SHAPE = 2,
    GV3_SCENE_KIND_TEXTURE = 3,
    GV3_SCENE_KIND_TRANSFORM = 4
};

enum {
    GV3_SCENE_GEOM_NONE = 0,
    GV3_SCENE_GEOM_POINT = 1,
    GV3_SCENE_GEOM_RECT = 2,
    GV3_SCENE_GEOM_SQUARE = 3,
    GV3_SCENE_GEOM_CIRCLE = 4,
    GV3_SCENE_GEOM_TRIANGLE = 5,
    GV3_SCENE_GEOM_ELLIPSE = 6,
    GV3_SCENE_GEOM_LINE = 7
};

enum {
    GV3_SCENE_TEX_NONE = 0,
    GV3_SCENE_TEX_SOLID = 1,
    GV3_SCENE_TEX_CHECKER = 2,
    GV3_SCENE_TEX_STRIPES = 3,
    GV3_SCENE_TEX_GRADIENT = 4,
    GV3_SCENE_TEX_NOISE = 5
};

enum {
    GV3_SCENE_MAX_NODES = 64,
    GV3_SCENE_MAX_DEPTH = 16,
    GV3_SCENE_MAX_CHILDREN = 16,
    GV3_SCENE_MAX_NAME = 32,
    GV3_SCENE_MAX_TEXT = 4096,
    GV3_SCENE_MAX_WALK = 4096,
    GV3_SCENE_MAX_DIM = 256,
    GV3_SCENE_NONE = 0xFFFFFFFFu,
    GV3_SCENE_SCALE_ONE = 256
};

typedef struct {
    i64 tx;
    i64 ty;
    i64 sx;
    i64 sy;
    i64 rot;
} Gv3SceneXform;

typedef struct {
    u32 used;
    u32 kind;
    u32 parent;
    u32 nchild;
    u32 child[GV3_SCENE_MAX_CHILDREN];
    char name[GV3_SCENE_MAX_NAME];
    Gv3SceneXform xform;
    u32 geom;
    i64 x;
    i64 y;
    i64 w;
    i64 h;
    i64 radius;
    u32 color;
    u32 tex_op;
    u32 tex_w;
    u32 tex_h;
    u32 tex_cell;
    u32 tex_seed;
    u32 color0;
    u32 color1;
} Gv3SceneNode;

typedef struct {
    u32 nnode;
    u32 root;
    u32 parsed;
    u64 fingerprint;
    Gv3SceneNode node[GV3_SCENE_MAX_NODES];
} Gv3Scene;

typedef struct {
    u32 visits;
    u32 groups;
    u32 shapes;
    u32 textures;
    u32 transforms;
    u32 max_depth;
    u32 nreport;
    char report[GV3_SCENE_MAX_WALK];
} Gv3SceneWalk;

int gv3_scene_clear(Gv3Scene *out);
int gv3_scene_parse(const char *text, Gv3Scene *out);
int gv3_scene_validate(const Gv3Scene *s);
int gv3_scene_traverse(const Gv3Scene *s, Gv3SceneWalk *walk);
int gv3_scene_equal(const Gv3Scene *a, const Gv3Scene *b);
u64 gv3_scene_fingerprint(const Gv3Scene *s);
int gv3_scene_format(const Gv3Scene *s, char *out, u32 cap);

/* Structured construction. Parent GV3_SCENE_NONE creates the unique root. */
int gv3_scene_add(Gv3Scene *s, u32 kind, const char *name, u32 parent, u32 *id_out);
int gv3_scene_set_xform(Gv3Scene *s, u32 id, i64 tx, i64 ty, i64 sx, i64 sy, i64 rot);
int gv3_scene_set_shape(Gv3Scene *s, u32 id, u32 geom, i64 x, i64 y, i64 w, i64 h, i64 radius,
                        u32 color);
int gv3_scene_set_texture(Gv3Scene *s, u32 id, u32 op, u32 w, u32 h, u32 cell, u32 seed, u32 c0,
                          u32 c1);
int gv3_scene_reparent(Gv3Scene *s, u32 id, u32 parent);

const char *gv3_scene_kind_name(u32 kind);
const char *gv3_scene_geom_name(u32 geom);
const char *gv3_scene_tex_name(u32 op);

#endif
