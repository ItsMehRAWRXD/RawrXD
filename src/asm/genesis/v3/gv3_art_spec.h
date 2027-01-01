/* Natural-language visual specification parser. Kernel32 only, no CRT.
   Grounds unfamiliar prompts into a structured original scene/texture request.

   Texture operator ids match gv3_texture.h GV3_TEX_OP_* so later synthesizers
   can consume tex_op, tex_cell, color0/color1, tex_w/tex_h without remapping.

   This module parses and grounds. It does not rasterize, copy Workshop skins,
   return a canned image, or claim high-quality generative artwork.
   Parent Mind wiring is not part of this package.

   Fail closed:
     Workshop/marketplace/skin-copy requests -> GV3_ART_ABSTAIN
     Generative-unsafe or photoreal requests -> GV3_ART_ABSTAIN
     Unknown leftover content words -> GV3_ART_UNSUPPORTED
     Empty, malformed, or oversize requests -> GV3_ART_INVALID / CAPACITY
*/
#ifndef GV3_ART_SPEC_H
#define GV3_ART_SPEC_H
#include "gv3.h"

enum {
    GV3_ART_OK = 1,
    GV3_ART_UNKNOWN = 0,
    GV3_ART_INVALID = -1,
    GV3_ART_CAPACITY = -2,
    GV3_ART_ABSTAIN = -3,
    GV3_ART_UNSUPPORTED = -4
};

enum {
    GV3_ART_KIND_NONE = 0,
    GV3_ART_KIND_TEXTURE = 1,
    GV3_ART_KIND_SCENE = 2
};

enum {
    GV3_ART_TEX_NONE = 0,
    GV3_ART_TEX_SOLID = 1,
    GV3_ART_TEX_CHECKER = 2,
    GV3_ART_TEX_STRIPES = 3,
    GV3_ART_TEX_GRADIENT = 4,
    GV3_ART_TEX_VALUE_NOISE = 5
};

enum {
    GV3_ART_GEOM_NONE = 0,
    GV3_ART_GEOM_POINT = 1,
    GV3_ART_GEOM_RECT = 2,
    GV3_ART_GEOM_SQUARE = 3,
    GV3_ART_GEOM_CIRCLE = 4,
    GV3_ART_GEOM_TRIANGLE = 5
};

enum {
    GV3_ART_REL_NONE = 0,
    GV3_ART_REL_LEFT_OF = 1,
    GV3_ART_REL_RIGHT_OF = 2,
    GV3_ART_REL_ABOVE = 3,
    GV3_ART_REL_BELOW = 4,
    GV3_ART_REL_CENTER = 5,
    GV3_ART_REL_ON = 6,
    GV3_ART_REL_INSIDE = 7,
    GV3_ART_REL_BESIDE = 8
};

enum {
    GV3_ART_ORIENT_NONE = 0,
    GV3_ART_ORIENT_VERTICAL = 1,
    GV3_ART_ORIENT_HORIZONTAL = 2
};

enum {
    GV3_ART_MAX_OBJ = 8,
    GV3_ART_MAX_REL = 8,
    GV3_ART_MAX_TEXT = 2048,
    GV3_ART_MAX_DIM = 4096,
    GV3_ART_CANON = 384
};

typedef struct {
    u32 geom;
    u32 has_color;
    u32 r, g, b;
    u32 color;
    u32 has_pos;
    i64 x, y;
    u32 has_size;
    i64 w, h, radius;
} Gv3ArtObject;

typedef struct {
    u32 kind;
    u32 parsed;
    u32 tex_op;
    u32 tex_w, tex_h, tex_bpp;
    u32 tex_seed;
    u32 tex_cell;
    u32 tex_orient;
    u32 color0, color1;
    u32 has_color0, has_color1;
    u32 has_bg;
    u32 bg_r, bg_g, bg_b;
    u32 bg_color;
    u32 nobj;
    Gv3ArtObject obj[GV3_ART_MAX_OBJ];
    u32 nrel;
    u32 rel_kind[GV3_ART_MAX_REL];
    u32 rel_a[GV3_ART_MAX_REL];
    u32 rel_b[GV3_ART_MAX_REL];
    u64 fingerprint;
    char canon[GV3_ART_CANON];
} Gv3ArtSpec;

int gv3_art_spec_clear(Gv3ArtSpec *out);
int gv3_art_spec_parse(const char *text, Gv3ArtSpec *out);
int gv3_art_spec_is_creature_ride(const char *text);
int gv3_art_spec_format(const Gv3ArtSpec *spec, char *out, u32 cap);
int gv3_art_spec_equal(const Gv3ArtSpec *a, const Gv3ArtSpec *b);
u64 gv3_art_spec_fingerprint(const Gv3ArtSpec *spec);

#endif
