/* Named 2D object relations. Kernel32 only, no CRT.
   Represents named axis-aligned integer boxes on a bounded canvas and
   the spatial relations left-of, right-of, above, below, inside, and
   overlapping. A bounded textual spec can declare objects, optionally
   fix their origins, and list relations. Placement searches for origins
   that satisfy the relations. Validation checks placed geometry.

   Coordinate convention:
     Origin is top-left. X increases to the right. Y increases downward.
     Boxes are half-open: object (x,y,w,h) occupies [x, x+w) by [y, y+h).
     left-of(A,B):     A.x + A.w <= B.x
     right-of(A,B):    B.x + B.w <= A.x
     above(A,B):       A.y + A.h <= B.y
     below(A,B):       B.y + B.h <= A.y
     inside(A,B):      A.x >= B.x && A.y >= B.y &&
                       A.x+A.w <= B.x+B.w && A.y+A.h <= B.y+B.h
     overlapping(A,B): A.x < B.x+B.w && B.x < A.x+A.w &&
                       A.y < B.y+B.h && B.y < A.y+A.h
   Touching edges are not overlapping and satisfy the corresponding
   directional relation.

   This module stores, places, and validates bounded relation specs.
   It does not rasterize, interpret arbitrary scenes, or claim
   high-quality artwork. Parent Mind wiring is not part of this package.

   Fail closed:
     Unknown object names -> GV3_REL_UNKNOWN
     Contradictory relations or unsatisfiable placement -> GV3_REL_CONTRADICTION
     Empty, malformed, leftover, or non-fitting geometry -> GV3_REL_INVALID
     Object, relation, canvas, name, text, or search oversize -> GV3_REL_CAPACITY
     Unknown relation kinds -> GV3_REL_UNSUPPORTED
*/
#ifndef GV3_RELATE_H
#define GV3_RELATE_H
#include "gv3.h"

enum {
    GV3_REL_OK = 1,
    GV3_REL_INVALID = -1,
    GV3_REL_CAPACITY = -2,
    GV3_REL_CONTRADICTION = -3,
    GV3_REL_UNKNOWN = -4,
    GV3_REL_UNSUPPORTED = -5
};

enum {
    GV3_REL_NONE = 0,
    GV3_REL_LEFT_OF = 1,
    GV3_REL_RIGHT_OF = 2,
    GV3_REL_ABOVE = 3,
    GV3_REL_BELOW = 4,
    GV3_REL_INSIDE = 5,
    GV3_REL_OVERLAPPING = 6
};

enum {
    GV3_REL_MAX_OBJ = 8,
    GV3_REL_MAX_REL = 32,
    GV3_REL_MAX_NAME = 32,
    GV3_REL_MAX_TEXT = 2048,
    GV3_REL_MAX_CANVAS = 128,
    GV3_REL_MAX_STEPS = 4000000
};

typedef struct {
    char name[GV3_REL_MAX_NAME];
    u32 w;
    u32 h;
    i64 x;
    i64 y;
    u32 placed;
    u32 fixed;
} Gv3RelObject;

typedef struct {
    u32 kind;
    u32 a;
    u32 b;
} Gv3RelEdge;

typedef struct {
    u32 canvas_w;
    u32 canvas_h;
    u32 nobj;
    u32 nrel;
    u32 parsed;
    u64 fingerprint;
    Gv3RelObject obj[GV3_REL_MAX_OBJ];
    Gv3RelEdge rel[GV3_REL_MAX_REL];
} Gv3Relate;

int gv3_relate_clear(Gv3Relate *out);
int gv3_relate_set_canvas(Gv3Relate *r, u32 w, u32 h);
int gv3_relate_add_object(Gv3Relate *r, const char *name, u32 w, u32 h, u32 *id_out);
int gv3_relate_fix(Gv3Relate *r, const char *name, i64 x, i64 y);
int gv3_relate_add(Gv3Relate *r, u32 kind, const char *a, const char *b);
int gv3_relate_parse(const char *text, Gv3Relate *out);
int gv3_relate_check(const Gv3Relate *r);
int gv3_relate_place(Gv3Relate *r);
int gv3_relate_validate(const Gv3Relate *r);
int gv3_relate_holds(const Gv3Relate *r, u32 kind, const char *a, const char *b, u32 *hit);
int gv3_relate_find(const Gv3Relate *r, const char *name, u32 *id_out);
int gv3_relate_box(const Gv3Relate *r, const char *name, i64 *x, i64 *y, u32 *w, u32 *h);
u64 gv3_relate_fingerprint(const Gv3Relate *r);

const char *gv3_relate_kind_name(u32 kind);
int gv3_relate_kind_from_name(const char *name, u32 *kind_out);

#endif
