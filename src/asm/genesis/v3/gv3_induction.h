/* Abstract sequence and grid pattern induction. Kernel32 only. */
#ifndef GV3_INDUCTION_H
#define GV3_INDUCTION_H
#include "gv3.h"

#define GI_SEQ_MAX 128
#define GI_GRID_MAX 16
#define GI_TRAIN_MAX 8
#define GI_HYP_NAME 24
#define GI_MAP 16

enum {
    GI_OK = 1,
    GI_UNKNOWN = 0,
    GI_INVALID = -1,
    GI_ABSTAIN = -2,
    GI_CAPACITY = -3
};

enum {
    GI_K_NONE = 0,
    GI_K_CONST,
    GI_K_ARITH,
    GI_K_GEOM,
    GI_K_QUAD,
    GI_K_CUBIC,
    GI_K_FIB,
    GI_K_RECUR,
    GI_K_POLY,
    GI_K_PERIOD,
    GI_K_INTERLEAVE,
    GI_K_ALTSTEP,
    GI_K_MULA,
    GI_K_LAG,
    GI_K_GRID_ID,
    GI_K_GRID_REFLH,
    GI_K_GRID_REFLV,
    GI_K_GRID_ROT90,
    GI_K_GRID_ROT180,
    GI_K_GRID_ROT270,
    GI_K_GRID_TRANS,
    GI_K_GRID_RECOLOR,
    GI_K_GRID_CROP,
    GI_K_GRID_SCALE,
    GI_K_GRID_GRAVD,
    GI_K_GRID_GRAVL,
    GI_K_GRID_TRANSPOSE
};

typedef struct {
    i64 cell[GI_GRID_MAX][GI_GRID_MAX];
    u32 h, w;
} GI_Grid;

typedef struct {
    GI_Grid in, out;
} GI_Pair;

typedef struct {
    u32 kind;
    i64 p[4];
    i64 map_from[GI_MAP];
    i64 map_to[GI_MAP];
    u32 map_n;
    u32 train_fit;
    u32 pred_count;
    char name[GI_HYP_NAME];
} GI_Hyp;

int gv3_induce_next(const i64 *seq, u32 n, i64 *next);
int gv3_induce_seq(const i64 *seq, u32 n, i64 *next, GI_Hyp *hyp);
int gv3_induce_grid(const GI_Pair *train, u32 ntrain, const GI_Grid *test, GI_Grid *pred, GI_Hyp *hyp);
int gv3_induce_hyp_apply_seq(const GI_Hyp *hyp, const i64 *seq, u32 n, i64 *next);
int gv3_induce_hyp_apply_grid(const GI_Hyp *hyp, const GI_Grid *in, GI_Grid *out);

#endif
