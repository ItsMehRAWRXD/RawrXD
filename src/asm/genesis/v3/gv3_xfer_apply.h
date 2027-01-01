/* Bounded transfer of a verified sequential procedure across similar task
   families. Kernel32 only, no CRT.

   A procedure learned and independently verified on one bounded family
   (for example sum-and-compare) may be applied to a structurally similar
   held-out family (for example max-and-compare) only after a second
   independent check on the target family. Dissimilar shapes, unverified
   sources, contradictory examples, and unlicensed apply all fail closed.

   This is not general analogical intelligence. Parent Mind / CLI / IDE
   wiring is not part of this package.
*/
#ifndef GV3_XFER_APPLY_H
#define GV3_XFER_APPLY_H
#include "gv3.h"

#define XF_SEQ_MAX 32
#define XF_EX_MAX 16
#define XF_STORE_MAX 8
#define XF_LEARN_MIN 2

enum {
    XF_OK = 1,
    XF_UNKNOWN = 0,
    XF_INVALID = -1,
    XF_CAPACITY = -2,
    XF_MISMATCH = -3,
    XF_REJECT = -4,
    XF_UNLICENSED = -5,
    XF_CONFLICT = -6,
    XF_OVERFLOW = -7
};

enum {
    XF_FAM_NONE = 0,
    XF_FAM_SUM = 1,
    XF_FAM_MAX = 2,
    XF_FAM_MIN = 3,
    XF_FAM_PROD = 4,
    XF_FAM_XOR = 5,
    XF_FAM_COUNT = 6,
    XF_FAM_SORT = 7,
    XF_FAM_REVERSE = 8,
    XF_FAM_LOOKUP = 9
};

enum {
    XF_SHAPE_NONE = 0,
    XF_SHAPE_SEQ_REDUCE = 1,
    XF_SHAPE_REDUCE_CMP = 2,
    XF_SHAPE_REORDER = 3,
    XF_SHAPE_KEYED = 4
};

enum {
    XF_CMB_NONE = 0,
    XF_CMB_ADD = 1,
    XF_CMB_MAX = 2,
    XF_CMB_MIN = 3,
    XF_CMB_MUL = 4,
    XF_CMB_XOR = 5,
    XF_CMB_COUNT = 6
};

enum {
    XF_CMP_NONE = 0,
    XF_CMP_EQ = 1,
    XF_CMP_NE = 2,
    XF_CMP_LT = 3,
    XF_CMP_LE = 4,
    XF_CMP_GT = 5,
    XF_CMP_GE = 6
};

typedef struct {
    i64 v[XF_SEQ_MAX];
    u32 n;
    i64 expect;
    i64 bound;
    u32 has_bound;
    u32 cmp;
} XfEx;

typedef struct {
    u32 family;
    u32 shape;
    u32 combine;
    u32 cmp;
    u32 verified;
    u32 licensed;
    u32 src_family;
} XfProc;

void gv3_xfer_clear(void);
u32 gv3_xfer_shape_of(u32 family);
const char *gv3_xfer_family_name(u32 family);
const char *gv3_xfer_combine_name(u32 combine);
int gv3_xfer_learn(u32 family, const XfEx *ex, u32 n);
int gv3_xfer_check(u32 family, const XfEx *ex, u32 n);
int gv3_xfer_transfer(u32 src_family, u32 dst_family, const XfEx *dst_ex, u32 n);
int gv3_xfer_copy_combine(u32 src_family, u32 dst_family, const XfEx *dst_ex, u32 n);
int gv3_xfer_apply(u32 family, const i64 *seq, u32 n, i64 *out);
int gv3_xfer_apply_cmp(u32 family, const i64 *seq, u32 n, i64 bound, u32 cmp, i64 *out);
int gv3_xfer_licensed(u32 family);
int gv3_xfer_verified(u32 family);
int gv3_xfer_proc(u32 family, XfProc *out);
u32 gv3_xfer_store_count(void);

enum {
    XF_MAP_NONE = 0,
    XF_MAP_ADD = 1,
    XF_MAP_MUL = 2,
    XF_MAP_AFFINE = 3
};

int gv3_xfer_analogy(const i64 *src_a, const i64 *src_b, u32 n, i64 query, i64 *out, u32 *kind,
                     u32 *conf);
int gv3_xfer_analogy_nl(const char *text, i64 *out, u32 *kind, u32 *conf);
#endif
