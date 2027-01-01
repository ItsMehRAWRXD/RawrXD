/* Bounded algorithm induction from input/output examples, plus source-code
   algorithm/invariant extraction, binary-search principle reconstruction,
   and complexity inferred from loop structure. Kernel32 only.
   Searches a fixed procedure space (arithmetic, search, accumulate, compare),
   keeps a candidate only when it uniquely fits every training example, then
   emits original C whose control flow is taken from the induced procedure.
   Fail closed when examples underdetermine the algorithm or a held-out
   example fails. General algorithm discovery is not claimed.
   Source-code principle extraction is independent of GGUF digest procedures. */
#ifndef GV3_ALGO_INDUCE_H
#define GV3_ALGO_INDUCE_H
#include "gv3.h"

#define AI_EX_MAX 16
#define AI_HO_MAX 8
#define AI_VEC_MAX 16
#define AI_NAME 24
#define AI_SRC 4096
#define AI_TEXT_MAX 2048
#define AI_LOOP_MAX 8
#define AI_INV_TEXT 128
#define AI_EXTRACT_SRC_MAX 8192
#define AI_CX_NAME 16
#define AI_PRIN_TEXT 192

enum {
    AI_OK = 1,
    AI_UNKNOWN = 0,
    AI_INVALID = -1,
    AI_UNDERDET = -2,
    AI_HOLDOUT = -3,
    AI_CAPACITY = -4,
    AI_NOT_FOUND = -5
};

enum {
    AI_SH_NONE = 0,
    AI_SH_SCALAR2 = 1,
    AI_SH_ARRAY = 2,
    AI_SH_ARRAY_KEY = 3
};

enum {
    AI_P_NONE = 0,
    AI_P_ADD,
    AI_P_SUB,
    AI_P_MUL,
    AI_P_ABS_DIFF,
    AI_P_MIN2,
    AI_P_MAX2,
    AI_P_EQ,
    AI_P_LT,
    AI_P_GT,
    AI_P_SUM,
    AI_P_PROD,
    AI_P_MIN,
    AI_P_MAX,
    AI_P_XOR,
    AI_P_FIND_FIRST,
    AI_P_FIND_LAST,
    AI_P_COUNT_EQ,
    AI_P_CONTAINS,
    AI_P_IDX_MAX,
    AI_P_IDX_MIN
};

enum {
    AI_CX_UNKNOWN = 0,
    AI_CX_CONST = 1,
    AI_CX_LOG = 2,
    AI_CX_LINEAR = 3,
    AI_CX_NLOGN = 4,
    AI_CX_QUAD = 5,
    AI_CX_CUBIC = 6
};

enum {
    AI_UPD_NONE = 0,
    AI_UPD_INC1 = 1,
    AI_UPD_DEC1 = 2,
    AI_UPD_HALF = 3,
    AI_UPD_OTHER = 4
};

enum {
    AI_INV_NONE = 0,
    AI_INV_PREFIX_SUM = 1,
    AI_INV_RUNNING_MIN = 2,
    AI_INV_RUNNING_MAX = 3,
    AI_INV_INDEX_SCAN = 4,
    AI_INV_COUNT = 5,
    AI_INV_SORTED_INTERVAL = 6,
    AI_INV_NESTED = 7
};

enum {
    AI_PRIN_NONE = 0,
    AI_PRIN_LINEAR_SCAN = 1,
    AI_PRIN_BINARY_INTERVAL = 2
};

typedef struct {
    u32 shape;
    i64 x;
    i64 y;
    i64 v[AI_VEC_MAX];
    u32 n;
    i64 key;
    i64 out;
} AI_Ex;

typedef struct {
    u32 proc;
    u32 shape;
    u32 train_fit;
    u32 hold_fit;
    u32 rival_fit;
    char name[AI_NAME];
} AI_Hyp;

typedef struct {
    u32 kind;
    u32 depth;
    u32 update;
    u32 inv_kind;
    char idx[AI_NAME];
    char bound[AI_NAME];
    char inv[AI_INV_TEXT];
} AI_Loop;

typedef struct {
    u32 nloop;
    u32 nest_max;
    u32 cx;
    u32 inv_kind;
    u32 halved;
    u32 iters;
    i64 eval_out;
    u32 eval_ok;
    AI_Loop loop[AI_LOOP_MAX];
    char inv[AI_INV_TEXT];
    char cx_name[AI_CX_NAME];
} AI_Extract;

typedef struct {
    u32 principle;
    u32 cx;
    u32 comparisons;
    i64 index;
    char cx_name[AI_CX_NAME];
    char principle_text[AI_PRIN_TEXT];
} AI_Recon;

int gv3_algo_induce(const AI_Ex *train, u32 ntrain,
                    const AI_Ex *hold, u32 nhold,
                    AI_Hyp *hyp);
int gv3_algo_eval(const AI_Hyp *hyp, const AI_Ex *ex, i64 *out);
int gv3_algo_emit_c(const AI_Hyp *hyp, char *out, u32 cap);
int gv3_algo_parse_text(const char *text,
                        AI_Ex *train, u32 *ntrain,
                        AI_Ex *hold, u32 *nhold);
int gv3_algo_induce_emit(const AI_Ex *train, u32 ntrain,
                         const AI_Ex *hold, u32 nhold,
                         AI_Hyp *hyp, char *src, u32 cap);
int gv3_algo_induce_text(const char *text, char *src, u32 cap, AI_Hyp *hyp);
const char *gv3_algo_proc_name(u32 proc);

int gv3_algo_extract_src(const char *src, AI_Extract *out);
int gv3_algo_extract_aixd(const void *ir, AI_Extract *out);
int gv3_algo_eval_src(const char *src,
                      const i64 *arr, u32 n, i64 key,
                      i64 *out, u32 *iters);
int gv3_algo_cx_name(u32 cx, char *out, u32 cap);
int gv3_algo_format_extract(const AI_Extract *ex, char *out, u32 cap);
int gv3_algo_recon_bsearch(char *src, u32 cap, AI_Recon *rec);
int gv3_algo_bs_apply(const i64 *a, u32 n, i64 key, i64 *index, u32 *comparisons);
int gv3_algo_recon_from_obs(u32 sorted, u32 n_small, u32 c_small,
                            u32 n_large, u32 c_large, AI_Recon *rec);
int gv3_algo_sorted(const i64 *a, u32 n);

#endif
