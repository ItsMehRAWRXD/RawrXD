/* Bounded and dynamic formula induction. Kernel32 only. */
#ifndef GV3_FORMULA_INDUCTION_H
#define GV3_FORMULA_INDUCTION_H
#include "gv3.h"

typedef i64 GX_I64;
typedef u64 GX_U64;
typedef u32 GX_U32;

#define GX_MAX_VARS       8
#define GX_MAX_SAMPLES    64
#define GX_MAX_NODES      4096
#define GX_MAX_DEPTH      8
#define GX_MAX_CONSTANTS  16
#define GX_MAX_COST       15

enum GX_Op {
    GX_CONST,
    GX_VAR,
    GX_ADD,
    GX_SUB,
    GX_MUL,
    GX_DIV,
    GX_MOD
};

enum GX_Result {
    GX_INVALID = -1,
    GX_NOT_FOUND = 0,
    GX_DISCOVERED = 1,
    GX_AMBIGUOUS = 2,
    GX_EXHAUSTED = 3
};

typedef struct {
    GX_I64 x[GX_MAX_VARS];
    GX_I64 y;
    GX_U32 holdout;
} GX_Sample;

typedef struct {
    GX_U32 op;
    GX_U32 left;
    GX_U32 right;
    GX_U32 depth;
    GX_U32 cost;
    GX_I64 value;
} GX_Node;

typedef struct {
    GX_U32 variables;
    GX_U32 samples;
    GX_U32 nodes;
    GX_U32 training_count;
    GX_U32 holdout_count;
    GX_U32 selected;
    GX_U32 selected_cost;
    GX_U32 equivalent_candidates;
    GX_U64 candidates_tested;
    GX_U64 candidates_rejected;
    GX_U64 search_budget;
    GX_U32 exhausted;
    GX_U32 ambiguous;
    GX_Sample sample[GX_MAX_SAMPLES];
    GX_Node node[GX_MAX_NODES];
    GX_I64 signatures[GX_MAX_NODES][GX_MAX_SAMPLES];
} GX_Workspace;

typedef struct {
    GX_U32 count;
    GX_U32 root;
    GX_U32 variables;
    GX_Node nodes[GX_MAX_COST];
} GX_Formula;

int gxi_init(GX_Workspace *w, GX_U32 variables, GX_U64 search_budget);
int gxi_observe(GX_Workspace *w, const GX_I64 *x, GX_I64 y, GX_U32 holdout);
int gxi_discover(GX_Workspace *w, const GX_I64 *constants, GX_U32 constant_count);
int gxi_predict(const GX_Workspace *w, const GX_I64 *inputs, GX_I64 *result);
int gxi_export(const GX_Workspace *w, GX_Formula *formula);
int gxi_reconstruct(const GX_Formula *formula, const GX_I64 *inputs, GX_I64 *result);
int gxi_induction_smoke(GX_Workspace *w);
int gxi_formula_emit(const GX_Formula *formula, char *out, u32 cap);
int gxi_formula_pack(const GX_Formula *formula, char *out, u32 cap);
int gxi_formula_unpack(const char *text, GX_Formula *formula);

int gv3_formula_bounded_smoke(char *out, u32 cap);
int gv3_formula_dynamic_smoke(char *out, u32 cap);
int gv3_formula_retain_last(char *why, u32 cap);
int gv3_formula_restore_last(char *why, u32 cap);
int gv3_formula_last_expr(char *out, u32 cap);
int gv3_formula_last_query(i64 input, i64 *out);
int gv3_formula_set_last_expr(const char *expr);
u32 gv3_formula_retained_count(void);
int gv3_formula_retained_expr(u32 index, char *out, u32 cap);
int gv3_formula_retained_reconstruct(u32 index, const i64 *inputs, i64 *out);

#endif
