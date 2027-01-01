/* Genesis Semantic Rainbow: programming-rule architecture. Kernel32 only, no CRT.
   Stores foundational rules and deterministic reconstruction paths, not every
   generated program. This is not a password rainbow table and not infinite
   stored knowledge. Calculator figures 245760 and 1.484e16 are not verified
   rule counts. Isolated PASS is not Mind completion. */
#ifndef GV3_GSR_H
#define GV3_GSR_H
#include "gv3_sem.h"
#include "gv3_aixd_ir.h"

#define GSR_NAME 32
#define GSR_CANON 192
#define GSR_ROLE 64
#define GSR_PRIM_MAX 64
#define GSR_COMP_MAX 128
#define GSR_PATH_MAX 8
#define GSR_STEP_MAX 16
#define GSR_COMPOSE_DEPTH 8
#define GSR_EXPAND_MAX 32
#define GSR_RETAIN_MAX 2048
#define GSR_SEM_N 30
#define GSR_BV_N 25
#define GSR_DIM_N 8
#define GSR_COMP_ID0 1000

enum {
    GSR_OK = 1,
    GSR_ABSTAIN = 0,
    GSR_INVALID = -1,
    GSR_CAPACITY = -2,
    GSR_CONFLICT = -3
};

enum {
    GSR_K_PRIM = 1,
    GSR_K_COMPOSE = 2,
    GSR_K_PRINCIPLE = 3,
    GSR_K_PATH = 4
};

enum {
    GSR_D_KIND = 0,
    GSR_D_TYPE = 1,
    GSR_D_ARITY = 2,
    GSR_D_EFFECT = 3,
    GSR_D_DOMAIN = 4,
    GSR_D_CTRL = 5,
    GSR_D_IDENT = 6,
    GSR_D_COMM = 7
};

enum {
    GSR_KIND_NONE = 0,
    GSR_KIND_EXPR = 1,
    GSR_KIND_STMT = 2,
    GSR_KIND_FN = 3,
    GSR_KIND_COLL = 4,
    GSR_KIND_OP = 5,
    GSR_KIND_PRINCIPLE = 6,
    GSR_KIND_IDENT = 7,
    GSR_KIND_TRAV = 8
};

enum {
    GSR_TY_NONE = 0,
    GSR_TY_I64 = 1,
    GSR_TY_U32 = 2,
    GSR_TY_BOOL = 3,
    GSR_TY_ARRAY = 4,
    GSR_TY_VOID = 5,
    GSR_TY_F64 = 6
};

enum {
    GSR_DOM_NONE = 0,
    GSR_DOM_SCALAR = 1,
    GSR_DOM_COLL = 2,
    GSR_DOM_CTRL = 3
};

enum {
    GSR_CTRL_NONE = 0,
    GSR_CTRL_SEQ = 1,
    GSR_CTRL_BRANCH = 2,
    GSR_CTRL_LOOP = 3
};

enum {
    GSR_IDN_NONE = 0,
    GSR_IDN_ADD0 = 1,
    GSR_IDN_MUL1 = 2
};

enum {
    GSR_CX_NONE = 0,
    GSR_CX_SEQ = 1,
    GSR_CX_APPLY = 2,
    GSR_CX_FOLD = 3,
    GSR_CX_GUARD = 4,
    GSR_CX_INDEX = 5,
    GSR_CX_WHILE = 6,
    GSR_CX_IF = 7
};

enum {
    GSR_ST_NONE = 0,
    GSR_ST_BIND_COLL = 1,
    GSR_ST_DECL_ACC = 2,
    GSR_ST_DECL_IDX = 3,
    GSR_ST_LOOP_LT_LEN = 4,
    GSR_ST_ACC_ADD_IDX = 5,
    GSR_ST_INC_IDX = 6,
    GSR_ST_RETURN_ACC = 7,
    GSR_ST_ACC_MUL_IDX = 8
};

enum {
    GSR_SEM01 = 1,  GSR_SEM02 = 2,  GSR_SEM03 = 3,  GSR_SEM04 = 4,  GSR_SEM05 = 5,
    GSR_SEM06 = 6,  GSR_SEM07 = 7,  GSR_SEM08 = 8,  GSR_SEM09 = 9,  GSR_SEM10 = 10,
    GSR_SEM11 = 11, GSR_SEM12 = 12, GSR_SEM13 = 13, GSR_SEM14 = 14, GSR_SEM15 = 15,
    GSR_SEM16 = 16, GSR_SEM17 = 17, GSR_SEM18 = 18, GSR_SEM19 = 19, GSR_SEM20 = 20,
    GSR_SEM21 = 21, GSR_SEM22 = 22, GSR_SEM23 = 23, GSR_SEM24 = 24, GSR_SEM25 = 25,
    GSR_SEM26 = 26, GSR_SEM27 = 27, GSR_SEM28 = 28, GSR_SEM29 = 29, GSR_SEM30 = 30
};

enum {
    GSR_BV01 = 1,  GSR_BV02 = 2,  GSR_BV03 = 3,  GSR_BV04 = 4,  GSR_BV05 = 5,
    GSR_BV06 = 6,  GSR_BV07 = 7,  GSR_BV08 = 8,  GSR_BV09 = 9,  GSR_BV10 = 10,
    GSR_BV11 = 11, GSR_BV12 = 12, GSR_BV13 = 13, GSR_BV14 = 14, GSR_BV15 = 15,
    GSR_BV16 = 16, GSR_BV17 = 17, GSR_BV18 = 18, GSR_BV19 = 19, GSR_BV20 = 20,
    GSR_BV21 = 21, GSR_BV22 = 22, GSR_BV23 = 23, GSR_BV24 = 24, GSR_BV25 = 25
};

enum {
    GSR_P_CONST = 1,
    GSR_P_VAR = 2,
    GSR_P_ADD = 3,
    GSR_P_SUB = 4,
    GSR_P_MUL = 5,
    GSR_P_DIV = 6,
    GSR_P_MOD = 7,
    GSR_P_EQ = 8,
    GSR_P_LT = 9,
    GSR_P_AND = 10,
    GSR_P_OR = 11,
    GSR_P_NOT = 12,
    GSR_P_ASSIGN = 13,
    GSR_P_SEQ = 14,
    GSR_P_IF = 15,
    GSR_P_WHILE = 16,
    GSR_P_RETURN = 17,
    GSR_P_ARRAY = 18,
    GSR_P_INDEX = 19,
    GSR_P_LEN = 20,
    GSR_P_DECL = 21,
    GSR_P_FN = 22,
    GSR_P_FOLD_ADD = 23,
    GSR_P_IDENT_ADD = 24,
    GSR_P_TRAVERSE = 25,
    GSR_P_SUM_COLL = 26,
    GSR_P_BOOL = 27,
    GSR_P_GT = 28,
    GSR_P_LE = 29,
    GSR_P_GE = 30,
    GSR_P_NE = 31,
    GSR_P_FOLD_MUL = 32,
    GSR_P_IDENT_MUL = 33,
    GSR_P_PROD_COLL = 34,
    GSR_P_CONST_U32 = 35,
    GSR_P_F64 = 36
};

typedef struct {
    u32 id, kind, cx, support, depth;
    u32 left, right;
    u32 sem_mask;
    u32 dim[GSR_DIM_N];
    char name[GSR_NAME];
    char canon[GSR_CANON];
} GsrRule;

typedef struct {
    u32 id;
    u32 implemented;
    u32 support;
    char name[GSR_NAME];
    char role[GSR_ROLE];
} GsrSemRec;

typedef struct {
    u32 id;
    u32 implemented;
    char name[GSR_NAME];
    char contract[GSR_ROLE];
} GsrBvRec;

typedef struct {
    u32 n;
    u32 step[GSR_STEP_MAX];
} GsrPath;

typedef struct {
    u32 pass;
    u32 fail;
    u32 abstain;
    u32 last_bv;
    char why[GSR_ROLE];
} GsrVerdict;

typedef struct {
    const GsrRule *rule;
    const AixdIr *ir;
    const i64 *hold;
    u32 nhold;
    i64 observed;
    i64 expected;
    u32 have_eval;
} GsrCheck;

int gv3_gsr_init(void);
int gv3_gsr_ready(void);
u32 gv3_gsr_stored_rules(void);
u32 gv3_gsr_stored_paths(void);
int gv3_gsr_calculator_figures_verified(void);
int gv3_gsr_infinite_knowledge_claimed(void);

int gv3_gsr_lookup_id(u32 id, GsrRule *out);
int gv3_gsr_lookup_name(const char *name, GsrRule *out);
int gv3_gsr_sem_flag(u32 sem_id, GsrSemRec *out);
int gv3_gsr_bv_contract(u32 bv_id, GsrBvRec *out);
u32 gv3_gsr_sem_count(void);
u32 gv3_gsr_bv_count(void);

int gv3_gsr_dim(u32 rule_id, u32 *dim, u32 cap);
int gv3_gsr_compat(u32 left, u32 right, u32 cx);

int gv3_gsr_compose(u32 left, u32 right, u32 cx, GsrRule *out);
int gv3_gsr_compose_path(const u32 *ids, u32 n, u32 cx, GsrRule *out);

int gv3_gsr_canonical(const GsrRule *r, char *out, u32 cap);
int gv3_gsr_canon_eq(const GsrRule *a, const GsrRule *b);
int gv3_gsr_canon_eq_name(const char *a, const char *b);

int gv3_gsr_index_name(const char *name, u32 *id);
int gv3_gsr_index_sem(u32 sem_id, u32 *ids, u32 cap, u32 *n);
int gv3_gsr_index_bv(u32 bv_id, u32 *ids, u32 cap, u32 *n);

int gv3_gsr_constraint_check(const GsrRule *r);
int gv3_gsr_constraint_compose(u32 left, u32 right, u32 cx);

int gv3_gsr_expand(u32 principle_id, GsrPath *out);
int gv3_gsr_reconstruct(u32 principle_id, AixdIr *ir);
int gv3_gsr_reconstruct_sum(AixdIr *ir);

int gv3_gsr_verify_one(u32 bv_id, const GsrCheck *ctx, GsrVerdict *out);
int gv3_gsr_verify_all(const GsrCheck *ctx, GsrVerdict *out);

int gv3_gsr_retain_buf(const GsrRule *r, u8 *buf, u32 cap, u32 *n);
int gv3_gsr_restore_buf(const u8 *buf, u32 n, GsrRule *out);
int gv3_gsr_retain_file(const wchar_t *path, const GsrRule *r);
int gv3_gsr_restore_file(const wchar_t *path, GsrRule *out);

#endif
