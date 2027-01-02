/* Language-independent programming IR for Genesis. Kernel32 only, no CRT.
   Shared core that language frontends lower into and emitters raise from.
   Extends gv3_program_ir ideas: typed expressions, statements, algorithms,
   control flow, bounded collections, objects, memory, and interfaces.
   Fail closed on unsupported constructs. Isolated PASS is not Mind completion. */
#ifndef GV3_AIXD_IR_H
#define GV3_AIXD_IR_H
#include "gv3_sem.h"

#define AIXD_NODE_MAX 256
#define AIXD_FN_MAX 8
#define AIXD_PARAM_MAX 8
#define AIXD_LOCAL_MAX 16
#define AIXD_BIND_MAX 24
#define AIXD_ARR_MAX 8
#define AIXD_ELEM_MAX 64
#define AIXD_OBJ_MAX 8
#define AIXD_FIELD_MAX 8
#define AIXD_IFACE_MAX 4
#define AIXD_METH_MAX 8
#define AIXD_DEPTH_MAX 32
#define AIXD_CALL_MAX 16
#define AIXD_LOOP_MAX 4096
#define AIXD_RAISE_MAX 4096
#define AIXD_WORD SEM_WORD

enum {
    AIXD_TY_NONE = 0,
    AIXD_TY_I64 = 1,
    AIXD_TY_U32 = 2,
    AIXD_TY_F64 = 3,
    AIXD_TY_BOOL = 4,
    AIXD_TY_ARRAY = 5,
    AIXD_TY_OBJECT = 6,
    AIXD_TY_VOID = 7
};

enum {
    AIXD_OP_NONE = 0,
    AIXD_OP_ADD, AIXD_OP_SUB, AIXD_OP_MUL, AIXD_OP_DIV, AIXD_OP_MOD,
    AIXD_OP_EQ, AIXD_OP_NE, AIXD_OP_LT, AIXD_OP_LE, AIXD_OP_GT, AIXD_OP_GE,
    AIXD_OP_AND, AIXD_OP_OR, AIXD_OP_NOT, AIXD_OP_NEG
};

enum {
    AIXD_MODULE = 1,
    AIXD_TYPE,
    AIXD_FN,
    AIXD_PARAM,
    AIXD_LOCAL,
    AIXD_CONST,
    AIXD_VAR,
    AIXD_UNARY,
    AIXD_BINARY,
    AIXD_CALL,
    AIXD_DECL,
    AIXD_ASSIGN,
    AIXD_IF,
    AIXD_WHILE,
    AIXD_RETURN,
    AIXD_SEQ,
    AIXD_ARRAY,
    AIXD_INDEX,
    AIXD_LEN,
    AIXD_STORE,
    AIXD_ALLOC,
    AIXD_LOAD,
    AIXD_MEMSTORE,
    AIXD_OBJECT,
    AIXD_FIELD,
    AIXD_FIELDSET,
    AIXD_IFACE,
    AIXD_METHOD,
    AIXD_UNSUPPORTED
};

typedef struct {
    u32 kind, op, ty, ety;
    i64 num;
    u64 fbits;
    int a, b, c;
    char name[AIXD_WORD];
} AixdNode;

typedef struct {
    AixdNode node[AIXD_NODE_MAX];
    u32 count;
    int root;
} AixdIr;

typedef struct {
    u32 ty;
    i64 i;
    u64 fbits;
    u32 handle;
} AixdVal;

int gv3_aixd_init(AixdIr *ir);
int gv3_aixd_add(AixdIr *ir, u32 kind, u32 op, u32 ty, i64 num, int a, int b, const char *name);
int gv3_aixd_set_c(AixdIr *ir, int id, int c);
int gv3_aixd_set_ety(AixdIr *ir, int id, u32 ety);
int gv3_aixd_set_fbits(AixdIr *ir, int id, u64 fbits);

int gv3_aixd_fn(AixdIr *ir, const char *name, u32 rty, int params, int body);
int gv3_aixd_param(AixdIr *ir, const char *name, u32 ty, int next);
int gv3_aixd_const_i64(AixdIr *ir, i64 v, u32 ty);
int gv3_aixd_const_bool(AixdIr *ir, int v);
int gv3_aixd_const_f64(AixdIr *ir, u64 fbits);
int gv3_aixd_var(AixdIr *ir, const char *name, u32 ty);
int gv3_aixd_unary(AixdIr *ir, u32 op, int a, u32 ty);
int gv3_aixd_binary(AixdIr *ir, u32 op, int a, int b, u32 ty);
int gv3_aixd_decl(AixdIr *ir, const char *name, u32 ty, int init, int next);
int gv3_aixd_assign(AixdIr *ir, const char *name, int expr, int next);
int gv3_aixd_if(AixdIr *ir, int cond, int then_s, int else_s, int next);
int gv3_aixd_while(AixdIr *ir, int cond, int body, int next);
int gv3_aixd_return(AixdIr *ir, int expr, int next);
int gv3_aixd_seq(AixdIr *ir, int a, int b);
int gv3_aixd_array(AixdIr *ir, u32 ety, int elems);
int gv3_aixd_index(AixdIr *ir, int arr, int idx, u32 ty);
int gv3_aixd_len(AixdIr *ir, int arr);
int gv3_aixd_store(AixdIr *ir, int arr, int idx, int val, int next);
int gv3_aixd_call(AixdIr *ir, const char *name, int args, u32 ty);
int gv3_aixd_object(AixdIr *ir, const char *tyname, int fields);
int gv3_aixd_field(AixdIr *ir, int obj, const char *name, u32 ty);
int gv3_aixd_fieldset(AixdIr *ir, int obj, const char *name, int val, int next);
int gv3_aixd_iface(AixdIr *ir, const char *name, int methods);
int gv3_aixd_method(AixdIr *ir, const char *name, u32 rty, int next);
int gv3_aixd_alloc(AixdIr *ir, u32 ety, int n);
int gv3_aixd_load(AixdIr *ir, int mem, int idx, u32 ty);
int gv3_aixd_memstore(AixdIr *ir, int mem, int idx, int val, int next);

/* Language-independent algorithm: sum a bounded collection of integers. */
int gv3_aixd_build_sum(AixdIr *ir);

int gv3_aixd_validate(const AixdIr *ir);
int gv3_aixd_typecheck(const AixdIr *ir);
int gv3_aixd_eval(const AixdIr *ir, u32 fn, const AixdVal *args, u32 nargs, AixdVal *out);
int gv3_aixd_eval_i64(const AixdIr *ir, u32 fn, const i64 *args, u32 nargs, i64 *out);
/* Evaluate a specific one-array-parameter integer function by index. */
int gv3_aixd_eval_array(const AixdIr *ir, u32 fn, const i64 *vals, u32 n, i64 *out);
int gv3_aixd_eval_sum(const AixdIr *ir, const i64 *vals, u32 n, i64 *out);
int gv3_aixd_raise(const AixdIr *ir, char *out, u32 cap);
u32 gv3_aixd_fn_count(const AixdIr *ir);
int gv3_aixd_fn_name(const AixdIr *ir, u32 index, char *name, u32 cap);
int gv3_aixd_supported_kind(u32 kind);
int gv3_aixd_supported_ty(u32 ty);

#endif
