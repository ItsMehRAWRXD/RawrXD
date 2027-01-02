/* Language-independent programming IR: construct, validate, evaluate, raise. */
#include "gv3_aixd_ir.h"

typedef struct {
    char name[AIXD_BIND_MAX][AIXD_WORD];
    AixdVal val[AIXD_BIND_MAX];
    u32 n;
} AixdEnv;

typedef struct {
    i64 e[AIXD_ELEM_MAX];
    u64 f[AIXD_ELEM_MAX];
    u32 n, ety, used;
} AixdArr;

typedef struct {
    char fname[AIXD_FIELD_MAX][AIXD_WORD];
    AixdVal fval[AIXD_FIELD_MAX];
    u32 n, used;
    char tyname[AIXD_WORD];
} AixdObj;

typedef struct {
    AixdArr arr[AIXD_ARR_MAX];
    AixdObj obj[AIXD_OBJ_MAX];
    u32 narr, nobj;
} AixdHeap;

static void ax_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static int ax_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static void ax_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int ax_child(const AixdIr *ir, int id) {
    return ir && id >= 0 && (u32)id < ir->count;
}
static i64 ax_cast_int(i64 v, u32 ty) {
    if (ty == AIXD_TY_U32) return (i64)(u32)v;
    if (ty == AIXD_TY_BOOL) return v ? 1 : 0;
    return v;
}
static int ax_add_ok(i64 a, i64 b, i64 *out) {
    if (b > 0 && a > 9223372036854775807LL - b) return 0;
    if (b < 0 && a < (-9223372036854775807LL - 1) - b) return 0;
    *out = a + b;
    return 1;
}
static int ax_sub_ok(i64 a, i64 b, i64 *out) {
    if (b < 0 && a > 9223372036854775807LL + b) return 0;
    if (b > 0 && a < (-9223372036854775807LL - 1) + b) return 0;
    *out = a - b;
    return 1;
}
static int ax_mul_ok(i64 a, i64 b, i64 *out) {
    if (!a || !b) { *out = 0; return 1; }
    if (a > 0) {
        if (b > 0 && a > 9223372036854775807LL / b) return 0;
        if (b < 0 && b < (-9223372036854775807LL - 1) / a) return 0;
    } else {
        if (b > 0 && a < (-9223372036854775807LL - 1) / b) return 0;
        if (b < 0 && a < 9223372036854775807LL / b) return 0;
    }
    *out = a * b;
    return 1;
}
static double ax_f64(u64 bits) {
    double d;
    u8 *dst = (u8 *)&d;
    const u8 *src = (const u8 *)&bits;
    for (u32 i = 0; i < sizeof d; ++i) dst[i] = src[i];
    return d;
}
static u64 ax_bits(double d) {
    u64 bits;
    u8 *dst = (u8 *)&bits;
    const u8 *src = (const u8 *)&d;
    for (u32 i = 0; i < sizeof bits; ++i) dst[i] = src[i];
    return bits;
}
static int ax_int_ty(u32 ty) {
    return ty == AIXD_TY_I64 || ty == AIXD_TY_U32 || ty == AIXD_TY_BOOL || ty == AIXD_TY_NONE;
}
static int ax_num_ty(u32 ty) {
    return ax_int_ty(ty) || ty == AIXD_TY_F64;
}

int gv3_aixd_supported_ty(u32 ty) {
    return ty == AIXD_TY_NONE || ty == AIXD_TY_I64 || ty == AIXD_TY_U32 ||
           ty == AIXD_TY_F64 || ty == AIXD_TY_BOOL || ty == AIXD_TY_ARRAY ||
           ty == AIXD_TY_OBJECT || ty == AIXD_TY_VOID;
}
int gv3_aixd_supported_kind(u32 kind) {
    return kind >= AIXD_MODULE && kind <= AIXD_METHOD;
}

int gv3_aixd_init(AixdIr *ir) {
    if (!ir) return SEM_INVALID;
    ax_zero(ir, (u32)sizeof *ir);
    ir->root = -1;
    return SEM_OK;
}

int gv3_aixd_add(AixdIr *ir, u32 kind, u32 op, u32 ty, i64 num, int a, int b, const char *name) {
    AixdNode *n;
    if (!ir) return -1;
    if (!gv3_aixd_supported_kind(kind) || !gv3_aixd_supported_ty(ty)) return -1;
    if (ir->count >= AIXD_NODE_MAX) return -1;
    n = &ir->node[ir->count];
    ax_zero(n, (u32)sizeof *n);
    n->kind = kind;
    n->op = op;
    n->ty = ty;
    n->num = num;
    n->a = a;
    n->b = b;
    n->c = -1;
    if (name) ax_copy(n->name, AIXD_WORD, name);
    return (int)ir->count++;
}

int gv3_aixd_set_c(AixdIr *ir, int id, int c) {
    if (!ir || id < 0 || (u32)id >= ir->count) return SEM_INVALID;
    ir->node[id].c = c;
    return SEM_OK;
}
int gv3_aixd_set_ety(AixdIr *ir, int id, u32 ety) {
    if (!ir || id < 0 || (u32)id >= ir->count) return SEM_INVALID;
    if (!gv3_aixd_supported_ty(ety)) return SEM_UNKNOWN;
    ir->node[id].ety = ety;
    return SEM_OK;
}
int gv3_aixd_set_fbits(AixdIr *ir, int id, u64 fbits) {
    if (!ir || id < 0 || (u32)id >= ir->count) return SEM_INVALID;
    ir->node[id].fbits = fbits;
    return SEM_OK;
}

int gv3_aixd_fn(AixdIr *ir, const char *name, u32 rty, int params, int body) {
    int id;
    if (!name || !name[0]) return -1;
    id = gv3_aixd_add(ir, AIXD_FN, 0, rty ? rty : AIXD_TY_I64, 0, params, body, name);
    if (id == 0) ir->root = id;
    return id;
}
int gv3_aixd_param(AixdIr *ir, const char *name, u32 ty, int next) {
    int id = gv3_aixd_add(ir, AIXD_PARAM, 0, ty, 0, -1, -1, name);
    if (id >= 0) ir->node[id].c = next;
    return id;
}
int gv3_aixd_const_i64(AixdIr *ir, i64 v, u32 ty) {
    return gv3_aixd_add(ir, AIXD_CONST, 0, ty ? ty : AIXD_TY_I64, v, -1, -1, 0);
}
int gv3_aixd_const_bool(AixdIr *ir, int v) {
    return gv3_aixd_add(ir, AIXD_CONST, 0, AIXD_TY_BOOL, v ? 1 : 0, -1, -1, 0);
}
int gv3_aixd_const_f64(AixdIr *ir, u64 fbits) {
    int id = gv3_aixd_add(ir, AIXD_CONST, 0, AIXD_TY_F64, 0, -1, -1, 0);
    if (id >= 0) ir->node[id].fbits = fbits;
    return id;
}
int gv3_aixd_var(AixdIr *ir, const char *name, u32 ty) {
    if (!name || !name[0]) return -1;
    return gv3_aixd_add(ir, AIXD_VAR, 0, ty, 0, -1, -1, name);
}
int gv3_aixd_unary(AixdIr *ir, u32 op, int a, u32 ty) {
    return gv3_aixd_add(ir, AIXD_UNARY, op, ty, 0, a, -1, 0);
}
int gv3_aixd_binary(AixdIr *ir, u32 op, int a, int b, u32 ty) {
    return gv3_aixd_add(ir, AIXD_BINARY, op, ty, 0, a, b, 0);
}
int gv3_aixd_decl(AixdIr *ir, const char *name, u32 ty, int init, int next) {
    int id;
    if (!name || !name[0]) return -1;
    id = gv3_aixd_add(ir, AIXD_DECL, 0, ty, 0, init, -1, name);
    if (id >= 0) ir->node[id].c = next;
    return id;
}
int gv3_aixd_assign(AixdIr *ir, const char *name, int expr, int next) {
    int id;
    if (!name || !name[0]) return -1;
    id = gv3_aixd_add(ir, AIXD_ASSIGN, 0, 0, 0, expr, -1, name);
    if (id >= 0) ir->node[id].c = next;
    return id;
}
int gv3_aixd_if(AixdIr *ir, int cond, int then_s, int else_s, int next) {
    int id = gv3_aixd_add(ir, AIXD_IF, 0, 0, 0, cond, then_s, 0);
    if (id >= 0) {
        ir->node[id].num = else_s;
        ir->node[id].c = next;
    }
    return id;
}
int gv3_aixd_while(AixdIr *ir, int cond, int body, int next) {
    int id = gv3_aixd_add(ir, AIXD_WHILE, 0, 0, 0, cond, body, 0);
    if (id >= 0) ir->node[id].c = next;
    return id;
}
int gv3_aixd_return(AixdIr *ir, int expr, int next) {
    int id = gv3_aixd_add(ir, AIXD_RETURN, 0, 0, 0, expr, -1, 0);
    if (id >= 0) ir->node[id].c = next;
    return id;
}
int gv3_aixd_seq(AixdIr *ir, int a, int b) {
    return gv3_aixd_add(ir, AIXD_SEQ, 0, 0, 0, a, b, 0);
}
int gv3_aixd_array(AixdIr *ir, u32 ety, int elems) {
    int id = gv3_aixd_add(ir, AIXD_ARRAY, 0, AIXD_TY_ARRAY, 0, elems, -1, 0);
    if (id >= 0) ir->node[id].ety = ety;
    return id;
}
int gv3_aixd_index(AixdIr *ir, int arr, int idx, u32 ty) {
    return gv3_aixd_add(ir, AIXD_INDEX, 0, ty, 0, arr, idx, 0);
}
int gv3_aixd_len(AixdIr *ir, int arr) {
    return gv3_aixd_add(ir, AIXD_LEN, 0, AIXD_TY_I64, 0, arr, -1, 0);
}
int gv3_aixd_store(AixdIr *ir, int arr, int idx, int val, int next) {
    int id = gv3_aixd_add(ir, AIXD_STORE, 0, 0, 0, arr, idx, 0);
    if (id >= 0) {
        ir->node[id].num = val;
        ir->node[id].c = next;
    }
    return id;
}
int gv3_aixd_call(AixdIr *ir, const char *name, int args, u32 ty) {
    if (!name || !name[0]) return -1;
    return gv3_aixd_add(ir, AIXD_CALL, 0, ty, 0, args, -1, name);
}
int gv3_aixd_object(AixdIr *ir, const char *tyname, int fields) {
    int id;
    if (!tyname || !tyname[0]) return -1;
    id = gv3_aixd_add(ir, AIXD_OBJECT, 0, AIXD_TY_OBJECT, 0, fields, -1, tyname);
    return id;
}
int gv3_aixd_field(AixdIr *ir, int obj, const char *name, u32 ty) {
    if (!name || !name[0]) return -1;
    return gv3_aixd_add(ir, AIXD_FIELD, 0, ty, 0, obj, -1, name);
}
int gv3_aixd_fieldset(AixdIr *ir, int obj, const char *name, int val, int next) {
    int id;
    if (!name || !name[0]) return -1;
    id = gv3_aixd_add(ir, AIXD_FIELDSET, 0, 0, 0, obj, val, name);
    if (id >= 0) ir->node[id].c = next;
    return id;
}
int gv3_aixd_iface(AixdIr *ir, const char *name, int methods) {
    if (!name || !name[0]) return -1;
    return gv3_aixd_add(ir, AIXD_IFACE, 0, 0, 0, methods, -1, name);
}
int gv3_aixd_method(AixdIr *ir, const char *name, u32 rty, int next) {
    int id;
    if (!name || !name[0]) return -1;
    id = gv3_aixd_add(ir, AIXD_METHOD, 0, rty, 0, -1, -1, name);
    if (id >= 0) ir->node[id].c = next;
    return id;
}
int gv3_aixd_alloc(AixdIr *ir, u32 ety, int n) {
    int id = gv3_aixd_add(ir, AIXD_ALLOC, 0, AIXD_TY_ARRAY, 0, n, -1, 0);
    if (id >= 0) ir->node[id].ety = ety;
    return id;
}
int gv3_aixd_load(AixdIr *ir, int mem, int idx, u32 ty) {
    return gv3_aixd_add(ir, AIXD_LOAD, 0, ty, 0, mem, idx, 0);
}
int gv3_aixd_memstore(AixdIr *ir, int mem, int idx, int val, int next) {
    int id = gv3_aixd_add(ir, AIXD_MEMSTORE, 0, 0, 0, mem, idx, 0);
    if (id >= 0) {
        ir->node[id].num = val;
        ir->node[id].c = next;
    }
    return id;
}

int gv3_aixd_build_sum(AixdIr *ir) {
    int xs, s0, i0, c_lt, idx, add, asg_s, one, add_i, asg_i, body, loop, ret, seq, decl_i, decl_s, p;
    if (!ir) return SEM_INVALID;
    if (gv3_aixd_init(ir) != SEM_OK) return SEM_INVALID;
    xs = gv3_aixd_param(ir, "xs", AIXD_TY_ARRAY, -1);
    if (xs < 0) return SEM_CAPACITY;
    if (gv3_aixd_set_ety(ir, xs, AIXD_TY_I64) != SEM_OK) return SEM_INVALID;
    s0 = gv3_aixd_const_i64(ir, 0, AIXD_TY_I64);
    i0 = gv3_aixd_const_i64(ir, 0, AIXD_TY_I64);
    if (s0 < 0 || i0 < 0) return SEM_CAPACITY;
    c_lt = gv3_aixd_binary(ir, AIXD_OP_LT,
                           gv3_aixd_var(ir, "i", AIXD_TY_I64),
                           gv3_aixd_len(ir, gv3_aixd_var(ir, "xs", AIXD_TY_ARRAY)),
                           AIXD_TY_BOOL);
    idx = gv3_aixd_index(ir, gv3_aixd_var(ir, "xs", AIXD_TY_ARRAY),
                         gv3_aixd_var(ir, "i", AIXD_TY_I64), AIXD_TY_I64);
    add = gv3_aixd_binary(ir, AIXD_OP_ADD, gv3_aixd_var(ir, "s", AIXD_TY_I64), idx, AIXD_TY_I64);
    asg_s = gv3_aixd_assign(ir, "s", add, -1);
    one = gv3_aixd_const_i64(ir, 1, AIXD_TY_I64);
    add_i = gv3_aixd_binary(ir, AIXD_OP_ADD, gv3_aixd_var(ir, "i", AIXD_TY_I64), one, AIXD_TY_I64);
    asg_i = gv3_aixd_assign(ir, "i", add_i, -1);
    if (c_lt < 0 || idx < 0 || add < 0 || asg_s < 0 || one < 0 || add_i < 0 || asg_i < 0)
        return SEM_CAPACITY;
    if (gv3_aixd_set_c(ir, asg_s, asg_i) != SEM_OK) return SEM_INVALID;
    body = asg_s;
    loop = gv3_aixd_while(ir, c_lt, body, -1);
    ret = gv3_aixd_return(ir, gv3_aixd_var(ir, "s", AIXD_TY_I64), -1);
    if (loop < 0 || ret < 0) return SEM_CAPACITY;
    if (gv3_aixd_set_c(ir, loop, ret) != SEM_OK) return SEM_INVALID;
    decl_i = gv3_aixd_decl(ir, "i", AIXD_TY_I64, i0, loop);
    decl_s = gv3_aixd_decl(ir, "s", AIXD_TY_I64, s0, decl_i);
    if (decl_i < 0 || decl_s < 0) return SEM_CAPACITY;
    seq = decl_s;
    p = gv3_aixd_fn(ir, "sum", AIXD_TY_I64, xs, seq);
    if (p < 0) return SEM_CAPACITY;
    ir->root = p;
    return SEM_OK;
}

static int ax_is_expr(u32 kind) {
    return kind == AIXD_CONST || kind == AIXD_VAR || kind == AIXD_UNARY ||
           kind == AIXD_BINARY || kind == AIXD_CALL || kind == AIXD_ARRAY ||
           kind == AIXD_INDEX || kind == AIXD_LEN || kind == AIXD_ALLOC ||
           kind == AIXD_LOAD || kind == AIXD_OBJECT || kind == AIXD_FIELD;
}
static int ax_is_stmt(u32 kind) {
    return kind == AIXD_DECL || kind == AIXD_ASSIGN || kind == AIXD_IF ||
           kind == AIXD_WHILE || kind == AIXD_RETURN || kind == AIXD_SEQ ||
           kind == AIXD_STORE || kind == AIXD_FIELDSET || kind == AIXD_MEMSTORE ||
           kind == AIXD_CALL;
}
static int ax_op_ok(u32 kind, u32 op) {
    if (kind == AIXD_UNARY) return op == AIXD_OP_NOT || op == AIXD_OP_NEG;
    if (kind != AIXD_BINARY) return op == AIXD_OP_NONE;
    return op >= AIXD_OP_ADD && op <= AIXD_OP_OR;
}

static int ax_validate_node(const AixdIr *ir, u32 i) {
    const AixdNode *n = &ir->node[i];
    if (!gv3_aixd_supported_kind(n->kind) || n->kind == AIXD_UNSUPPORTED) return SEM_UNKNOWN;
    if (!gv3_aixd_supported_ty(n->ty) || (n->ety && !gv3_aixd_supported_ty(n->ety))) return SEM_UNKNOWN;
    if (!ax_op_ok(n->kind, n->op) && n->kind != AIXD_UNARY && n->kind != AIXD_BINARY) {
        if (n->op != AIXD_OP_NONE) return SEM_UNKNOWN;
    }
    if ((n->kind == AIXD_UNARY || n->kind == AIXD_BINARY) && !ax_op_ok(n->kind, n->op))
        return SEM_UNKNOWN;
    if (n->a >= 0 && !ax_child(ir, n->a)) return SEM_INVALID;
    if (n->b >= 0 && !ax_child(ir, n->b)) return SEM_INVALID;
    if (n->c >= 0 && !ax_child(ir, n->c)) return SEM_INVALID;
    if (n->kind == AIXD_FN && (!n->name[0] || n->b < 0)) return SEM_INVALID;
    if ((n->kind == AIXD_PARAM || n->kind == AIXD_LOCAL || n->kind == AIXD_VAR ||
         n->kind == AIXD_DECL || n->kind == AIXD_ASSIGN || n->kind == AIXD_CALL ||
         n->kind == AIXD_FIELD || n->kind == AIXD_FIELDSET || n->kind == AIXD_IFACE ||
         n->kind == AIXD_METHOD || n->kind == AIXD_OBJECT) && !n->name[0])
        return SEM_INVALID;
    if (n->kind == AIXD_UNARY && n->a < 0) return SEM_INVALID;
    if (n->kind == AIXD_BINARY && (n->a < 0 || n->b < 0)) return SEM_INVALID;
    if (n->kind == AIXD_INDEX && (n->a < 0 || n->b < 0)) return SEM_INVALID;
    if (n->kind == AIXD_LEN && n->a < 0) return SEM_INVALID;
    if (n->kind == AIXD_IF && n->a < 0) return SEM_INVALID;
    if (n->kind == AIXD_WHILE && n->a < 0) return SEM_INVALID;
    if (n->kind == AIXD_RETURN && n->a < 0 && n->ty != AIXD_TY_VOID) return SEM_INVALID;
    if (n->kind == AIXD_ASSIGN && n->a < 0) return SEM_INVALID;
    if (n->kind == AIXD_STORE && (n->a < 0 || n->b < 0 || n->num < 0)) return SEM_INVALID;
    if (n->kind == AIXD_FIELD && n->a < 0) return SEM_INVALID;
    if (n->kind == AIXD_LOAD && (n->a < 0 || n->b < 0)) return SEM_INVALID;
    if (n->kind == AIXD_CONST && n->ty == AIXD_TY_BOOL && n->num != 0 && n->num != 1)
        return SEM_INVALID;
    if (n->kind == AIXD_ARRAY && n->ety == AIXD_TY_NONE) return SEM_INVALID;
    return SEM_OK;
}

int gv3_aixd_validate(const AixdIr *ir) {
    u32 i;
    int rc, saw_fn = 0;
    if (!ir || !ir->count) return SEM_INVALID;
    if (ir->root < 0 || (u32)ir->root >= ir->count) return SEM_INVALID;
    for (i = 0; i < ir->count; i++) {
        rc = ax_validate_node(ir, i);
        if (rc != SEM_OK) return rc;
        if (ir->node[i].kind == AIXD_FN) saw_fn = 1;
        if (ir->node[i].kind == AIXD_UNSUPPORTED) return SEM_UNKNOWN;
    }
    if (!saw_fn && ir->node[ir->root].kind != AIXD_MODULE) return SEM_INVALID;
    return SEM_OK;
}

static int ax_find_fn(const AixdIr *ir, const char *name) {
    u32 i;
    for (i = 0; i < ir->count; i++)
        if (ir->node[i].kind == AIXD_FN && ax_eq(ir->node[i].name, name)) return (int)i;
    return -1;
}
static int ax_fn_at(const AixdIr *ir, u32 index) {
    u32 i, n = 0;
    for (i = 0; i < ir->count; i++) {
        if (ir->node[i].kind == AIXD_FN) {
            if (n == index) return (int)i;
            n++;
        }
    }
    return -1;
}
u32 gv3_aixd_fn_count(const AixdIr *ir) {
    u32 i, n = 0;
    if (!ir) return 0;
    for (i = 0; i < ir->count; i++) if (ir->node[i].kind == AIXD_FN) n++;
    return n;
}
int gv3_aixd_fn_name(const AixdIr *ir, u32 index, char *name, u32 cap) {
    int fn;
    if (!ir || !name || cap < 2) return SEM_INVALID;
    fn = ax_fn_at(ir, index);
    if (fn < 0) return SEM_UNKNOWN;
    ax_copy(name, cap, ir->node[fn].name);
    return SEM_OK;
}

static int ax_ty_compat(u32 a, u32 b) {
    if (!a || !b) return 1;
    if (a == b) return 1;
    if (ax_int_ty(a) && ax_int_ty(b) && a != AIXD_TY_F64 && b != AIXD_TY_F64) return 1;
    return 0;
}

int gv3_aixd_typecheck(const AixdIr *ir) {
    u32 i;
    int rc;
    const AixdNode *n;
    rc = gv3_aixd_validate(ir);
    if (rc != SEM_OK) return rc;
    for (i = 0; i < ir->count; i++) {
        n = &ir->node[i];
        if (n->kind == AIXD_BINARY) {
            if (!ax_is_expr(ir->node[n->a].kind) || !ax_is_expr(ir->node[n->b].kind))
                return SEM_INVALID;
            if (n->op >= AIXD_OP_ADD && n->op <= AIXD_OP_MOD) {
                if (!ax_num_ty(ir->node[n->a].ty) || !ax_num_ty(ir->node[n->b].ty))
                    return SEM_UNKNOWN;
            }
        }
        if (n->kind == AIXD_UNARY && !ax_is_expr(ir->node[n->a].kind)) return SEM_INVALID;
        if (n->kind == AIXD_IF && !ax_is_expr(ir->node[n->a].kind)) return SEM_INVALID;
        if (n->kind == AIXD_WHILE && !ax_is_expr(ir->node[n->a].kind)) return SEM_INVALID;
        if (n->kind == AIXD_INDEX) {
            if (ir->node[n->a].ty && ir->node[n->a].ty != AIXD_TY_ARRAY) return SEM_UNKNOWN;
        }
        if (n->kind == AIXD_LEN) {
            if (ir->node[n->a].ty && ir->node[n->a].ty != AIXD_TY_ARRAY) return SEM_UNKNOWN;
        }
        if (n->kind == AIXD_CALL && ax_find_fn(ir, n->name) < 0) {
            /* Interface method names may be unresolved until object dispatch. */
            u32 k, found = 0;
            for (k = 0; k < ir->count; k++)
                if (ir->node[k].kind == AIXD_METHOD && ax_eq(ir->node[k].name, n->name))
                    found = 1;
            if (!found) return SEM_UNKNOWN;
        }
        if (n->kind == AIXD_ASSIGN || n->kind == AIXD_DECL) {
            if (n->a >= 0 && !ax_is_expr(ir->node[n->a].kind) && n->kind == AIXD_ASSIGN)
                return SEM_INVALID;
        }
        if (n->kind == AIXD_FN && n->ty == AIXD_TY_ARRAY) return SEM_UNKNOWN;
        if ((n->kind == AIXD_IF || n->kind == AIXD_WHILE) && n->b >= 0 &&
            !ax_is_stmt(ir->node[n->b].kind) && ir->node[n->b].kind != AIXD_SEQ)
            return SEM_INVALID;
    }
    return SEM_OK;
}

static int ax_env_find(AixdEnv *e, const char *name) {
    u32 i;
    for (i = 0; i < e->n; i++) if (ax_eq(e->name[i], name)) return (int)i;
    return -1;
}
static int ax_env_bind(AixdEnv *e, const char *name, const AixdVal *v) {
    int id = ax_env_find(e, name);
    if (id >= 0) { e->val[id] = *v; return 1; }
    if (e->n >= AIXD_BIND_MAX) return 0;
    ax_copy(e->name[e->n], AIXD_WORD, name);
    e->val[e->n] = *v;
    e->n++;
    return 1;
}

static int ax_eval_expr(const AixdIr *ir, int id, AixdEnv *env, AixdHeap *heap,
                        u32 depth, u32 calls, AixdVal *out);
static int ax_exec(const AixdIr *ir, int id, AixdEnv *env, AixdHeap *heap,
                   u32 depth, u32 calls, AixdVal *ret, int *returned);
static int ax_eval_fn(const AixdIr *ir, int fn, const AixdVal *args, u32 nargs,
                      AixdHeap *heap, u32 depth, u32 calls, AixdVal *out);

static int ax_arr_new(AixdHeap *h, u32 ety, u32 n, u32 *handle) {
    u32 i;
    if (!h || n > AIXD_ELEM_MAX) return SEM_CAPACITY;
    for (i = 0; i < AIXD_ARR_MAX; i++) {
        if (!h->arr[i].used) {
            ax_zero(&h->arr[i], (u32)sizeof h->arr[i]);
            h->arr[i].used = 1;
            h->arr[i].ety = ety ? ety : AIXD_TY_I64;
            h->arr[i].n = n;
            *handle = i;
            if (i + 1 > h->narr) h->narr = i + 1;
            return SEM_OK;
        }
    }
    return SEM_CAPACITY;
}
static int ax_obj_new(AixdHeap *h, const char *tyname, u32 *handle) {
    u32 i;
    if (!h) return SEM_INVALID;
    for (i = 0; i < AIXD_OBJ_MAX; i++) {
        if (!h->obj[i].used) {
            ax_zero(&h->obj[i], (u32)sizeof h->obj[i]);
            h->obj[i].used = 1;
            ax_copy(h->obj[i].tyname, AIXD_WORD, tyname);
            *handle = i;
            if (i + 1 > h->nobj) h->nobj = i + 1;
            return SEM_OK;
        }
    }
    return SEM_CAPACITY;
}

static int ax_truth(const AixdVal *v) {
    if (v->ty == AIXD_TY_F64) return ax_f64(v->fbits) != 0.0;
    if (v->ty == AIXD_TY_ARRAY || v->ty == AIXD_TY_OBJECT) return 1;
    return v->i != 0;
}

static int ax_eval_call(const AixdIr *ir, int id, AixdEnv *env, AixdHeap *heap,
                        u32 depth, u32 calls, AixdVal *out) {
    AixdVal args[AIXD_PARAM_MAX];
    u32 nargs = 0;
    int arg, fn, rc;
    if (calls >= AIXD_CALL_MAX) return SEM_CAPACITY;
    fn = ax_find_fn(ir, ir->node[id].name);
    if (fn < 0) return SEM_UNKNOWN;
    arg = ir->node[id].a;
    while (arg >= 0 && (u32)arg < ir->count && nargs < AIXD_PARAM_MAX) {
        rc = ax_eval_expr(ir, arg, env, heap, depth + 1, calls, &args[nargs]);
        if (rc != SEM_OK) return rc;
        nargs++;
        arg = ir->node[arg].c;
    }
    return ax_eval_fn(ir, fn, args, nargs, heap, depth + 1, calls + 1, out);
}

static int ax_eval_expr(const AixdIr *ir, int id, AixdEnv *env, AixdHeap *heap,
                        u32 depth, u32 calls, AixdVal *out) {
    const AixdNode *n;
    AixdVal L, R, V;
    int rc, slot;
    u32 h, k, cnt;
    i64 iv;
    double dl, dr, d;
    if (!ir || !env || !heap || !out || id < 0 || (u32)id >= ir->count || depth >= AIXD_DEPTH_MAX)
        return SEM_INVALID;
    n = &ir->node[id];
    ax_zero(out, (u32)sizeof *out);
    if (n->kind == AIXD_CONST) {
        out->ty = n->ty ? n->ty : AIXD_TY_I64;
        out->i = ax_cast_int(n->num, out->ty);
        out->fbits = n->fbits;
        return SEM_OK;
    }
    if (n->kind == AIXD_VAR) {
        slot = ax_env_find(env, n->name);
        if (slot < 0) return SEM_UNKNOWN;
        *out = env->val[slot];
        if (n->ty) out->ty = n->ty;
        return SEM_OK;
    }
    if (n->kind == AIXD_CALL)
        return ax_eval_call(ir, id, env, heap, depth, calls, out);
    if (n->kind == AIXD_UNARY) {
        rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &L);
        if (rc != SEM_OK) return rc;
        out->ty = n->ty ? n->ty : L.ty;
        if (n->op == AIXD_OP_NOT) { out->ty = AIXD_TY_BOOL; out->i = ax_truth(&L) ? 0 : 1; return SEM_OK; }
        if (n->op == AIXD_OP_NEG) {
            if (L.ty == AIXD_TY_F64) { out->ty = AIXD_TY_F64; out->fbits = ax_bits(-ax_f64(L.fbits)); return SEM_OK; }
            if (L.i == (-9223372036854775807LL - 1)) return SEM_CAPACITY;
            out->i = ax_cast_int(-L.i, out->ty);
            return SEM_OK;
        }
        return SEM_UNKNOWN;
    }
    if (n->kind == AIXD_BINARY) {
        rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &L);
        if (rc != SEM_OK) return rc;
        if (n->op == AIXD_OP_AND) {
            out->ty = AIXD_TY_BOOL;
            if (!ax_truth(&L)) { out->i = 0; return SEM_OK; }
            rc = ax_eval_expr(ir, n->b, env, heap, depth + 1, calls, &R);
            if (rc != SEM_OK) return rc;
            out->i = ax_truth(&R) ? 1 : 0;
            return SEM_OK;
        }
        if (n->op == AIXD_OP_OR) {
            out->ty = AIXD_TY_BOOL;
            if (ax_truth(&L)) { out->i = 1; return SEM_OK; }
            rc = ax_eval_expr(ir, n->b, env, heap, depth + 1, calls, &R);
            if (rc != SEM_OK) return rc;
            out->i = ax_truth(&R) ? 1 : 0;
            return SEM_OK;
        }
        rc = ax_eval_expr(ir, n->b, env, heap, depth + 1, calls, &R);
        if (rc != SEM_OK) return rc;
        if (L.ty == AIXD_TY_F64 || R.ty == AIXD_TY_F64 || n->ty == AIXD_TY_F64) {
            dl = L.ty == AIXD_TY_F64 ? ax_f64(L.fbits) : (double)L.i;
            dr = R.ty == AIXD_TY_F64 ? ax_f64(R.fbits) : (double)R.i;
            out->ty = AIXD_TY_F64;
            if (n->op == AIXD_OP_ADD) d = dl + dr;
            else if (n->op == AIXD_OP_SUB) d = dl - dr;
            else if (n->op == AIXD_OP_MUL) d = dl * dr;
            else if (n->op == AIXD_OP_DIV) { if (dr == 0.0) return SEM_INVALID; d = dl / dr; }
            else if (n->op == AIXD_OP_EQ) { out->ty = AIXD_TY_BOOL; out->i = dl == dr; return SEM_OK; }
            else if (n->op == AIXD_OP_NE) { out->ty = AIXD_TY_BOOL; out->i = dl != dr; return SEM_OK; }
            else if (n->op == AIXD_OP_LT) { out->ty = AIXD_TY_BOOL; out->i = dl < dr; return SEM_OK; }
            else if (n->op == AIXD_OP_LE) { out->ty = AIXD_TY_BOOL; out->i = dl <= dr; return SEM_OK; }
            else if (n->op == AIXD_OP_GT) { out->ty = AIXD_TY_BOOL; out->i = dl > dr; return SEM_OK; }
            else if (n->op == AIXD_OP_GE) { out->ty = AIXD_TY_BOOL; out->i = dl >= dr; return SEM_OK; }
            else if (n->op == AIXD_OP_MOD) return SEM_UNKNOWN;
            else return SEM_UNKNOWN;
            out->fbits = ax_bits(d);
            return SEM_OK;
        }
        out->ty = n->ty ? n->ty : AIXD_TY_I64;
        if (n->op == AIXD_OP_ADD) { if (!ax_add_ok(L.i, R.i, &iv)) return SEM_CAPACITY; }
        else if (n->op == AIXD_OP_SUB) { if (!ax_sub_ok(L.i, R.i, &iv)) return SEM_CAPACITY; }
        else if (n->op == AIXD_OP_MUL) { if (!ax_mul_ok(L.i, R.i, &iv)) return SEM_CAPACITY; }
        else if (n->op == AIXD_OP_DIV) {
            if (!R.i) return SEM_INVALID;
            if (L.i == (-9223372036854775807LL - 1) && R.i == -1) return SEM_CAPACITY;
            iv = L.i / R.i;
        } else if (n->op == AIXD_OP_MOD) {
            if (!R.i) return SEM_INVALID;
            if (L.i == (-9223372036854775807LL - 1) && R.i == -1) return SEM_CAPACITY;
            iv = L.i % R.i;
        } else if (n->op == AIXD_OP_EQ) { out->ty = AIXD_TY_BOOL; iv = L.i == R.i; }
        else if (n->op == AIXD_OP_NE) { out->ty = AIXD_TY_BOOL; iv = L.i != R.i; }
        else if (n->op == AIXD_OP_LT) { out->ty = AIXD_TY_BOOL; iv = L.i < R.i; }
        else if (n->op == AIXD_OP_LE) { out->ty = AIXD_TY_BOOL; iv = L.i <= R.i; }
        else if (n->op == AIXD_OP_GT) { out->ty = AIXD_TY_BOOL; iv = L.i > R.i; }
        else if (n->op == AIXD_OP_GE) { out->ty = AIXD_TY_BOOL; iv = L.i >= R.i; }
        else return SEM_UNKNOWN;
        out->i = ax_cast_int(iv, out->ty);
        return SEM_OK;
    }
    if (n->kind == AIXD_ARRAY) {
        cnt = 0;
        k = n->a >= 0 ? (u32)n->a : 0;
        rc = ax_arr_new(heap, n->ety, 0, &h);
        if (rc != SEM_OK) return rc;
        while (n->a >= 0 && ax_child(ir, (int)k) && cnt < AIXD_ELEM_MAX) {
            rc = ax_eval_expr(ir, (int)k, env, heap, depth + 1, calls, &V);
            if (rc != SEM_OK) return rc;
            if (heap->arr[h].ety == AIXD_TY_F64) heap->arr[h].f[cnt] = V.fbits;
            else heap->arr[h].e[cnt] = V.i;
            cnt++;
            if (ir->node[k].c < 0) break;
            k = (u32)ir->node[k].c;
        }
        heap->arr[h].n = cnt;
        out->ty = AIXD_TY_ARRAY;
        out->handle = h;
        out->i = (i64)h;
        return SEM_OK;
    }
    if (n->kind == AIXD_ALLOC) {
        rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &L);
        if (rc != SEM_OK) return rc;
        if (L.i < 0 || L.i > AIXD_ELEM_MAX) return SEM_CAPACITY;
        rc = ax_arr_new(heap, n->ety, (u32)L.i, &h);
        if (rc != SEM_OK) return rc;
        out->ty = AIXD_TY_ARRAY;
        out->handle = h;
        out->i = (i64)h;
        return SEM_OK;
    }
    if (n->kind == AIXD_INDEX || n->kind == AIXD_LOAD) {
        rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &L);
        if (rc != SEM_OK) return rc;
        rc = ax_eval_expr(ir, n->b, env, heap, depth + 1, calls, &R);
        if (rc != SEM_OK) return rc;
        if (L.ty != AIXD_TY_ARRAY || L.handle >= AIXD_ARR_MAX || !heap->arr[L.handle].used)
            return SEM_INVALID;
        if (R.i < 0 || (u32)R.i >= heap->arr[L.handle].n) return SEM_INVALID;
        out->ty = heap->arr[L.handle].ety;
        if (out->ty == AIXD_TY_F64) out->fbits = heap->arr[L.handle].f[R.i];
        else out->i = heap->arr[L.handle].e[R.i];
        return SEM_OK;
    }
    if (n->kind == AIXD_LEN) {
        rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &L);
        if (rc != SEM_OK) return rc;
        if (L.ty != AIXD_TY_ARRAY || L.handle >= AIXD_ARR_MAX || !heap->arr[L.handle].used)
            return SEM_INVALID;
        out->ty = AIXD_TY_I64;
        out->i = (i64)heap->arr[L.handle].n;
        return SEM_OK;
    }
    if (n->kind == AIXD_OBJECT) {
        rc = ax_obj_new(heap, n->name, &h);
        if (rc != SEM_OK) return rc;
        k = n->a >= 0 ? (u32)n->a : 0;
        while (n->a >= 0 && ax_child(ir, (int)k) && heap->obj[h].n < AIXD_FIELD_MAX) {
            if (ir->node[k].kind != AIXD_DECL && ir->node[k].kind != AIXD_FIELD &&
                ir->node[k].kind != AIXD_CONST && ir->node[k].kind != AIXD_PARAM)
                break;
            ax_copy(heap->obj[h].fname[heap->obj[h].n], AIXD_WORD, ir->node[k].name);
            if (ir->node[k].a >= 0) {
                rc = ax_eval_expr(ir, ir->node[k].a, env, heap, depth + 1, calls, &V);
                if (rc != SEM_OK) return rc;
            } else {
                ax_zero(&V, (u32)sizeof V);
                V.ty = ir->node[k].ty;
                V.i = ir->node[k].num;
            }
            heap->obj[h].fval[heap->obj[h].n] = V;
            heap->obj[h].n++;
            if (ir->node[k].c < 0) break;
            k = (u32)ir->node[k].c;
        }
        out->ty = AIXD_TY_OBJECT;
        out->handle = h;
        out->i = (i64)h;
        return SEM_OK;
    }
    if (n->kind == AIXD_FIELD) {
        rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &L);
        if (rc != SEM_OK) return rc;
        if (L.ty != AIXD_TY_OBJECT || L.handle >= AIXD_OBJ_MAX || !heap->obj[L.handle].used)
            return SEM_INVALID;
        for (k = 0; k < heap->obj[L.handle].n; k++) {
            if (ax_eq(heap->obj[L.handle].fname[k], n->name)) {
                *out = heap->obj[L.handle].fval[k];
                return SEM_OK;
            }
        }
        return SEM_UNKNOWN;
    }
    return SEM_UNKNOWN;
}

static int ax_stmt_list(const AixdIr *ir, int id, AixdEnv *env, AixdHeap *heap,
                        u32 depth, u32 calls, AixdVal *ret, int *returned);

static int ax_exec(const AixdIr *ir, int id, AixdEnv *env, AixdHeap *heap,
                   u32 depth, u32 calls, AixdVal *ret, int *returned) {
    const AixdNode *n;
    AixdVal v, cond, arr, idx, obj;
    int rc;
    u32 steps, k;
    if (!ir || !env || !heap || !ret || !returned) return SEM_INVALID;
    if (id < 0) return SEM_OK;
    if ((u32)id >= ir->count || depth >= AIXD_DEPTH_MAX) return SEM_INVALID;
    n = &ir->node[id];
    if (n->kind == AIXD_SEQ) {
        rc = ax_stmt_list(ir, n->a, env, heap, depth + 1, calls, ret, returned);
        if (rc != SEM_OK || *returned) return rc;
        return ax_stmt_list(ir, n->b, env, heap, depth + 1, calls, ret, returned);
    }
    if (n->kind == AIXD_DECL) {
        ax_zero(&v, (u32)sizeof v);
        v.ty = n->ty ? n->ty : AIXD_TY_I64;
        if (n->a >= 0) {
            rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &v);
            if (rc != SEM_OK) return rc;
        }
        if (!ax_env_bind(env, n->name, &v)) return SEM_CAPACITY;
        return SEM_OK;
    }
    if (n->kind == AIXD_ASSIGN) {
        rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &v);
        if (rc != SEM_OK) return rc;
        if (ax_env_find(env, n->name) < 0) return SEM_UNKNOWN;
        if (!ax_env_bind(env, n->name, &v)) return SEM_CAPACITY;
        return SEM_OK;
    }
    if (n->kind == AIXD_RETURN) {
        if (n->a >= 0) {
            rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, ret);
            if (rc != SEM_OK) return rc;
        }
        *returned = 1;
        return SEM_OK;
    }
    if (n->kind == AIXD_IF) {
        rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &cond);
        if (rc != SEM_OK) return rc;
        if (ax_truth(&cond)) return ax_stmt_list(ir, n->b, env, heap, depth + 1, calls, ret, returned);
        if (n->num >= 0) return ax_stmt_list(ir, (int)n->num, env, heap, depth + 1, calls, ret, returned);
        return SEM_OK;
    }
    if (n->kind == AIXD_WHILE) {
        steps = 0;
        for (;;) {
            rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &cond);
            if (rc != SEM_OK) return rc;
            if (!ax_truth(&cond)) break;
            if (steps >= AIXD_LOOP_MAX) return SEM_CAPACITY;
            rc = ax_stmt_list(ir, n->b, env, heap, depth + 1, calls, ret, returned);
            if (rc != SEM_OK) return rc;
            if (*returned) return SEM_OK;
            steps++;
        }
        return SEM_OK;
    }
    if (n->kind == AIXD_STORE || n->kind == AIXD_MEMSTORE) {
        rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &arr);
        if (rc != SEM_OK) return rc;
        rc = ax_eval_expr(ir, n->b, env, heap, depth + 1, calls, &idx);
        if (rc != SEM_OK) return rc;
        rc = ax_eval_expr(ir, (int)n->num, env, heap, depth + 1, calls, &v);
        if (rc != SEM_OK) return rc;
        if (arr.ty != AIXD_TY_ARRAY || arr.handle >= AIXD_ARR_MAX || !heap->arr[arr.handle].used)
            return SEM_INVALID;
        if (idx.i < 0 || (u32)idx.i >= heap->arr[arr.handle].n) return SEM_INVALID;
        if (heap->arr[arr.handle].ety == AIXD_TY_F64) heap->arr[arr.handle].f[idx.i] = v.fbits;
        else heap->arr[arr.handle].e[idx.i] = v.i;
        return SEM_OK;
    }
    if (n->kind == AIXD_FIELDSET) {
        rc = ax_eval_expr(ir, n->a, env, heap, depth + 1, calls, &obj);
        if (rc != SEM_OK) return rc;
        rc = ax_eval_expr(ir, n->b, env, heap, depth + 1, calls, &v);
        if (rc != SEM_OK) return rc;
        if (obj.ty != AIXD_TY_OBJECT || obj.handle >= AIXD_OBJ_MAX || !heap->obj[obj.handle].used)
            return SEM_INVALID;
        for (k = 0; k < heap->obj[obj.handle].n; k++) {
            if (ax_eq(heap->obj[obj.handle].fname[k], n->name)) {
                heap->obj[obj.handle].fval[k] = v;
                return SEM_OK;
            }
        }
        if (heap->obj[obj.handle].n >= AIXD_FIELD_MAX) return SEM_CAPACITY;
        ax_copy(heap->obj[obj.handle].fname[heap->obj[obj.handle].n], AIXD_WORD, n->name);
        heap->obj[obj.handle].fval[heap->obj[obj.handle].n] = v;
        heap->obj[obj.handle].n++;
        return SEM_OK;
    }
    if (n->kind == AIXD_CALL) {
        rc = ax_eval_expr(ir, id, env, heap, depth, calls, &v);
        return rc;
    }
    if (ax_is_expr(n->kind)) {
        rc = ax_eval_expr(ir, id, env, heap, depth, calls, ret);
        if (rc != SEM_OK) return rc;
        *returned = 1;
        return SEM_OK;
    }
    return SEM_UNKNOWN;
}

static int ax_stmt_list(const AixdIr *ir, int id, AixdEnv *env, AixdHeap *heap,
                        u32 depth, u32 calls, AixdVal *ret, int *returned) {
    int rc;
    while (id >= 0 && (u32)id < ir->count && !*returned) {
        rc = ax_exec(ir, id, env, heap, depth, calls, ret, returned);
        if (rc != SEM_OK) return rc;
        if (*returned) return SEM_OK;
        if (ax_is_stmt(ir->node[id].kind) || ir->node[id].kind == AIXD_SEQ)
            id = ir->node[id].c;
        else break;
    }
    return SEM_OK;
}

static int ax_eval_fn(const AixdIr *ir, int fn, const AixdVal *args, u32 nargs,
                      AixdHeap *heap, u32 depth, u32 calls, AixdVal *out) {
    AixdEnv env;
    u32 n = 0, nparam = 0;
    int p, rc, returned = 0;
    AixdVal ret;
    if (!ir || fn < 0 || (u32)fn >= ir->count || ir->node[fn].kind != AIXD_FN) return SEM_INVALID;
    ax_zero(&env, (u32)sizeof env);
    ax_zero(&ret, (u32)sizeof ret);
    p = ir->node[fn].a;
    while (p >= 0 && (u32)p < ir->count && ir->node[p].kind == AIXD_PARAM && nparam < AIXD_PARAM_MAX) {
        nparam++;
        p = ir->node[p].c;
    }
    if (nargs != nparam) return SEM_INVALID;
    if (nargs && !args) return SEM_INVALID;
    p = ir->node[fn].a;
    while (p >= 0 && (u32)p < ir->count && n < nparam) {
        if (!ax_env_bind(&env, ir->node[p].name, &args[n])) return SEM_CAPACITY;
        n++;
        p = ir->node[p].c;
    }
    rc = ax_stmt_list(ir, ir->node[fn].b, &env, heap, depth, calls, &ret, &returned);
    if (rc != SEM_OK) return rc;
    if (!returned) return SEM_UNKNOWN;
    if (ir->node[fn].ty && ret.ty && !ax_ty_compat(ir->node[fn].ty, ret.ty) &&
        !(ir->node[fn].ty == AIXD_TY_I64 && ax_int_ty(ret.ty)))
        return SEM_UNKNOWN;
    *out = ret;
    if (ir->node[fn].ty) out->ty = ir->node[fn].ty;
    if (out->ty == AIXD_TY_I64 || out->ty == AIXD_TY_U32 || out->ty == AIXD_TY_BOOL)
        out->i = ax_cast_int(out->i, out->ty);
    return SEM_OK;
}

int gv3_aixd_eval(const AixdIr *ir, u32 fn, const AixdVal *args, u32 nargs, AixdVal *out) {
    AixdHeap heap;
    int id, rc;
    rc = gv3_aixd_typecheck(ir);
    if (rc != SEM_OK) return rc;
    if (!out) return SEM_INVALID;
    id = ax_fn_at(ir, fn);
    if (id < 0) return SEM_UNKNOWN;
    ax_zero(&heap, (u32)sizeof heap);
    return ax_eval_fn(ir, id, args, nargs, &heap, 0, 0, out);
}

int gv3_aixd_eval_i64(const AixdIr *ir, u32 fn, const i64 *args, u32 nargs, i64 *out) {
    AixdVal av[AIXD_PARAM_MAX], ov;
    u32 i;
    int rc;
    if (!out) return SEM_INVALID;
    if (nargs > AIXD_PARAM_MAX) return SEM_CAPACITY;
    if (nargs && !args) return SEM_INVALID;
    for (i = 0; i < nargs; i++) {
        ax_zero(&av[i], (u32)sizeof av[i]);
        av[i].ty = AIXD_TY_I64;
        av[i].i = args[i];
    }
    rc = gv3_aixd_eval(ir, fn, av, nargs, &ov);
    if (rc != SEM_OK) return rc;
    if (ov.ty == AIXD_TY_F64) return SEM_UNKNOWN;
    *out = ov.i;
    return SEM_OK;
}

static int ax_eval_array_id(const AixdIr *ir, int fn, const i64 *vals, u32 n, i64 *out) {
    AixdVal arg, ov;
    AixdHeap heap;
    u32 i, h;
    int rc, param;
    if (!out || (n && !vals)) return SEM_INVALID;
    if (n > AIXD_ELEM_MAX) return SEM_CAPACITY;
    if (fn < 0) return SEM_UNKNOWN;
    param = ir->node[fn].a;
    if (!ax_child(ir,param) || param < 0 || ir->node[param].kind != AIXD_PARAM ||
        ir->node[param].ty != AIXD_TY_ARRAY || ir->node[param].c >= 0) return SEM_INVALID;
    ax_zero(&heap, (u32)sizeof heap);
    rc = ax_arr_new(&heap, AIXD_TY_I64, n, &h);
    if (rc != SEM_OK) return rc;
    for (i = 0; i < n; i++) heap.arr[h].e[i] = vals[i];
    ax_zero(&arg, (u32)sizeof arg);
    arg.ty = AIXD_TY_ARRAY;
    arg.handle = h;
    arg.i = (i64)h;
    rc = ax_eval_fn(ir, fn, &arg, 1, &heap, 0, 0, &ov);
    if (rc != SEM_OK) return rc;
    if (!ax_int_ty(ov.ty)) return SEM_UNKNOWN;
    *out = ov.i;
    return SEM_OK;
}

int gv3_aixd_eval_array(const AixdIr *ir, u32 fn, const i64 *vals, u32 n, i64 *out) {
    int rc = gv3_aixd_typecheck(ir);
    if (rc != SEM_OK) return rc;
    return ax_eval_array_id(ir,ax_fn_at(ir,fn),vals,n,out);
}

int gv3_aixd_eval_sum(const AixdIr *ir, const i64 *vals, u32 n, i64 *out) {
    int fn, rc = gv3_aixd_typecheck(ir);
    if (rc != SEM_OK) return rc;
    fn = ax_find_fn(ir,"sum");
    if (fn < 0) fn = ax_fn_at(ir,0);
    return ax_eval_array_id(ir,fn,vals,n,out);
}

static int ax_put(char *out, u32 cap, u32 *n, const char *s) {
    u32 i = 0;
    if (!out || !cap || !n) return 0;
    while (s[i]) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = s[i++];
    }
    out[*n] = 0;
    return 1;
}
static int ax_puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24];
    u32 i = 24;
    u64 x;
    if (v < 0) {
        if (!ax_put(out, cap, n, "-")) return 0;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else x = (u64)v;
    if (!x) return ax_put(out, cap, n, "0");
    while (x) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    {
        char d[24];
        u32 k = 0, j;
        for (j = i; j < 24; j++) d[k++] = t[j];
        d[k] = 0;
        return ax_put(out, cap, n, d);
    }
}
static const char *ax_ty_name(u32 ty) {
    if (ty == AIXD_TY_I64) return "i64";
    if (ty == AIXD_TY_U32) return "u32";
    if (ty == AIXD_TY_F64) return "f64";
    if (ty == AIXD_TY_BOOL) return "bool";
    if (ty == AIXD_TY_ARRAY) return "array";
    if (ty == AIXD_TY_OBJECT) return "object";
    if (ty == AIXD_TY_VOID) return "void";
    return "none";
}
static const char *ax_kind_name(u32 k) {
    switch (k) {
    case AIXD_MODULE: return "module";
    case AIXD_TYPE: return "type";
    case AIXD_FN: return "fn";
    case AIXD_PARAM: return "param";
    case AIXD_LOCAL: return "local";
    case AIXD_CONST: return "const";
    case AIXD_VAR: return "var";
    case AIXD_UNARY: return "unary";
    case AIXD_BINARY: return "binary";
    case AIXD_CALL: return "call";
    case AIXD_DECL: return "decl";
    case AIXD_ASSIGN: return "assign";
    case AIXD_IF: return "if";
    case AIXD_WHILE: return "while";
    case AIXD_RETURN: return "return";
    case AIXD_SEQ: return "seq";
    case AIXD_ARRAY: return "array";
    case AIXD_INDEX: return "index";
    case AIXD_LEN: return "len";
    case AIXD_STORE: return "store";
    case AIXD_ALLOC: return "alloc";
    case AIXD_LOAD: return "load";
    case AIXD_MEMSTORE: return "memstore";
    case AIXD_OBJECT: return "object";
    case AIXD_FIELD: return "field";
    case AIXD_FIELDSET: return "fieldset";
    case AIXD_IFACE: return "iface";
    case AIXD_METHOD: return "method";
    default: return "unsupported";
    }
}

int gv3_aixd_raise(const AixdIr *ir, char *out, u32 cap) {
    u32 i, n = 0;
    int rc;
    if (!out || cap < 2) return SEM_INVALID;
    out[0] = 0;
    rc = gv3_aixd_validate(ir);
    if (rc != SEM_OK) return rc;
    if (!ax_put(out, cap, &n, "aixd-ir\n")) return SEM_CAPACITY;
    for (i = 0; i < ir->count; i++) {
        if (!ax_put(out, cap, &n, ax_kind_name(ir->node[i].kind))) return SEM_CAPACITY;
        if (ir->node[i].name[0]) {
            if (!ax_put(out, cap, &n, " ")) return SEM_CAPACITY;
            if (!ax_put(out, cap, &n, ir->node[i].name)) return SEM_CAPACITY;
        }
        if (!ax_put(out, cap, &n, " : ")) return SEM_CAPACITY;
        if (!ax_put(out, cap, &n, ax_ty_name(ir->node[i].ty))) return SEM_CAPACITY;
        if (ir->node[i].kind == AIXD_CONST) {
            if (!ax_put(out, cap, &n, " = ")) return SEM_CAPACITY;
            if (!ax_puti(out, cap, &n, ir->node[i].num)) return SEM_CAPACITY;
        }
        if (!ax_put(out, cap, &n, "\n")) return SEM_CAPACITY;
    }
    return SEM_OK;
}
