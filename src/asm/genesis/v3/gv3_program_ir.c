/* Language-independent evaluation of parsed program IR. */
#include "gv3_program_ir.h"
#include "gv3_ast.h"

#define GV3_DEN_MASM 2
enum {
    MASM_MOV = 1, MASM_ADD, MASM_SUB, MASM_IMUL, MASM_AND, MASM_OR, MASM_XOR,
    MASM_CMP, MASM_INC, MASM_DEC, MASM_NEG, MASM_RET, MASM_JMP,
    MASM_JE, MASM_JNE, MASM_JL, MASM_JLE, MASM_JG, MASM_JGE
};

#define IR_BIND_MAX 12
#define IR_DEPTH_MAX 32
#define IR_CALL_MAX 16
#define IR_LOOP_MAX 4096

typedef struct {
    char name[IR_BIND_MAX][SEM_WORD];
    i64 val[IR_BIND_MAX];
    u32 ty[IR_BIND_MAX];
    u32 n;
} IrEnv;

static int ir_mul_ok(i64 a, i64 b, i64 *out) {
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
static int ir_add_ok(i64 a, i64 b, i64 *out) {
    if (b > 0 && a > 9223372036854775807LL - b) return 0;
    if (b < 0 && a < (-9223372036854775807LL - 1) - b) return 0;
    *out = a + b;
    return 1;
}
static int ir_sub_ok(i64 a, i64 b, i64 *out) {
    if (b < 0 && a > 9223372036854775807LL + b) return 0;
    if (b > 0 && a < (-9223372036854775807LL - 1) + b) return 0;
    *out = a - b;
    return 1;
}
static i64 ir_cast(i64 v, u32 ty) {
    if (ty == SEM_TY_U32) return (i64)(u32)v;
    return v;
}
static int ir_find(IrEnv *e, const char *name) {
    u32 i;
    for (i = 0; i < e->n; i++) if (sem_eq(e->name[i], name)) return (int)i;
    return -1;
}
static int ir_bind(IrEnv *e, const char *name, i64 v, u32 ty) {
    int id = ir_find(e, name);
    if (id >= 0) {
        e->val[id] = ir_cast(v, ty ? ty : e->ty[id]);
        return 1;
    }
    if (e->n >= IR_BIND_MAX) return 0;
    sem_copy(e->name[e->n], SEM_WORD, name);
    e->ty[e->n] = ty;
    e->val[e->n] = ir_cast(v, ty);
    e->n++;
    return 1;
}
static int ir_find_fn(const SemGraph *g, const char *name) {
    u32 i;
    if (!g || !name) return -1;
    for (i = 0; i < g->count; i++)
        if (g->node[i].kind == SEM_FUNCTION && sem_eq(g->node[i].name, name)) return (int)i;
    return -1;
}

static int ir_eval(const SemGraph *g, int id, IrEnv *env, u32 depth, u32 calls, i64 *out);
static int ir_exec(const SemGraph *g, int id, IrEnv *env, u32 depth, u32 calls, i64 *ret, int *returned);
static int ir_stmt_list(const SemGraph *g, int id, IrEnv *env, u32 depth, u32 calls, i64 *ret, int *returned);

static int ir_eval_call(const SemGraph *g, int id, IrEnv *env, u32 depth, u32 calls, i64 *out) {
    IrEnv local;
    i64 args[4];
    u32 nargs = 0, nparam = 0, pty;
    int fn, p, arg, rc;
    if (calls >= IR_CALL_MAX) return SEM_CAPACITY;
    fn = ir_find_fn(g, g->node[id].name);
    if (fn < 0) return SEM_UNKNOWN;
    arg = g->node[id].a;
    while (arg >= 0 && (u32)arg < g->count && nargs < 4) {
        rc = ir_eval(g, arg, env, depth + 1, calls, &args[nargs]);
        if (rc != SEM_OK) return rc;
        nargs++;
        arg = g->node[arg].c;
    }
    if ((u32)g->node[id].num != nargs) return SEM_INVALID;
    gv_zero(&local, sizeof local);
    p = g->node[fn].b;
    while (p >= 0 && (u32)p < g->count && nparam < 4) {
        if (g->node[p].kind != SEM_VARIABLE) break;
        pty = g->node[p].unit;
        if (!ir_bind(&local, g->node[p].name, nparam < nargs ? args[nparam] : 0, pty)) return SEM_CAPACITY;
        nparam++;
        p = g->node[p].c;
    }
    if (nparam && nargs != nparam) return SEM_INVALID;
    {
        i64 ret = 0;
        int returned = 0;
        rc = ir_stmt_list(g, g->node[fn].a, &local, depth + 1, calls + 1, &ret, &returned);
        if (rc != SEM_OK) return rc;
        if (!returned) return SEM_UNKNOWN;
        *out = ir_cast(ret, g->node[fn].unit ? g->node[fn].unit : SEM_TY_I64);
    }
    return SEM_OK;
}

static int ir_eval(const SemGraph *g, int id, IrEnv *env, u32 depth, u32 calls, i64 *out) {
    i64 left = 0, right = 0, prod = 0;
    u32 ty;
    int rc, slot;
    if (!g || !out || !env || id < 0 || (u32)id >= g->count || depth >= IR_DEPTH_MAX) return SEM_INVALID;
    ty = g->node[id].unit;
    if (g->node[id].kind == SEM_VALUE) {
        *out = ir_cast(g->node[id].num, ty);
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_VARIABLE) {
        slot = ir_find(env, g->node[id].name);
        if (slot < 0) return SEM_UNKNOWN;
        *out = ir_cast(env->val[slot], ty);
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_PROCEDURE)
        return ir_eval_call(g, id, env, depth, calls, out);
    if (g->node[id].kind != SEM_EXPRESSION) return SEM_UNKNOWN;
    if (g->node[id].op == SEM_OP_NOT) {
        rc = ir_eval(g, g->node[id].a, env, depth + 1, calls, &left);
        if (rc != SEM_OK) return rc;
        *out = left ? 0 : 1;
        return SEM_OK;
    }
    rc = ir_eval(g, g->node[id].a, env, depth + 1, calls, &left);
    if (rc != SEM_OK) return rc;
    if (g->node[id].op == SEM_OP_AND) {
        if (!left) { *out = 0; return SEM_OK; }
        rc = ir_eval(g, g->node[id].b, env, depth + 1, calls, &right);
        if (rc != SEM_OK) return rc;
        *out = right ? 1 : 0;
        return SEM_OK;
    }
    if (g->node[id].op == SEM_OP_OR) {
        if (left) { *out = 1; return SEM_OK; }
        rc = ir_eval(g, g->node[id].b, env, depth + 1, calls, &right);
        if (rc != SEM_OK) return rc;
        *out = right ? 1 : 0;
        return SEM_OK;
    }
    rc = ir_eval(g, g->node[id].b, env, depth + 1, calls, &right);
    if (rc != SEM_OK) return rc;
    if (g->node[id].op == SEM_OP_ADD) {
        if (!ir_add_ok(left, right, out)) return SEM_CAPACITY;
    } else if (g->node[id].op == SEM_OP_SUB) {
        if (!ir_sub_ok(left, right, out)) return SEM_CAPACITY;
    } else if (g->node[id].op == SEM_OP_MUL) {
        if (!ir_mul_ok(left, right, &prod)) return SEM_CAPACITY;
        *out = prod;
    } else if (g->node[id].op == SEM_OP_DIV) {
        if (!right) return SEM_INVALID;
        if (left == (-9223372036854775807LL - 1) && right == -1) return SEM_CAPACITY;
        *out = left / right;
    } else if (g->node[id].op == SEM_OP_MOD) {
        if (!right) return SEM_INVALID;
        if (left == (-9223372036854775807LL - 1) && right == -1) return SEM_CAPACITY;
        *out = left % right;
    } else if (g->node[id].op == SEM_OP_EQ) *out = left == right;
    else if (g->node[id].op == SEM_OP_NE) *out = left != right;
    else if (g->node[id].op == SEM_OP_LT) *out = left < right;
    else if (g->node[id].op == SEM_OP_LE) *out = left <= right;
    else if (g->node[id].op == SEM_OP_GT) *out = left > right;
    else if (g->node[id].op == SEM_OP_GE) *out = left >= right;
    else return SEM_UNKNOWN;
    *out = ir_cast(*out, ty ? ty : SEM_TY_I64);
    return SEM_OK;
}

static int ir_stmt_list(const SemGraph *g, int id, IrEnv *env, u32 depth, u32 calls, i64 *ret, int *returned);

static int ir_exec(const SemGraph *g, int id, IrEnv *env, u32 depth, u32 calls, i64 *ret, int *returned) {
    i64 v = 0, cond = 0;
    int rc;
    u32 steps;
    if (!g || !env || !ret || !returned) return SEM_INVALID;
    if (id < 0) return SEM_OK;
    if ((u32)id >= g->count || depth >= IR_DEPTH_MAX) return SEM_INVALID;
    if (g->node[id].kind == SEM_RESULT) {
        rc = ir_eval(g, g->node[id].a, env, depth + 1, calls, &v);
        if (rc != SEM_OK) return rc;
        *ret = v;
        *returned = 1;
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_VARIABLE && g->node[id].num == 1) {
        v = 0;
        if (g->node[id].a >= 0) {
            rc = ir_eval(g, g->node[id].a, env, depth + 1, calls, &v);
            if (rc != SEM_OK) return rc;
        }
        if (!ir_bind(env, g->node[id].name, v, g->node[id].unit)) return SEM_CAPACITY;
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_RELATION) {
        rc = ir_eval(g, g->node[id].b, env, depth + 1, calls, &v);
        if (rc != SEM_OK) return rc;
        if (ir_find(env, g->node[id].name) < 0) return SEM_UNKNOWN;
        if (!ir_bind(env, g->node[id].name, v, g->node[id].unit)) return SEM_CAPACITY;
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_CONDITION) {
        rc = ir_eval(g, g->node[id].a, env, depth + 1, calls, &cond);
        if (rc != SEM_OK) return rc;
        if (cond) return ir_stmt_list(g, g->node[id].b, env, depth + 1, calls, ret, returned);
        if (g->node[id].num >= 0) return ir_stmt_list(g, (int)g->node[id].num, env, depth + 1, calls, ret, returned);
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_QUANTIFIER) {
        steps = 0;
        for (;;) {
            rc = ir_eval(g, g->node[id].a, env, depth + 1, calls, &cond);
            if (rc != SEM_OK) return rc;
            if (!cond) break;
            if (steps >= IR_LOOP_MAX) return SEM_CAPACITY;
            rc = ir_stmt_list(g, g->node[id].b, env, depth + 1, calls, ret, returned);
            if (rc != SEM_OK) return rc;
            if (*returned) return SEM_OK;
            steps++;
        }
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_PROCEDURE) {
        rc = ir_eval_call(g, id, env, depth, calls, &v);
        return rc;
    }
    /* Legacy W02 body: a single expression stored as the function body. */
    if (g->node[id].kind == SEM_EXPRESSION || g->node[id].kind == SEM_VALUE ||
        (g->node[id].kind == SEM_VARIABLE && g->node[id].num != 1)) {
        rc = ir_eval(g, id, env, depth, calls, &v);
        if (rc != SEM_OK) return rc;
        *ret = v;
        *returned = 1;
        return SEM_OK;
    }
    return SEM_UNKNOWN;
}

static int ir_stmt_list(const SemGraph *g, int id, IrEnv *env, u32 depth, u32 calls, i64 *ret, int *returned) {
    int rc;
    while (id >= 0 && (u32)id < g->count && !*returned) {
        rc = ir_exec(g, id, env, depth, calls, ret, returned);
        if (rc != SEM_OK) return rc;
        if (*returned) return SEM_OK;
        /* if/while/decl nodes use c as next statement; expression arg chains must not be walked here. */
        if (g->node[id].kind == SEM_PROCEDURE || g->node[id].kind == SEM_RESULT ||
            g->node[id].kind == SEM_VARIABLE || g->node[id].kind == SEM_RELATION ||
            g->node[id].kind == SEM_CONDITION || g->node[id].kind == SEM_QUANTIFIER)
            id = g->node[id].c;
        else break;
    }
    return SEM_OK;
}

static u32 ir_nparam(const SemGraph *g, int fn) {
    u32 n = 0;
    int p;
    if (!g || fn < 0 || (u32)fn >= g->count || g->node[fn].kind != SEM_FUNCTION) return 0;
    p = g->node[fn].b;
    while (p >= 0 && (u32)p < g->count && g->node[p].kind == SEM_VARIABLE && n < 4) {
        n++;
        p = g->node[p].c;
    }
    return n;
}

static int ir_eval_bound(const SemGraph *g, const i64 *args, u32 nargs, i64 *out) {
    IrEnv env;
    u32 n = 0, pty, nparam;
    int body, p, rc, returned = 0;
    i64 ret = 0;
    if (!g || !out || !g->count) return SEM_INVALID;
    if (g->node[0].kind != SEM_FUNCTION) return SEM_UNKNOWN;
    body = g->node[0].a;
    if (body < 0 || (u32)body >= g->count) return SEM_UNKNOWN;
    nparam = ir_nparam(g, 0);
    if (nargs != nparam) return SEM_INVALID;
    if (nargs && !args) return SEM_INVALID;
    gv_zero(&env, sizeof env);
    p = g->node[0].b;
    while (p >= 0 && (u32)p < g->count && n < nparam) {
        if (g->node[p].kind != SEM_VARIABLE) break;
        pty = g->node[p].unit;
        if (!ir_bind(&env, g->node[p].name, args[n], pty)) return SEM_CAPACITY;
        n++;
        p = g->node[p].c;
    }
    if (n != nparam) return SEM_INVALID;
    rc = ir_stmt_list(g, body, &env, 0, 0, &ret, &returned);
    if (rc != SEM_OK) return rc;
    if (!returned) {
        rc = ir_exec(g, body, &env, 0, 0, &ret, &returned);
        if (rc != SEM_OK) return rc;
    }
    if (!returned) return SEM_UNKNOWN;
    *out = ir_cast(ret, g->node[0].unit ? g->node[0].unit : SEM_TY_I64);
    return SEM_OK;
}

static int ir_is_masm(const SemGraph *g) {
    return g && g->count && g->node[0].kind == SEM_FUNCTION && g->node[0].den == GV3_DEN_MASM;
}
static int masm_reg_slot(const char *name) {
    if (sem_eq(name, "rax")) return 0;
    if (sem_eq(name, "rcx")) return 1;
    if (sem_eq(name, "rdx")) return 2;
    if (sem_eq(name, "rbx")) return 3;
    if (sem_eq(name, "r8")) return 4;
    if (sem_eq(name, "r9")) return 5;
    if (sem_eq(name, "rsi")) return 6;
    if (sem_eq(name, "rdi")) return 7;
    return -1;
}
static int masm_val(const SemGraph *g, int id, const i64 *reg, i64 *out) {
    int slot;
    if (!g || id < 0 || (u32)id >= g->count || !out) return SEM_INVALID;
    if (g->node[id].kind == SEM_VALUE) { *out = g->node[id].num; return SEM_OK; }
    if (g->node[id].kind != SEM_VARIABLE) return SEM_UNKNOWN;
    slot = masm_reg_slot(g->node[id].name);
    if (slot < 0) return SEM_UNKNOWN;
    *out = reg[slot];
    return SEM_OK;
}
static int masm_find_label(const SemGraph *g, int body, const char *name) {
    int id = body;
    while (id >= 0 && (u32)id < g->count) {
        if (g->node[id].kind == SEM_ENTITY && sem_eq(g->node[id].name, name)) return id;
        id = g->node[id].c;
    }
    return -1;
}
static int masm_eval_bound(const SemGraph *g, const i64 *args, u32 nargs, i64 *out) {
    i64 reg[8], left = 0, right = 0, cmp_l = 0, cmp_r = 0;
    u32 nparam, steps = 0, mn;
    int body, id, rc, slot, tgt, taken;
    if (!g || !out) return SEM_INVALID;
    nparam = ir_nparam(g, 0);
    if (nargs != nparam) return SEM_INVALID;
    if (nargs && !args) return SEM_INVALID;
    gv_zero(reg, sizeof reg);
    if (nparam > 0) reg[1] = args[0];
    if (nparam > 1) reg[2] = args[1];
    if (nparam > 2) reg[4] = args[2];
    if (nparam > 3) reg[5] = args[3];
    body = g->node[0].a;
    id = body;
    while (id >= 0 && (u32)id < g->count) {
        if (steps++ >= IR_LOOP_MAX) return SEM_CAPACITY;
        if (g->node[id].kind == SEM_ENTITY) { id = g->node[id].c; continue; }
        if (g->node[id].kind == SEM_RESULT) {
            *out = reg[0];
            return SEM_OK;
        }
        if (g->node[id].kind == SEM_CONSTRAINT) {
            rc = masm_val(g, g->node[id].a, reg, &cmp_l);
            if (rc != SEM_OK) return rc;
            rc = masm_val(g, g->node[id].b, reg, &cmp_r);
            if (rc != SEM_OK) return rc;
            id = g->node[id].c;
            continue;
        }
        if (g->node[id].kind == SEM_CONDITION) {
            mn = (u32)g->node[id].num;
            taken = 0;
            if (mn == MASM_JMP) taken = 1;
            else if (mn == MASM_JE) taken = cmp_l == cmp_r;
            else if (mn == MASM_JNE) taken = cmp_l != cmp_r;
            else if (mn == MASM_JL) taken = cmp_l < cmp_r;
            else if (mn == MASM_JLE) taken = cmp_l <= cmp_r;
            else if (mn == MASM_JG) taken = cmp_l > cmp_r;
            else if (mn == MASM_JGE) taken = cmp_l >= cmp_r;
            else return SEM_UNKNOWN;
            if (taken) {
                tgt = masm_find_label(g, body, g->node[id].name);
                if (tgt < 0) return SEM_UNKNOWN;
                id = tgt;
                continue;
            }
            id = g->node[id].c;
            continue;
        }
        if (g->node[id].kind == SEM_RELATION) {
            mn = (u32)g->node[id].num;
            slot = masm_reg_slot(g->node[id].name);
            if (slot < 0) return SEM_UNKNOWN;
            if (mn == MASM_INC) { reg[slot] = reg[slot] + 1; id = g->node[id].c; continue; }
            if (mn == MASM_DEC) { reg[slot] = reg[slot] - 1; id = g->node[id].c; continue; }
            if (mn == MASM_NEG) { reg[slot] = 0 - reg[slot]; id = g->node[id].c; continue; }
            rc = masm_val(g, g->node[id].b, reg, &right);
            if (rc != SEM_OK) return rc;
            if (mn == MASM_MOV) reg[slot] = right;
            else if (mn == MASM_ADD) {
                if (!ir_add_ok(reg[slot], right, &left)) return SEM_CAPACITY;
                reg[slot] = left;
            } else if (mn == MASM_SUB) {
                if (!ir_sub_ok(reg[slot], right, &left)) return SEM_CAPACITY;
                reg[slot] = left;
            } else if (mn == MASM_IMUL) {
                if (!ir_mul_ok(reg[slot], right, &left)) return SEM_CAPACITY;
                reg[slot] = left;
            } else if (mn == MASM_AND) reg[slot] = reg[slot] & right;
            else if (mn == MASM_OR) reg[slot] = reg[slot] | right;
            else if (mn == MASM_XOR) reg[slot] = reg[slot] ^ right;
            else return SEM_UNKNOWN;
            id = g->node[id].c;
            continue;
        }
        return SEM_UNKNOWN;
    }
    return SEM_UNKNOWN;
}

int gv3_program_eval(const SemGraph *g, i64 arg, i64 *out) {
    i64 args[1];
    u32 nparam;
    if (!g || !out || !g->count) return SEM_INVALID;
    nparam = ir_nparam(g, 0);
    if (nparam > 1) return SEM_INVALID;
    if (!nparam) {
        if (ir_is_masm(g)) return masm_eval_bound(g, 0, 0, out);
        return ir_eval_bound(g, 0, 0, out);
    }
    args[0] = arg;
    if (ir_is_masm(g)) return masm_eval_bound(g, args, 1, out);
    return ir_eval_bound(g, args, 1, out);
}

int gv3_program_eval_n(const SemGraph *g, const i64 *args, u32 nargs, i64 *out) {
    if (ir_is_masm(g)) return masm_eval_bound(g, args, nargs, out);
    return ir_eval_bound(g, args, nargs, out);
}

static int ir_ty_ok(u32 ty) {
    return ty == SEM_TY_NONE || ty == SEM_TY_I64 || ty == SEM_TY_U32;
}
static int ir_child_ok(const SemGraph *g, int id) {
    return id >= 0 && (u32)id < g->count;
}
static int ir_is_expr_kind(u32 kind) {
    return kind == SEM_VALUE || kind == SEM_VARIABLE || kind == SEM_EXPRESSION || kind == SEM_PROCEDURE;
}
static int ir_typecheck_node(const SemGraph *g, u32 i) {
    const SemNode *n = &g->node[i];
    if (!ir_ty_ok(n->unit)) return SEM_UNKNOWN;
    if (n->kind == SEM_VALUE) {
        if (n->a >= 0 || n->b >= 0) return SEM_INVALID;
        return SEM_OK;
    }
    if (n->kind == SEM_VARIABLE) {
        if (!n->name[0]) return SEM_UNKNOWN;
        return SEM_OK;
    }
    if (n->kind == SEM_EXPRESSION) {
        if (n->op == SEM_OP_NOT) {
            if (!ir_child_ok(g, n->a) || !ir_is_expr_kind(g->node[n->a].kind)) return SEM_INVALID;
            return SEM_OK;
        }
        if (n->op != SEM_OP_ADD && n->op != SEM_OP_SUB && n->op != SEM_OP_MUL && n->op != SEM_OP_DIV &&
            n->op != SEM_OP_MOD && n->op != SEM_OP_EQ && n->op != SEM_OP_NE && n->op != SEM_OP_LT &&
            n->op != SEM_OP_LE && n->op != SEM_OP_GT && n->op != SEM_OP_GE && n->op != SEM_OP_AND &&
            n->op != SEM_OP_OR)
            return SEM_UNKNOWN;
        if (!ir_child_ok(g, n->a) || !ir_child_ok(g, n->b)) return SEM_INVALID;
        if (!ir_is_expr_kind(g->node[n->a].kind) || !ir_is_expr_kind(g->node[n->b].kind)) return SEM_INVALID;
        return SEM_OK;
    }
    if (n->kind == SEM_PROCEDURE) {
        if (!n->name[0]) return SEM_UNKNOWN;
        if (n->a >= 0 && !ir_child_ok(g, n->a)) return SEM_INVALID;
        return SEM_OK;
    }
    return SEM_OK;
}

int gv3_program_typecheck(const SemGraph *g) {
    u32 i;
    int rc;
    if (!g || !g->count) return SEM_INVALID;
    for (i = 0; i < g->count; i++) {
        rc = ir_typecheck_node(g, i);
        if (rc != SEM_OK) return rc;
        if (g->node[i].kind == SEM_FUNCTION) {
            if (g->node[i].unit && g->node[i].unit != SEM_TY_I64 && g->node[i].unit != SEM_TY_U32)
                return SEM_UNKNOWN;
            if (g->node[i].a >= 0 && !ir_child_ok(g, g->node[i].a)) return SEM_INVALID;
        }
        if (g->node[i].kind == SEM_RESULT) {
            if (!ir_child_ok(g, g->node[i].a) || !ir_is_expr_kind(g->node[g->node[i].a].kind))
                return SEM_INVALID;
        }
        if (g->node[i].kind == SEM_RELATION && g->node[i].den != GV3_DEN_MASM) {
            if (!g->node[i].name[0] || !ir_child_ok(g, g->node[i].b) ||
                !ir_is_expr_kind(g->node[g->node[i].b].kind))
                return SEM_INVALID;
        }
        if (g->node[i].kind == SEM_CONDITION && g->node[i].den != GV3_DEN_MASM) {
            if (!ir_child_ok(g, g->node[i].a) || !ir_is_expr_kind(g->node[g->node[i].a].kind))
                return SEM_INVALID;
            if (g->node[i].b >= 0 && !ir_child_ok(g, g->node[i].b)) return SEM_INVALID;
            if (g->node[i].num >= 0 && !ir_child_ok(g, (int)g->node[i].num)) return SEM_INVALID;
        }
        if (g->node[i].kind == SEM_QUANTIFIER) {
            if (!ir_child_ok(g, g->node[i].a) || !ir_is_expr_kind(g->node[g->node[i].a].kind))
                return SEM_INVALID;
            if (g->node[i].b >= 0 && !ir_child_ok(g, g->node[i].b)) return SEM_INVALID;
        }
    }
    if (gv3_ast_is_expr_graph(g) && !ir_is_expr_kind(g->node[0].kind)) return SEM_INVALID;
    return SEM_OK;
}

int gv3_program_eval_expr(const SemGraph *g, const char *const *names, const i64 *vals, u32 nbind, i64 *out) {
    return gv3_program_eval_expr_ty(g, names, vals, nbind, out, 0);
}

int gv3_program_eval_expr_ty(const SemGraph *g, const char *const *names, const i64 *vals, u32 nbind, i64 *out, u32 *ty) {
    IrEnv env;
    u32 i, vty;
    int rc;
    if (!g || !out || !gv3_ast_is_expr_graph(g)) return SEM_INVALID;
    if (nbind && (!names || !vals)) return SEM_INVALID;
    rc = gv3_program_typecheck(g);
    if (rc != SEM_OK) return rc;
    gv_zero(&env, sizeof env);
    for (i = 0; i < nbind; i++) {
        if (!names[i] || !names[i][0]) return SEM_INVALID;
        vty = SEM_TY_I64;
        {
            u32 k;
            for (k = 0; k < g->count; k++) {
                if (g->node[k].kind == SEM_VARIABLE && sem_eq(g->node[k].name, names[i])) {
                    vty = g->node[k].unit ? g->node[k].unit : SEM_TY_I64;
                    break;
                }
            }
        }
        if (!ir_bind(&env, names[i], vals[i], vty)) return SEM_CAPACITY;
    }
    rc = ir_eval(g, 0, &env, 0, 0, out);
    if (rc != SEM_OK) return rc;
    if (ty) {
        rc = gv3_ast_root_type(g, ty);
        if (rc != SEM_OK) return rc;
        *out = ir_cast(*out, *ty);
    }
    return SEM_OK;
}

int gv3_program_resolve(const SemGraph *g) {
    u32 i, j, nfn, pcount;
    int found, p;
    char name[SEM_WORD];
    u32 kind = 0, ty = 0;
    int tc;
    if (!g || !g->count) return SEM_INVALID;
    tc = gv3_program_typecheck(g);
    if (tc != SEM_OK) return tc;
    if (gv3_ast_is_expr_graph(g)) {
        for (i = 0; i < g->count; i++) {
            if (g->node[i].kind == SEM_VARIABLE && g->node[i].name[0]) {
                if (g->node[i].unit && g->node[i].unit != SEM_TY_I64 && g->node[i].unit != SEM_TY_U32)
                    return SEM_UNKNOWN;
            }
            if (g->node[i].kind == SEM_PROCEDURE) return SEM_UNKNOWN;
        }
        return SEM_OK;
    }
    if (g->node[0].kind != SEM_FUNCTION) return SEM_INVALID;
    nfn = gv3_ast_fn_count(g);
    if (!nfn) return SEM_UNKNOWN;
    for (i = 0; i < nfn; i++) {
        if (gv3_ast_fn_name(g, i, name, sizeof name) != SEM_OK) return SEM_INVALID;
        if (gv3_ast_fn_nparam(g, i, &pcount) != SEM_OK) return SEM_INVALID;
        if (gv3_ast_fn_rtype(g, i, &ty) != SEM_OK) return SEM_INVALID;
        if (ty != SEM_TY_I64 && ty != SEM_TY_U32) return SEM_UNKNOWN;
        for (j = 0; j < pcount; j++) {
            u32 pty = 0;
            char pn[SEM_WORD];
            if (gv3_ast_fn_param(g, i, j, pn, sizeof pn, &pty) != SEM_OK) return SEM_INVALID;
            if (!pn[0]) return SEM_UNKNOWN;
            if (pty != SEM_TY_I64 && pty != SEM_TY_U32) return SEM_UNKNOWN;
        }
        if (gv3_ast_find_sym(g, name, &kind, &ty, &p) != SEM_OK || kind != SEM_FUNCTION)
            return SEM_UNKNOWN;
    }
    for (i = 0; i < g->count; i++) {
        if (g->node[i].kind == SEM_VARIABLE && g->node[i].name[0]) {
            if (gv3_ast_find_sym(g, g->node[i].name, &kind, &ty, &p) != SEM_OK) return SEM_UNKNOWN;
            if (g->node[i].unit && g->node[i].unit != SEM_TY_I64 && g->node[i].unit != SEM_TY_U32)
                return SEM_UNKNOWN;
        }
        if (g->node[i].kind != SEM_PROCEDURE) continue;
        found = 0;
        for (j = 0; j < g->count; j++) {
            if (g->node[j].kind == SEM_FUNCTION && sem_eq(g->node[j].name, g->node[i].name)) {
                found = 1;
                break;
            }
        }
        if (!found) return SEM_UNKNOWN;
    }
    return SEM_OK;
}

#define PIR_MAP_NONE (-2)

static u32 pir_aixd_ty(u32 ty) {
    if (ty == SEM_TY_U32) return AIXD_TY_U32;
    if (ty == SEM_TY_I64 || ty == SEM_TY_NONE) return AIXD_TY_I64;
    return AIXD_TY_NONE;
}
static u32 pir_aixd_op(u32 op) {
    if (op == SEM_OP_ADD) return AIXD_OP_ADD;
    if (op == SEM_OP_SUB) return AIXD_OP_SUB;
    if (op == SEM_OP_MUL) return AIXD_OP_MUL;
    if (op == SEM_OP_DIV) return AIXD_OP_DIV;
    if (op == SEM_OP_MOD) return AIXD_OP_MOD;
    if (op == SEM_OP_EQ) return AIXD_OP_EQ;
    if (op == SEM_OP_NE) return AIXD_OP_NE;
    if (op == SEM_OP_LT) return AIXD_OP_LT;
    if (op == SEM_OP_LE) return AIXD_OP_LE;
    if (op == SEM_OP_GT) return AIXD_OP_GT;
    if (op == SEM_OP_GE) return AIXD_OP_GE;
    if (op == SEM_OP_AND) return AIXD_OP_AND;
    if (op == SEM_OP_OR) return AIXD_OP_OR;
    if (op == SEM_OP_NOT) return AIXD_OP_NOT;
    return AIXD_OP_NONE;
}

static int pir_lower_expr(const SemGraph *g, int id, AixdIr *ir, int *map);
static int pir_lower_stmt(const SemGraph *g, int id, AixdIr *ir, int *map);

static int pir_lower_args(const SemGraph *g, int id, AixdIr *ir, int *map) {
    int cur, first = -1, prev = -1, n;
    cur = id;
    while (cur >= 0 && (u32)cur < g->count) {
        n = pir_lower_expr(g, cur, ir, map);
        if (n < 0) return n;
        if (first < 0) first = n;
        if (prev >= 0 && gv3_aixd_set_c(ir, prev, n) != SEM_OK) return -1;
        prev = n;
        cur = g->node[cur].c;
    }
    return first;
}

static int pir_lower_expr(const SemGraph *g, int id, AixdIr *ir, int *map) {
    int a, b, n;
    u32 ty, op;
    if (!g || !ir || !map || id < 0 || (u32)id >= g->count) return -1;
    if (map[id] != PIR_MAP_NONE) return map[id];
    ty = pir_aixd_ty(g->node[id].unit);
    if (g->node[id].kind == SEM_VALUE) {
        n = gv3_aixd_const_i64(ir, g->node[id].num, ty);
        map[id] = n;
        return n;
    }
    if (g->node[id].kind == SEM_VARIABLE && g->node[id].num != 1) {
        n = gv3_aixd_var(ir, g->node[id].name, ty);
        map[id] = n;
        return n;
    }
    if (g->node[id].kind == SEM_PROCEDURE) {
        a = pir_lower_args(g, g->node[id].a, ir, map);
        if (g->node[id].a >= 0 && a < 0) return a;
        n = gv3_aixd_call(ir, g->node[id].name, a, ty ? ty : AIXD_TY_I64);
        map[id] = n;
        return n;
    }
    if (g->node[id].kind != SEM_EXPRESSION) return -1;
    op = pir_aixd_op(g->node[id].op);
    if (!op) return -1;
    if (g->node[id].op == SEM_OP_NOT) {
        a = pir_lower_expr(g, g->node[id].a, ir, map);
        if (a < 0) return a;
        n = gv3_aixd_unary(ir, AIXD_OP_NOT, a, AIXD_TY_BOOL);
        map[id] = n;
        return n;
    }
    a = pir_lower_expr(g, g->node[id].a, ir, map);
    b = pir_lower_expr(g, g->node[id].b, ir, map);
    if (a < 0 || b < 0) return -1;
    n = gv3_aixd_binary(ir, op, a, b, ty ? ty : AIXD_TY_I64);
    map[id] = n;
    return n;
}

static int pir_lower_stmt(const SemGraph *g, int id, AixdIr *ir, int *map) {
    int a, b, e, n, next;
    u32 ty;
    if (!g || !ir || !map) return -1;
    if (id < 0) return -1;
    if ((u32)id >= g->count) return -1;
    if (map[id] != PIR_MAP_NONE) return map[id];
    ty = pir_aixd_ty(g->node[id].unit);
    next = -1;
    if (g->node[id].c >= 0 &&
        (g->node[id].kind == SEM_PROCEDURE || g->node[id].kind == SEM_RESULT ||
         g->node[id].kind == SEM_VARIABLE || g->node[id].kind == SEM_RELATION ||
         g->node[id].kind == SEM_CONDITION || g->node[id].kind == SEM_QUANTIFIER)) {
        next = pir_lower_stmt(g, g->node[id].c, ir, map);
        if (g->node[id].c >= 0 && next < 0 && map[g->node[id].c] == PIR_MAP_NONE)
            return -1;
    }
    if (g->node[id].kind == SEM_RESULT) {
        a = pir_lower_expr(g, g->node[id].a, ir, map);
        if (a < 0) return a;
        n = gv3_aixd_return(ir, a, next);
        map[id] = n;
        return n;
    }
    if (g->node[id].kind == SEM_VARIABLE && g->node[id].num == 1) {
        a = -1;
        if (g->node[id].a >= 0) {
            a = pir_lower_expr(g, g->node[id].a, ir, map);
            if (a < 0) return a;
        }
        n = gv3_aixd_decl(ir, g->node[id].name, ty, a, next);
        map[id] = n;
        return n;
    }
    if (g->node[id].kind == SEM_RELATION) {
        a = pir_lower_expr(g, g->node[id].b, ir, map);
        if (a < 0) return a;
        n = gv3_aixd_assign(ir, g->node[id].name, a, next);
        map[id] = n;
        return n;
    }
    if (g->node[id].kind == SEM_CONDITION) {
        a = pir_lower_expr(g, g->node[id].a, ir, map);
        if (a < 0) return a;
        b = -1;
        e = -1;
        if (g->node[id].b >= 0) {
            b = pir_lower_stmt(g, g->node[id].b, ir, map);
            if (b < 0) return b;
        }
        if (g->node[id].num >= 0) {
            e = pir_lower_stmt(g, (int)g->node[id].num, ir, map);
            if (e < 0) return e;
        }
        n = gv3_aixd_if(ir, a, b, e, next);
        map[id] = n;
        return n;
    }
    if (g->node[id].kind == SEM_QUANTIFIER) {
        a = pir_lower_expr(g, g->node[id].a, ir, map);
        if (a < 0) return a;
        b = -1;
        if (g->node[id].b >= 0) {
            b = pir_lower_stmt(g, g->node[id].b, ir, map);
            if (b < 0) return b;
        }
        n = gv3_aixd_while(ir, a, b, next);
        map[id] = n;
        return n;
    }
    if (g->node[id].kind == SEM_PROCEDURE) {
        a = pir_lower_args(g, g->node[id].a, ir, map);
        if (g->node[id].a >= 0 && a < 0) return a;
        n = gv3_aixd_call(ir, g->node[id].name, a, ty ? ty : AIXD_TY_I64);
        if (n >= 0) gv3_aixd_set_c(ir, n, next);
        map[id] = n;
        return n;
    }
    if (g->node[id].kind == SEM_EXPRESSION || g->node[id].kind == SEM_VALUE ||
        (g->node[id].kind == SEM_VARIABLE && g->node[id].num != 1)) {
        a = pir_lower_expr(g, id, ir, map);
        if (a < 0) return a;
        n = gv3_aixd_return(ir, a, next);
        map[id] = n;
        return n;
    }
    return -1;
}

int gv3_program_lower(const SemGraph *g, AixdIr *ir) {
    int map[SEM_NODE_MAX];
    u32 i, nparam;
    int body, p, firstp = -1, prevp = -1, pn, bn, fn;
    u32 ty;
    if (!g || !ir || !g->count) return SEM_INVALID;
    if (ir_is_masm(g)) return SEM_UNKNOWN;
    if (g->node[0].kind != SEM_FUNCTION) return SEM_UNKNOWN;
    if (gv3_aixd_init(ir) != SEM_OK) return SEM_INVALID;
    for (i = 0; i < SEM_NODE_MAX; i++) map[i] = PIR_MAP_NONE;
    p = g->node[0].b;
    nparam = 0;
    while (p >= 0 && (u32)p < g->count && g->node[p].kind == SEM_VARIABLE && nparam < AIXD_PARAM_MAX) {
        ty = pir_aixd_ty(g->node[p].unit);
        pn = gv3_aixd_param(ir, g->node[p].name, ty, -1);
        if (pn < 0) return SEM_CAPACITY;
        map[p] = pn;
        if (firstp < 0) firstp = pn;
        if (prevp >= 0 && gv3_aixd_set_c(ir, prevp, pn) != SEM_OK) return SEM_INVALID;
        prevp = pn;
        nparam++;
        p = g->node[p].c;
    }
    body = g->node[0].a;
    if (body < 0 || (u32)body >= g->count) return SEM_UNKNOWN;
    bn = pir_lower_stmt(g, body, ir, map);
    if (bn < 0) return SEM_UNKNOWN;
    ty = pir_aixd_ty(g->node[0].unit);
    fn = gv3_aixd_fn(ir, g->node[0].name[0] ? g->node[0].name : "main", ty, firstp, bn);
    if (fn < 0) return SEM_CAPACITY;
    ir->root = fn;
    if (gv3_aixd_typecheck(ir) != SEM_OK) return SEM_UNKNOWN;
    return SEM_OK;
}

int gv3_program_eval_shared(const SemGraph *g, const i64 *args, u32 nargs, i64 *out) {
    AixdIr ir;
    int rc;
    if (!out) return SEM_INVALID;
    rc = gv3_program_lower(g, &ir);
    if (rc != SEM_OK) return rc;
    return gv3_aixd_eval_i64(&ir, 0, args, nargs, out);
}

int gv3_program_validate_shared(const AixdIr *ir) {
    return gv3_aixd_typecheck(ir);
}
