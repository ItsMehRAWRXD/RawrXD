/* G18 typed bounded mechanism IR: validate, interpret, persist, synthesize.
   Kernel32 only. No CRT. CALL uses retained gv3_prog_intel skills. */
#include "gv3_mechanism_ir.h"
#include "gv3_intel.h"
#include "gv3_prog_intel.h"

#define I64_MAX 9223372036854775807LL
#define I64_MIN (-9223372036854775807LL - 1)
#define MECH_MAX_CAND 65536u
#define MECH_MAX_SK 16u
#define MECH_SKN 16u
#define MECH_MAX_TH 32u

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int seq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b && *a == *b) { a++; b++; }
    return !*a && !*b;
}

static void scopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static int put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s) {
        if (!out || !n || *n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    if (out && cap && n) out[*n] = 0;
    return 1;
}

static int puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24];
    int i = 23;
    u64 x;
    t[23] = 0;
    if (v < 0) {
        if (!put(out, cap, n, "-")) return 0;
        x = (v == I64_MIN) ? 9223372036854775808ull : (u64)(-v);
    } else x = (u64)v;
    do { t[--i] = (char)('0' + (x % 10)); x /= 10; } while (x);
    return put(out, cap, n, t + i);
}

static int putu(char *out, u32 cap, u32 *n, u64 v) {
    return puti(out, cap, n, (i64)v);
}

static void joinw(wchar_t *out, const wchar_t *root, const wchar_t *leaf) {
    u32 i = 0, j = 0;
    if (!out) return;
    out[0] = 0;
    if (!root || !leaf) return;
    while (root[i] && i + 1 < MAX_PATH) { out[i] = root[i]; i++; }
    if (i && out[i - 1] != L'\\') out[i++] = L'\\';
    while (leaf[j] && i + 1 < MAX_PATH) out[i++] = leaf[j++];
    out[i] = 0;
}

static int iadd(i64 a, i64 b, i64 *o) {
    if ((b > 0 && a > I64_MAX - b) || (b < 0 && a < I64_MIN - b)) return 0;
    *o = a + b;
    return 1;
}

static int isub(i64 a, i64 b, i64 *o) {
    if ((b < 0 && a > I64_MAX + b) || (b > 0 && a < I64_MIN + b)) return 0;
    *o = a - b;
    return 1;
}

static int imul(i64 a, i64 b, i64 *o) {
    u64 ua = a < 0 ? 0 - (u64)a : (u64)a, ub = b < 0 ? 0 - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
    if (ub && ua > lim / ub) return 0;
    *o = (i64)(neg ? 0 - ua * ub : ua * ub);
    return 1;
}

static int idiv(i64 a, i64 b, i64 *o, u32 *st) {
    if (b == 0) { if (st) *st = MS_DIV0; return 0; }
    if (a == I64_MIN && b == -1) { if (st) *st = MS_OVERFLOW; return 0; }
    *o = a / b;
    return 1;
}

static void wr32(u8 *p, u32 v) {
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}

static u32 rd32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static void wr16(u8 *p, u16 v) {
    p[0] = (u8)v; p[1] = (u8)(v >> 8);
}

static u16 rd16(const u8 *p) {
    return (u16)((u32)p[0] | ((u32)p[1] << 8));
}

static void wr64(u8 *p, i64 v) {
    u64 x = (u64)v;
    u32 i;
    for (i = 0; i < 8; i++) p[i] = (u8)(x >> (8u * i));
}

static i64 rd64(const u8 *p) {
    u64 x = 0;
    u32 i;
    for (i = 0; i < 8; i++) x |= ((u64)p[i]) << (8u * i);
    return (i64)x;
}

const char *gv3_mechanism_status_name(u32 status) {
    if (status == MS_OK) return "OK";
    if (status == MS_BAD_OP) return "BAD_OP";
    if (status == MS_TYPE) return "TYPE";
    if (status == MS_UNINIT) return "UNINIT";
    if (status == MS_BOUNDS) return "BOUNDS";
    if (status == MS_DIV0) return "DIV0";
    if (status == MS_OVERFLOW) return "OVERFLOW";
    if (status == MS_FUEL) return "FUEL";
    if (status == MS_SKILL) return "SKILL";
    if (status == MS_NORET) return "NORET";
    if (status == MS_INVALID) return "INVALID";
    if (status == MS_ARGS) return "ARGS";
    if (status == MS_PERSIST) return "PERSIST";
    return "UNKNOWN";
}

static int legal_op(u8 op) {
    return op >= MO_NOP && op <= MO_RET;
}

static int is_cmp(u8 op) {
    return op >= MO_EQ && op <= MO_GE;
}

static int is_bin_i64(u8 op) {
    return op == MO_ADD || op == MO_SUB || op == MO_MUL || op == MO_DIV;
}

static u8 dest_type(u8 op) {
    if (is_cmp(op) || op == MO_AND || op == MO_OR || op == MO_NOT) return MT_BOOL;
    if (op == MO_LDI || op == MO_IN || op == MO_MOV || is_bin_i64(op) || op == MO_CALL) return MT_I64;
    return MT_NONE;
}

static int writes_dest(u8 op) {
    return dest_type(op) != MT_NONE;
}

static void fail(char *why, u32 wcap, const char *s) {
    if (why && wcap) scopy(why, wcap, s);
}

static int need_reg(const Gv3Mech *m, u8 r) {
    return m && r < m->nreg;
}

int gv3_mechanism_validate(const Gv3Mech *m, char *why, u32 wcap) {
    u16 in_init[MECH_MAX_INS];
    u8 in_ty[MECH_MAX_INS][MECH_MAX_REG];
    u8 reach[MECH_MAX_INS], seen[MECH_MAX_INS];
    u32 i, r, iter, changed, pc;
    if (why && wcap) why[0] = 0;
    if (!m) { fail(why, wcap, "mechanism is missing"); return 0; }
    if (m->magic != MECH_MAGIC || m->ver != MECH_VER) { fail(why, wcap, "mechanism version is not supported"); return 0; }
    if (!m->nins || m->nins > MECH_MAX_INS) { fail(why, wcap, "instruction count is out of bounds"); return 0; }
    if (!m->nreg || m->nreg > MECH_MAX_REG) { fail(why, wcap, "register count is out of bounds"); return 0; }
    if (!m->ninputs || m->ninputs > MECH_MAX_IN) { fail(why, wcap, "input count is out of bounds"); return 0; }
    if (m->nskills > MECH_MAX_SKILL) { fail(why, wcap, "skill table is out of bounds"); return 0; }
    if (!m->fuel || m->fuel > MECH_MAX_FUEL) { fail(why, wcap, "fuel limit is out of bounds"); return 0; }
    for (i = 0; i < m->nskills; i++) {
        if (!m->skill[i][0] || !m->skill_arity[i] || m->skill_arity[i] > MECH_MAX_IN) {
            fail(why, wcap, "skill signature is invalid");
            return 0;
        }
    }
    for (i = 0; i < m->nins; i++) {
        const Gv3MechIns *in = &m->ins[i];
        if (!legal_op(in->op)) { fail(why, wcap, "illegal opcode"); return 0; }
        if (writes_dest(in->op) && !need_reg(m, in->a)) { fail(why, wcap, "destination register is out of bounds"); return 0; }
        if ((in->op == MO_MOV || in->op == MO_NOT || is_bin_i64(in->op) || is_cmp(in->op) ||
             in->op == MO_AND || in->op == MO_OR || in->op == MO_JZ || in->op == MO_JNZ || in->op == MO_RET) &&
            !need_reg(m, in->op == MO_RET || in->op == MO_JZ || in->op == MO_JNZ || in->op == MO_NOT || in->op == MO_MOV ? in->a : in->b)) {
            /* checked below per opcode */
        }
        if (in->op == MO_IN && in->imm >= (i64)m->ninputs) { fail(why, wcap, "input index is out of bounds"); return 0; }
        if (in->op == MO_MOV && !need_reg(m, in->b)) { fail(why, wcap, "source register is out of bounds"); return 0; }
        if (is_bin_i64(in->op) || is_cmp(in->op) || in->op == MO_AND || in->op == MO_OR) {
            if (!need_reg(m, in->b) || !need_reg(m, in->c)) { fail(why, wcap, "source register is out of bounds"); return 0; }
        }
        if (in->op == MO_NOT && !need_reg(m, in->b)) { fail(why, wcap, "source register is out of bounds"); return 0; }
        if ((in->op == MO_JMP || in->op == MO_JZ || in->op == MO_JNZ) && in->tgt >= m->nins) {
            fail(why, wcap, "branch target is out of bounds");
            return 0;
        }
        if ((in->op == MO_JZ || in->op == MO_JNZ) && !need_reg(m, in->a)) { fail(why, wcap, "branch register is out of bounds"); return 0; }
        if (in->op == MO_RET && !need_reg(m, in->a)) { fail(why, wcap, "return register is out of bounds"); return 0; }
        if (in->op == MO_CALL) {
            u32 k;
            if (in->skill >= m->nskills) { fail(why, wcap, "skill index is out of bounds"); return 0; }
            if (in->nargs != m->skill_arity[in->skill]) { fail(why, wcap, "skill arity does not match the signature"); return 0; }
            if (in->nargs >= 1 && !need_reg(m, in->arg0)) { fail(why, wcap, "call argument register is out of bounds"); return 0; }
            if (in->nargs >= 2 && !need_reg(m, in->arg1)) { fail(why, wcap, "call argument register is out of bounds"); return 0; }
            if (in->nargs >= 3 && !need_reg(m, in->arg2)) { fail(why, wcap, "call argument register is out of bounds"); return 0; }
            if (in->nargs >= 4 && !need_reg(m, in->arg3)) { fail(why, wcap, "call argument register is out of bounds"); return 0; }
            for (k = 0; k < in->nargs; k++) {
                u8 ar = k == 0 ? in->arg0 : k == 1 ? in->arg1 : k == 2 ? in->arg2 : in->arg3;
                if (!need_reg(m, ar)) { fail(why, wcap, "call argument register is out of bounds"); return 0; }
            }
        }
    }

    gv_zero(in_init, sizeof in_init);
    gv_zero(in_ty, sizeof in_ty);
    gv_zero(reach, sizeof reach);
    gv_zero(seen, sizeof seen);
    reach[0] = 1;
    seen[0] = 1;
    for (iter = 0; iter < m->nins * 4u + 8u; iter++) {
        changed = 0;
        for (pc = 0; pc < m->nins; pc++) {
            const Gv3MechIns *in;
            u16 init;
            u8 ty[MECH_MAX_REG];
            u32 succ[2], ns = 0, s;
            if (!reach[pc]) continue;
            in = &m->ins[pc];
            init = in_init[pc];
            for (r = 0; r < MECH_MAX_REG; r++) ty[r] = in_ty[pc][r];
            if (in->op == MO_MOV) {
                if (((init >> in->b) & 1u) == 0) { fail(why, wcap, "register is used before definite initialization"); return 0; }
                if (ty[in->b] != MT_I64 && ty[in->b] != MT_BOOL) { fail(why, wcap, "move source has no definite type"); return 0; }
                init = (u16)(init | (u16)(1u << in->a));
                ty[in->a] = ty[in->b];
            } else if (in->op == MO_LDI || in->op == MO_IN) {
                init = (u16)(init | (u16)(1u << in->a));
                ty[in->a] = MT_I64;
            } else if (is_bin_i64(in->op) || is_cmp(in->op)) {
                if ((((init >> in->b) & 1u) == 0) || (((init >> in->c) & 1u) == 0)) {
                    fail(why, wcap, "register is used before definite initialization");
                    return 0;
                }
                if (ty[in->b] != MT_I64 || ty[in->c] != MT_I64) { fail(why, wcap, "arithmetic or comparison needs I64 operands"); return 0; }
                init = (u16)(init | (u16)(1u << in->a));
                ty[in->a] = dest_type(in->op);
            } else if (in->op == MO_AND || in->op == MO_OR) {
                if ((((init >> in->b) & 1u) == 0) || (((init >> in->c) & 1u) == 0)) {
                    fail(why, wcap, "register is used before definite initialization");
                    return 0;
                }
                if (ty[in->b] != MT_BOOL || ty[in->c] != MT_BOOL) { fail(why, wcap, "logic needs BOOL operands"); return 0; }
                init = (u16)(init | (u16)(1u << in->a));
                ty[in->a] = MT_BOOL;
            } else if (in->op == MO_NOT) {
                if (((init >> in->b) & 1u) == 0) { fail(why, wcap, "register is used before definite initialization"); return 0; }
                if (ty[in->b] != MT_BOOL) { fail(why, wcap, "NOT needs a BOOL operand"); return 0; }
                init = (u16)(init | (u16)(1u << in->a));
                ty[in->a] = MT_BOOL;
            } else if (in->op == MO_CALL) {
                u32 k;
                for (k = 0; k < in->nargs; k++) {
                    u8 ar = k == 0 ? in->arg0 : k == 1 ? in->arg1 : k == 2 ? in->arg2 : in->arg3;
                    if (((init >> ar) & 1u) == 0) { fail(why, wcap, "register is used before definite initialization"); return 0; }
                    if (ty[ar] != MT_I64) { fail(why, wcap, "skill arguments must be I64"); return 0; }
                }
                init = (u16)(init | (u16)(1u << in->a));
                ty[in->a] = MT_I64;
            } else if (in->op == MO_JZ || in->op == MO_JNZ) {
                if (((init >> in->a) & 1u) == 0) { fail(why, wcap, "register is used before definite initialization"); return 0; }
                if (ty[in->a] != MT_BOOL) { fail(why, wcap, "branch condition must be BOOL"); return 0; }
            } else if (in->op == MO_RET) {
                if (((init >> in->a) & 1u) == 0) { fail(why, wcap, "register is used before definite initialization"); return 0; }
                if (ty[in->a] != MT_I64) { fail(why, wcap, "return value must be I64"); return 0; }
            }
            if (in->op == MO_RET) ns = 0;
            else if (in->op == MO_JMP) { succ[0] = in->tgt; ns = 1; }
            else if (in->op == MO_JZ || in->op == MO_JNZ) {
                succ[0] = in->tgt;
                if (pc + 1 < m->nins) { succ[1] = pc + 1; ns = 2; }
                else ns = 1;
            } else if (pc + 1 < m->nins) { succ[0] = pc + 1; ns = 1; }
            else { fail(why, wcap, "control falls off the program without RET"); return 0; }
            for (s = 0; s < ns; s++) {
                u32 t = succ[s];
                if (!seen[t]) {
                    in_init[t] = init;
                    for (r = 0; r < MECH_MAX_REG; r++) in_ty[t][r] = ty[r];
                    seen[t] = 1;
                    reach[t] = 1;
                    changed = 1;
                } else {
                    u16 joined = (u16)(in_init[t] & init);
                    if (joined != in_init[t]) { in_init[t] = joined; changed = 1; }
                    for (r = 0; r < MECH_MAX_REG; r++) {
                        u8 a = in_ty[t][r], b = ty[r];
                        u8 jt;
                        if (((joined >> r) & 1u) == 0) jt = MT_NONE;
                        else if (a == MT_NONE) jt = b;
                        else if (b == MT_NONE) jt = a;
                        else if (a != b) { fail(why, wcap, "register type disagrees across branches or loops"); return 0; }
                        else jt = a;
                        if (jt != in_ty[t][r]) { in_ty[t][r] = jt; changed = 1; }
                    }
                    if (!reach[t]) { reach[t] = 1; changed = 1; }
                }
            }
        }
        if (!changed) break;
    }
    {
        int saw_ret = 0;
        for (pc = 0; pc < m->nins; pc++) if (reach[pc] && m->ins[pc].op == MO_RET) saw_ret = 1;
        if (!saw_ret) { fail(why, wcap, "no reachable RET"); return 0; }
    }
    return 1;
}

int gv3_mechanism_bind_skills(Gv3Mech *m, char *why, u32 wcap) {
    u32 i;
    if (why && wcap) why[0] = 0;
    if (!m) { fail(why, wcap, "mechanism is missing"); return 0; }
    for (i = 0; i < m->nskills; i++) {
        u32 ar;
        if (!gv3_prog_intel_known(m->skill[i])) { fail(why, wcap, "retained skill is not bound"); return 0; }
        ar = gv3_prog_intel_arity(m->skill[i]);
        if (!ar || ar != m->skill_arity[i]) { fail(why, wcap, "retained skill arity does not match"); return 0; }
    }
    return 1;
}

int gv3_mechanism_exec(const Gv3Mech *m, const i64 *in, u32 nin, i64 *out, u32 *status, char *why, u32 wcap) {
    i64 reg[MECH_MAX_REG];
    u8 ty[MECH_MAX_REG], init[MECH_MAX_REG];
    u32 pc = 0, fuel, steps = 0;
    if (status) *status = MS_INVALID;
    if (why && wcap) why[0] = 0;
    if (!m || !in || !out) { fail(why, wcap, "interpreter arguments are missing"); return 0; }
    if (!gv3_mechanism_validate(m, why, wcap)) { if (status) *status = MS_INVALID; return 0; }
    if (nin != m->ninputs) { if (status) *status = MS_ARGS; fail(why, wcap, "input count does not match"); return 0; }
    gv_zero(reg, sizeof reg);
    gv_zero(ty, sizeof ty);
    gv_zero(init, sizeof init);
    fuel = m->fuel;
    while (steps < MECH_MAX_FUEL + 8u) {
        const Gv3MechIns *ins;
        i64 a, b, r;
        steps++;
        if (pc >= m->nins) { if (status) *status = MS_NORET; fail(why, wcap, "control left the program"); return 0; }
        if (!fuel) { if (status) *status = MS_FUEL; fail(why, wcap, "fuel exhausted"); return 0; }
        fuel--;
        ins = &m->ins[pc];
        if (!legal_op(ins->op)) { if (status) *status = MS_BAD_OP; fail(why, wcap, "illegal opcode at runtime"); return 0; }
        if (ins->op == MO_NOP) { pc++; continue; }
        if (ins->op == MO_LDI) {
            reg[ins->a] = ins->imm; ty[ins->a] = MT_I64; init[ins->a] = 1; pc++; continue;
        }
        if (ins->op == MO_IN) {
            if (ins->imm < 0 || (u32)ins->imm >= nin) { if (status) *status = MS_BOUNDS; fail(why, wcap, "input index is out of bounds"); return 0; }
            reg[ins->a] = in[ins->imm]; ty[ins->a] = MT_I64; init[ins->a] = 1; pc++; continue;
        }
        if (ins->op == MO_MOV) {
            if (!init[ins->b]) { if (status) *status = MS_UNINIT; fail(why, wcap, "uninitialized register"); return 0; }
            reg[ins->a] = reg[ins->b]; ty[ins->a] = ty[ins->b]; init[ins->a] = 1; pc++; continue;
        }
        if (is_bin_i64(ins->op) || is_cmp(ins->op) || ins->op == MO_AND || ins->op == MO_OR) {
            u32 st = MS_OK;
            if (!init[ins->b] || !init[ins->c]) { if (status) *status = MS_UNINIT; fail(why, wcap, "uninitialized register"); return 0; }
            if (is_bin_i64(ins->op) || is_cmp(ins->op)) {
                if (ty[ins->b] != MT_I64 || ty[ins->c] != MT_I64) { if (status) *status = MS_TYPE; fail(why, wcap, "type mismatch"); return 0; }
            } else if (ty[ins->b] != MT_BOOL || ty[ins->c] != MT_BOOL) {
                if (status) *status = MS_TYPE; fail(why, wcap, "type mismatch"); return 0;
            }
            a = reg[ins->b]; b = reg[ins->c]; r = 0;
            if (ins->op == MO_ADD) { if (!iadd(a, b, &r)) { if (status) *status = MS_OVERFLOW; fail(why, wcap, "addition overflow"); return 0; } }
            else if (ins->op == MO_SUB) { if (!isub(a, b, &r)) { if (status) *status = MS_OVERFLOW; fail(why, wcap, "subtraction overflow"); return 0; } }
            else if (ins->op == MO_MUL) { if (!imul(a, b, &r)) { if (status) *status = MS_OVERFLOW; fail(why, wcap, "multiplication overflow"); return 0; } }
            else if (ins->op == MO_DIV) { if (!idiv(a, b, &r, &st)) { if (status) *status = st; fail(why, wcap, st == MS_DIV0 ? "division by zero" : "division overflow"); return 0; } }
            else if (ins->op == MO_EQ) r = a == b;
            else if (ins->op == MO_NE) r = a != b;
            else if (ins->op == MO_LT) r = a < b;
            else if (ins->op == MO_LE) r = a <= b;
            else if (ins->op == MO_GT) r = a > b;
            else if (ins->op == MO_GE) r = a >= b;
            else if (ins->op == MO_AND) r = (a != 0) && (b != 0);
            else r = (a != 0) || (b != 0);
            reg[ins->a] = r;
            ty[ins->a] = dest_type(ins->op);
            init[ins->a] = 1;
            pc++;
            continue;
        }
        if (ins->op == MO_NOT) {
            if (!init[ins->b]) { if (status) *status = MS_UNINIT; fail(why, wcap, "uninitialized register"); return 0; }
            if (ty[ins->b] != MT_BOOL) { if (status) *status = MS_TYPE; fail(why, wcap, "type mismatch"); return 0; }
            reg[ins->a] = reg[ins->b] ? 0 : 1; ty[ins->a] = MT_BOOL; init[ins->a] = 1; pc++; continue;
        }
        if (ins->op == MO_JMP) { pc = ins->tgt; continue; }
        if (ins->op == MO_JZ || ins->op == MO_JNZ) {
            int take;
            if (!init[ins->a]) { if (status) *status = MS_UNINIT; fail(why, wcap, "uninitialized register"); return 0; }
            if (ty[ins->a] != MT_BOOL) { if (status) *status = MS_TYPE; fail(why, wcap, "type mismatch"); return 0; }
            take = ins->op == MO_JNZ ? (reg[ins->a] != 0) : (reg[ins->a] == 0);
            pc = take ? ins->tgt : pc + 1;
            continue;
        }
        if (ins->op == MO_CALL) {
            i64 args[MECH_MAX_IN];
            u32 k, cost;
            if (ins->skill >= m->nskills) { if (status) *status = MS_SKILL; fail(why, wcap, "skill index is out of bounds"); return 0; }
            for (k = 0; k < ins->nargs; k++) {
                u8 ar = k == 0 ? ins->arg0 : k == 1 ? ins->arg1 : k == 2 ? ins->arg2 : ins->arg3;
                if (!init[ar]) { if (status) *status = MS_UNINIT; fail(why, wcap, "uninitialized register"); return 0; }
                if (ty[ar] != MT_I64) { if (status) *status = MS_TYPE; fail(why, wcap, "type mismatch"); return 0; }
                args[k] = reg[ar];
            }
            cost = 8u;
            if (fuel < cost) { if (status) *status = MS_FUEL; fail(why, wcap, "fuel exhausted"); return 0; }
            fuel -= cost;
            if (!gv3_prog_intel_eval(m->skill[ins->skill], args, ins->nargs, &r)) {
                if (status) *status = MS_SKILL; fail(why, wcap, "retained skill call failed"); return 0;
            }
            reg[ins->a] = r; ty[ins->a] = MT_I64; init[ins->a] = 1; pc++; continue;
        }
        if (ins->op == MO_RET) {
            if (!init[ins->a]) { if (status) *status = MS_UNINIT; fail(why, wcap, "uninitialized register"); return 0; }
            if (ty[ins->a] != MT_I64) { if (status) *status = MS_TYPE; fail(why, wcap, "type mismatch"); return 0; }
            *out = reg[ins->a];
            if (status) *status = MS_OK;
            return 1;
        }
        if (status) *status = MS_BAD_OP;
        fail(why, wcap, "illegal opcode at runtime");
        return 0;
    }
    if (status) *status = MS_FUEL;
    fail(why, wcap, "fuel exhausted");
    return 0;
}

static u32 packed_size(const Gv3Mech *m) {
    if (!m) return 0;
    return 28u + MECH_NAME + m->nskills * (MECH_NAME + 4u) + m->nins * MECH_INS_BYTES + 32u;
}

int gv3_mechanism_pack(const Gv3Mech *m, u8 *blob, u32 cap, u32 *n) {
    u32 off = 0, i, need;
    u8 sha[32];
    if (!m || !blob || !n) return 0;
    need = packed_size(m);
    if (need > cap || need < 32) return 0;
    wr32(blob + 0, m->magic);
    wr32(blob + 4, m->ver);
    wr32(blob + 8, m->nins);
    wr32(blob + 12, m->nreg);
    wr32(blob + 16, m->ninputs);
    wr32(blob + 20, m->nskills);
    wr32(blob + 24, m->fuel);
    off = 28;
    gv_zero(blob + off, MECH_NAME);
    for (i = 0; i < MECH_NAME && m->name[i]; i++) blob[off + i] = (u8)m->name[i];
    off += MECH_NAME;
    for (i = 0; i < m->nskills; i++) {
        u32 k;
        gv_zero(blob + off, MECH_NAME);
        for (k = 0; k < MECH_NAME && m->skill[i][k]; k++) blob[off + k] = (u8)m->skill[i][k];
        off += MECH_NAME;
        wr32(blob + off, m->skill_arity[i]);
        off += 4;
    }
    for (i = 0; i < m->nins; i++) {
        const Gv3MechIns *in = &m->ins[i];
        blob[off + 0] = in->op;
        blob[off + 1] = in->a;
        blob[off + 2] = in->b;
        blob[off + 3] = in->c;
        blob[off + 4] = in->skill;
        blob[off + 5] = in->nargs;
        blob[off + 6] = in->arg0;
        blob[off + 7] = in->arg1;
        blob[off + 8] = in->arg2;
        blob[off + 9] = in->arg3;
        wr16(blob + off + 10, in->tgt);
        wr16(blob + off + 12, in->reserved);
        wr64(blob + off + 16, in->imm);
        off += MECH_INS_BYTES;
    }
    gv_sha(blob, off, sha);
    gv_copy(blob + off, sha, 32);
    off += 32;
    *n = off;
    return 1;
}

int gv3_mechanism_unpack(const u8 *blob, u32 n, Gv3Mech *m, char *why, u32 wcap) {
    u32 nins, nreg, ninputs, nskills, fuel, off, i, need;
    u8 sha[32], got[32];
    if (why && wcap) why[0] = 0;
    if (!blob || !m) { fail(why, wcap, "packed mechanism is missing"); return 0; }
    if (n < 28u + MECH_NAME + 32u) { fail(why, wcap, "packed mechanism is truncated"); return 0; }
    if (rd32(blob + 0) != MECH_MAGIC || rd32(blob + 4) != MECH_VER) { fail(why, wcap, "packed mechanism version is invalid"); return 0; }
    nins = rd32(blob + 8);
    nreg = rd32(blob + 12);
    ninputs = rd32(blob + 16);
    nskills = rd32(blob + 20);
    fuel = rd32(blob + 24);
    if (!nins || nins > MECH_MAX_INS || !nreg || nreg > MECH_MAX_REG || !ninputs || ninputs > MECH_MAX_IN ||
        nskills > MECH_MAX_SKILL || !fuel || fuel > MECH_MAX_FUEL) {
        fail(why, wcap, "packed lengths are out of bounds");
        return 0;
    }
    need = 28u + MECH_NAME + nskills * (MECH_NAME + 4u) + nins * MECH_INS_BYTES + 32u;
    if (n != need) { fail(why, wcap, "packed length does not match the declared layout"); return 0; }
    gv_sha(blob, n - 32u, sha);
    gv_copy(got, blob + n - 32u, 32);
    if (!gv_same(sha, got, 32)) { fail(why, wcap, "packed checksum does not match"); return 0; }
    gv_zero(m, sizeof *m);
    m->magic = MECH_MAGIC;
    m->ver = MECH_VER;
    m->nins = nins;
    m->nreg = nreg;
    m->ninputs = ninputs;
    m->nskills = nskills;
    m->fuel = fuel;
    off = 28;
    for (i = 0; i < MECH_NAME; i++) m->name[i] = (char)blob[off + i];
    m->name[MECH_NAME - 1] = 0;
    off += MECH_NAME;
    for (i = 0; i < nskills; i++) {
        u32 k;
        for (k = 0; k < MECH_NAME; k++) m->skill[i][k] = (char)blob[off + k];
        m->skill[i][MECH_NAME - 1] = 0;
        off += MECH_NAME;
        m->skill_arity[i] = rd32(blob + off);
        off += 4;
    }
    for (i = 0; i < nins; i++) {
        Gv3MechIns *in = &m->ins[i];
        in->op = blob[off + 0];
        in->a = blob[off + 1];
        in->b = blob[off + 2];
        in->c = blob[off + 3];
        in->skill = blob[off + 4];
        in->nargs = blob[off + 5];
        in->arg0 = blob[off + 6];
        in->arg1 = blob[off + 7];
        in->arg2 = blob[off + 8];
        in->arg3 = blob[off + 9];
        in->tgt = rd16(blob + off + 10);
        in->reserved = rd16(blob + off + 12);
        in->imm = rd64(blob + off + 16);
        off += MECH_INS_BYTES;
    }
    return gv3_mechanism_validate(m, why, wcap);
}

static void mech_leaf(wchar_t *out, const char *name, const wchar_t *ext) {
    u32 i = 0, j = 0;
    const wchar_t *pre = L"mechanism\\";
    while (pre[j] && i + 1 < MAX_PATH) out[i++] = pre[j++];
    j = 0;
    while (name && name[j] && i + 1 < MAX_PATH) out[i++] = (wchar_t)(u8)name[j++];
    j = 0;
    while (ext && ext[j] && i + 1 < MAX_PATH) out[i++] = ext[j++];
    out[i] = 0;
}

int gv3_mechanism_save(const wchar_t *root, const Gv3Mech *m, char *why, u32 wcap) {
    u8 blob[MECH_MAX_BLOB];
    u32 n = 0;
    wchar_t dir[MAX_PATH], path[MAX_PATH], leaf[MAX_PATH], lastp[MAX_PATH];
    if (why && wcap) why[0] = 0;
    if (!root || !root[0] || !m || !m->name[0]) { fail(why, wcap, "mechanism persist needs a named mind root"); return 0; }
    if (!gv3_mechanism_validate(m, why, wcap)) return 0;
    if (!gv3_mechanism_pack(m, blob, sizeof blob, &n)) { fail(why, wcap, "mechanism could not be packed"); return 0; }
    joinw(dir, root, L"mechanism");
    CreateDirectoryW(dir, 0);
    mech_leaf(leaf, m->name, L".g18");
    joinw(path, root, leaf);
    joinw(lastp, root, L"mechanism\\last.g18");
    if (!gv_write(path, blob, n) || !gv_write(lastp, blob, n)) { fail(why, wcap, "mechanism could not be written"); return 0; }
    return 1;
}

int gv3_mechanism_load(const wchar_t *root, const char *name, Gv3Mech *m, char *why, u32 wcap) {
    wchar_t path[MAX_PATH], leaf[MAX_PATH];
    u32 got = 0;
    char *raw;
    const char *use = (name && name[0]) ? name : "last";
    if (why && wcap) why[0] = 0;
    if (!root || !m) { fail(why, wcap, "mechanism load needs a mind root"); return 0; }
    if (seq(use, "last")) joinw(path, root, L"mechanism\\last.g18");
    else {
        mech_leaf(leaf, use, L".g18");
        joinw(path, root, leaf);
    }
    raw = gv_read(path, MECH_MAX_BLOB, &got);
    if (!raw) { fail(why, wcap, "retained mechanism is absent"); return 0; }
    if (!gv3_mechanism_unpack((const u8 *)raw, got, m, why, wcap)) { gv_free(raw); return 0; }
    gv_free(raw);
    return gv3_mechanism_bind_skills(m, why, wcap);
}

static void zero_mech(Gv3Mech *m, const char *name, u32 nreg, u32 ninputs, u32 fuel) {
    gv_zero(m, sizeof *m);
    m->magic = MECH_MAGIC;
    m->ver = MECH_VER;
    m->nreg = nreg;
    m->ninputs = ninputs;
    m->fuel = fuel;
    scopy(m->name, MECH_NAME, name);
}

static int add_ins(Gv3Mech *m, u8 op, u8 a, u8 b, u8 c, i64 imm, u16 tgt) {
    Gv3MechIns *in;
    if (!m || m->nins >= MECH_MAX_INS) return 0;
    in = &m->ins[m->nins++];
    gv_zero(in, sizeof *in);
    in->op = op; in->a = a; in->b = b; in->c = c; in->imm = imm; in->tgt = tgt;
    return 1;
}

static int rec(char *report, u32 cap, u32 *n, const char *k, const char *v) {
    return put(report, cap, n, k) && put(report, cap, n, " ") && put(report, cap, n, v) && put(report, cap, n, "\n");
}

int gv3_mechanism_check(const wchar_t *root, char *report, u32 cap, char *why, u32 wcap) {
    Gv3Mech m, loaded, bad;
    i64 in1[1], in2[2], y = 0;
    u32 n = 0, st = 0;
    u8 blob[MECH_MAX_BLOB];
    u32 bn = 0;
    if (report && cap) report[0] = 0;
    if (why && wcap) why[0] = 0;
    if (!report || cap < 64) { fail(why, wcap, "check report buffer is too small"); return 0; }

    /* validator accepts a legal arithmetic program */
    zero_mech(&m, "chk_add", 4, 1, 64);
    if (!add_ins(&m, MO_IN, 0, 0, 0, 0, 0) || !add_ins(&m, MO_LDI, 1, 0, 0, 3, 0) ||
        !add_ins(&m, MO_ADD, 2, 0, 1, 0, 0) || !add_ins(&m, MO_RET, 2, 0, 0, 0, 0) ||
        !gv3_mechanism_validate(&m, why, wcap)) {
        rec(report, cap, &n, "VALIDATOR", "FAIL");
        return 0;
    }
    rec(report, cap, &n, "VALIDATOR", "PASS");

    /* invalid bytecode rejection */
    bad = m;
    bad.ins[2].op = 99;
    if (gv3_mechanism_validate(&bad, why, wcap)) { rec(report, cap, &n, "INVALID_BYTECODE", "FAIL"); fail(why, wcap, "illegal opcode was accepted"); return 0; }
    bad = m;
    bad.ins[2].a = 11;
    if (gv3_mechanism_validate(&bad, why, wcap)) { rec(report, cap, &n, "INVALID_BYTECODE", "FAIL"); fail(why, wcap, "out-of-bounds register was accepted"); return 0; }
    bad = m;
    bad.nins = 2;
    bad.ins[0].op = MO_ADD; bad.ins[0].a = 0; bad.ins[0].b = 1; bad.ins[0].c = 2;
    bad.ins[1].op = MO_RET; bad.ins[1].a = 0;
    if (gv3_mechanism_validate(&bad, why, wcap)) { rec(report, cap, &n, "INVALID_BYTECODE", "FAIL"); fail(why, wcap, "uninitialized use was accepted"); return 0; }
    rec(report, cap, &n, "INVALID_BYTECODE", "PASS");

    in1[0] = 9;
    if (!gv3_mechanism_exec(&m, in1, 1, &y, &st, why, wcap) || y != 12 || st != MS_OK) {
        rec(report, cap, &n, "ARITHMETIC", "FAIL");
        return 0;
    }
    rec(report, cap, &n, "ARITHMETIC", "PASS");

    /* both conditional branches: if x>0 return x+1 else x-1 */
    zero_mech(&m, "chk_br", 6, 1, 64);
    add_ins(&m, MO_IN, 0, 0, 0, 0, 0);
    add_ins(&m, MO_LDI, 1, 0, 0, 0, 0);
    add_ins(&m, MO_GT, 2, 0, 1, 0, 0);
    add_ins(&m, MO_JZ, 2, 0, 0, 0, 7);
    add_ins(&m, MO_LDI, 3, 0, 0, 1, 0);
    add_ins(&m, MO_ADD, 4, 0, 3, 0, 0);
    add_ins(&m, MO_RET, 4, 0, 0, 0, 0);
    add_ins(&m, MO_LDI, 3, 0, 0, 1, 0);
    add_ins(&m, MO_SUB, 4, 0, 3, 0, 0);
    add_ins(&m, MO_RET, 4, 0, 0, 0, 0);
    in1[0] = 5;
    if (!gv3_mechanism_validate(&m, why, wcap) || !gv3_mechanism_exec(&m, in1, 1, &y, &st, why, wcap) || y != 6) {
        rec(report, cap, &n, "COND_TRUE", "FAIL");
        return 0;
    }
    rec(report, cap, &n, "COND_TRUE", "PASS");
    in1[0] = -4;
    if (!gv3_mechanism_exec(&m, in1, 1, &y, &st, why, wcap) || y != -5) {
        rec(report, cap, &n, "COND_FALSE", "FAIL");
        return 0;
    }
    rec(report, cap, &n, "COND_FALSE", "PASS");

    /* bounded loop: acc=0; i=0; while i<3: acc+=x; i+=1 */
    zero_mech(&m, "chk_loop", 8, 1, 128);
    add_ins(&m, MO_IN, 0, 0, 0, 0, 0);
    add_ins(&m, MO_LDI, 1, 0, 0, 0, 0);
    add_ins(&m, MO_LDI, 2, 0, 0, 0, 0);
    add_ins(&m, MO_LDI, 3, 0, 0, 3, 0);
    add_ins(&m, MO_LDI, 4, 0, 0, 1, 0);
    add_ins(&m, MO_GE, 5, 2, 3, 0, 0);
    add_ins(&m, MO_JNZ, 5, 0, 0, 0, 10);
    add_ins(&m, MO_ADD, 1, 1, 0, 0, 0);
    add_ins(&m, MO_ADD, 2, 2, 4, 0, 0);
    add_ins(&m, MO_JMP, 0, 0, 0, 0, 5);
    add_ins(&m, MO_RET, 1, 0, 0, 0, 0);
    in1[0] = 7;
    if (!gv3_mechanism_validate(&m, why, wcap) || !gv3_mechanism_exec(&m, in1, 1, &y, &st, why, wcap) || y != 21) {
        rec(report, cap, &n, "BOUNDED_LOOP", "FAIL");
        return 0;
    }
    rec(report, cap, &n, "BOUNDED_LOOP", "PASS");

    zero_mech(&m, "chk_mul", 4, 2, 64);
    add_ins(&m, MO_IN, 0, 0, 0, 0, 0);
    add_ins(&m, MO_IN, 1, 0, 0, 1, 0);
    add_ins(&m, MO_ADD, 2, 0, 1, 0, 0);
    add_ins(&m, MO_RET, 2, 0, 0, 0, 0);
    in2[0] = 8; in2[1] = 5;
    if (!gv3_mechanism_validate(&m, why, wcap) || !gv3_mechanism_exec(&m, in2, 2, &y, &st, why, wcap) || y != 13) {
        rec(report, cap, &n, "MULTI_INPUT", "FAIL");
        return 0;
    }
    rec(report, cap, &n, "MULTI_INPUT", "PASS");

    zero_mech(&m, "chk_ov", 4, 1, 32);
    add_ins(&m, MO_LDI, 0, 0, 0, I64_MAX, 0);
    add_ins(&m, MO_LDI, 1, 0, 0, 1, 0);
    add_ins(&m, MO_ADD, 2, 0, 1, 0, 0);
    add_ins(&m, MO_RET, 2, 0, 0, 0, 0);
    in1[0] = 0;
    if (gv3_mechanism_exec(&m, in1, 1, &y, &st, why, wcap) || st != MS_OVERFLOW) {
        rec(report, cap, &n, "OVERFLOW", "FAIL");
        return 0;
    }
    rec(report, cap, &n, "OVERFLOW", "PASS");

    zero_mech(&m, "chk_div0", 4, 1, 32);
    add_ins(&m, MO_IN, 0, 0, 0, 0, 0);
    add_ins(&m, MO_LDI, 1, 0, 0, 0, 0);
    add_ins(&m, MO_DIV, 2, 0, 1, 0, 0);
    add_ins(&m, MO_RET, 2, 0, 0, 0, 0);
    in1[0] = 9;
    if (gv3_mechanism_exec(&m, in1, 1, &y, &st, why, wcap) || st != MS_DIV0) {
        rec(report, cap, &n, "DIV0", "FAIL");
        return 0;
    }
    zero_mech(&m, "chk_divmin", 4, 1, 32);
    add_ins(&m, MO_LDI, 0, 0, 0, I64_MIN, 0);
    add_ins(&m, MO_LDI, 1, 0, 0, -1, 0);
    add_ins(&m, MO_DIV, 2, 0, 1, 0, 0);
    add_ins(&m, MO_RET, 2, 0, 0, 0, 0);
    if (gv3_mechanism_exec(&m, in1, 1, &y, &st, why, wcap) || st != MS_OVERFLOW) {
        rec(report, cap, &n, "DIV0", "FAIL");
        fail(why, wcap, "INT64_MIN/-1 was not rejected");
        return 0;
    }
    rec(report, cap, &n, "DIV0", "PASS");

    zero_mech(&m, "chk_rt", 4, 1, 64);
    add_ins(&m, MO_IN, 0, 0, 0, 0, 0);
    add_ins(&m, MO_LDI, 1, 0, 0, 4, 0);
    add_ins(&m, MO_MUL, 2, 0, 1, 0, 0);
    add_ins(&m, MO_RET, 2, 0, 0, 0, 0);
    if (!gv3_mechanism_pack(&m, blob, sizeof blob, &bn) || !gv3_mechanism_unpack(blob, bn, &loaded, why, wcap)) {
        rec(report, cap, &n, "PERSIST_ROUNDTRIP", "FAIL");
        return 0;
    }
    blob[bn - 1] ^= 1;
    if (gv3_mechanism_unpack(blob, bn, &loaded, why, wcap)) {
        rec(report, cap, &n, "PERSIST_ROUNDTRIP", "FAIL");
        fail(why, wcap, "corrupt checksum was accepted");
        return 0;
    }
    blob[bn - 1] ^= 1;
    if (!gv3_mechanism_unpack(blob, bn, &loaded, why, wcap) || !gv3_mechanism_exec(&loaded, in1, 1, &y, &st, why, wcap)) {
        rec(report, cap, &n, "PERSIST_ROUNDTRIP", "FAIL");
        return 0;
    }
    in1[0] = 6;
    if (!gv3_mechanism_exec(&loaded, in1, 1, &y, &st, why, wcap) || y != 24) {
        rec(report, cap, &n, "PERSIST_ROUNDTRIP", "FAIL");
        return 0;
    }
    if (root && root[0]) {
        if (!gv3_mechanism_save(root, &m, why, wcap) || !gv3_mechanism_load(root, "chk_rt", &loaded, why, wcap)) {
            rec(report, cap, &n, "PERSIST_ROUNDTRIP", "FAIL");
            return 0;
        }
        /* chk_rt has no skills so bind succeeds */
        in1[0] = 6;
        if (!gv3_mechanism_exec(&loaded, in1, 1, &y, &st, why, wcap) || y != 24) {
            rec(report, cap, &n, "PERSIST_ROUNDTRIP", "FAIL");
            return 0;
        }
    }
    rec(report, cap, &n, "PERSIST_ROUNDTRIP", "PASS");
    rec(report, cap, &n, "MECHANISM_CHECK", "PASS");
    rec(report, cap, &n, "GENESIS_INVENTED", "0");
    rec(report, cap, &n, "RELEASE", "HELD");
    return 1;
}

static int spec_word(const char **ps, char *w, u32 cap) {
    const char *p;
    u32 n = 0;
    if (!ps || !*ps || !w || cap < 2) return 0;
    p = *ps;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) { *ps = p; w[0] = 0; return 0; }
    while (*p && *p != ' ' && *p != '\t' && n + 1 < cap) w[n++] = *p++;
    w[n] = 0;
    *ps = p;
    return 1;
}

static int spec_i64(const char **ps, i64 *out) {
    char w[32];
    u32 i = 0;
    int neg = 0;
    u64 v = 0;
    if (!spec_word(ps, w, sizeof w) || !out) return 0;
    if (w[0] == '-') { neg = 1; i = 1; }
    if (!w[i]) return 0;
    for (; w[i]; i++) {
        if (w[i] < '0' || w[i] > '9') return 0;
        if (v > (9223372036854775807ull - (u64)(w[i] - '0')) / 10ull) return 0;
        v = v * 10ull + (u64)(w[i] - '0');
    }
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}

static int parse_obs(const char *spec, i64 *xs, i64 *ys, u32 *nobs) {
    const char *p = spec ? spec : "";
    char w[32];
    u32 n = 0, i;
    if (!xs || !ys || !nobs) return 0;
    *nobs = 0;
    while (spec_word(&p, w, sizeof w)) {
        i64 x = 0, y = 0;
        const char *cur;
        if (seq(w, "obs") || seq(w, "mechanism") || seq(w, "g18") || seq(w, "compose") || seq(w, "discover")) continue;
        cur = w;
        if (!spec_i64(&cur, &x) || (cur && cur[0])) continue;
        if (!spec_i64(&p, &y) || n >= MECH_MAX_OBS) return 0;
        for (i = 0; i < n; i++) if (xs[i] == x && ys[i] != y) return 0;
        xs[n] = x; ys[n] = y; n++;
    }
    *nobs = n;
    return n >= 4;
}

static u32 collect_unary(char skills[][MECH_SKN], u32 cap) {
    u32 i, n = 0, nr = gv3_prog_intel_count();
    char name[64];
    for (i = 0; i < nr && n < cap; i++) {
        if (!gv3_prog_intel_nth(i, name, sizeof name) || gv3_prog_intel_arity(name) != 1) continue;
        scopy(skills[n++], MECH_SKN, name);
    }
    return n;
}

static int add_skill(Gv3Mech *m, const char *name, u8 *idx) {
    u32 i;
    if (!m || !name || !idx) return 0;
    for (i = 0; i < m->nskills; i++) if (seq(m->skill[i], name)) { *idx = (u8)i; return 1; }
    if (m->nskills >= MECH_MAX_SKILL) return 0;
    scopy(m->skill[m->nskills], MECH_NAME, name);
    m->skill_arity[m->nskills] = 1;
    *idx = (u8)m->nskills;
    m->nskills++;
    return 1;
}

static int emit_call(Gv3Mech *m, u8 dest, u8 arg, const char *skill) {
    u8 idx = 0;
    Gv3MechIns *in;
    if (!add_skill(m, skill, &idx) || !add_ins(m, MO_CALL, dest, 0, 0, 0, 0)) return 0;
    in = &m->ins[m->nins - 1];
    in->skill = idx;
    in->nargs = 1;
    in->arg0 = arg;
    return 1;
}

static int eval_obs(const Gv3Mech *m, const i64 *xs, const i64 *ys, u32 nobs) {
    u32 i;
    i64 y = 0;
    u32 st = 0;
    char why[80];
    for (i = 0; i < nobs; i++) {
        if (!gv3_mechanism_exec(m, &xs[i], 1, &y, &st, why, sizeof why) || y != ys[i]) return 0;
    }
    return 1;
}

static int agree_probe(const Gv3Mech *a, const Gv3Mech *b) {
    static const i64 probes[] = { -5, -1, 3, 4, 9, 15 };
    u32 i;
    i64 ya = 0, yb = 0;
    u32 st = 0;
    char why[80];
    for (i = 0; i < 6; i++) {
        int oa = gv3_mechanism_exec(a, &probes[i], 1, &ya, &st, why, sizeof why);
        int ob = gv3_mechanism_exec(b, &probes[i], 1, &yb, &st, why, sizeof why);
        if (oa != ob) return 0;
        if (oa && ya != yb) return 0;
    }
    return 1;
}

static u32 mech_cost(const Gv3Mech *m) {
    return m ? m->nins + m->nskills : 9999u;
}

static int consider(Gv3Mech *best, u32 *have, u32 *survivors, const Gv3Mech *cand, char *why, u32 wcap) {
    (*survivors)++;
    if (!*have) { *best = *cand; *have = 1; return 1; }
    if (!agree_probe(best, cand)) {
        fail(why, wcap, "more than one mechanism matched the observations");
        return 0;
    }
    if (mech_cost(cand) < mech_cost(best)) *best = *cand;
    return 1;
}

static int build_compose(Gv3Mech *m, char skills[][MECH_SKN], u32 depth, const u8 *ix) {
    u32 d;
    u8 cur = 0;
    zero_mech(m, "g18", 4, 1, MECH_DEF_FUEL);
    if (!add_ins(m, MO_IN, 0, 0, 0, 0, 0)) return 0;
    cur = 0;
    for (d = 0; d < depth; d++) {
        u8 dest = (u8)(d + 1);
        if (!emit_call(m, dest, cur, skills[ix[d]])) return 0;
        cur = dest;
    }
    return add_ins(m, MO_RET, cur, 0, 0, 0, 0);
}

static int build_cond(Gv3Mech *m, const char *pre, int use_pre, u8 cmp, i64 thresh,
                      const char *then_s, const char *else_s, int apply_pre) {
    u8 treg = 1, cmp_r = 3;
    zero_mech(m, "g18", 8, 1, MECH_DEF_FUEL);
    if (!add_ins(m, MO_IN, 0, 0, 0, 0, 0)) return 0;
    if (use_pre) {
        if (!emit_call(m, 1, 0, pre)) return 0;
        treg = 1;
    } else treg = 0;
    if (!add_ins(m, MO_LDI, 2, 0, 0, thresh, 0)) return 0;
    if (!add_ins(m, cmp, cmp_r, treg, 2, 0, 0)) return 0;
    /* layout:
        ... cmp
           JZ else
           then path
           RET
           else path
           RET
    */
    if (!add_ins(m, MO_JZ, cmp_r, 0, 0, 0, 0)) return 0;
    {
        u16 jz_at = (u16)(m->nins - 1);
        u8 src = apply_pre ? treg : 0;
        if (!emit_call(m, 4, src, then_s) || !add_ins(m, MO_RET, 4, 0, 0, 0, 0)) return 0;
        m->ins[jz_at].tgt = (u16)m->nins;
        if (!emit_call(m, 5, src, else_s) || !add_ins(m, MO_RET, 5, 0, 0, 0, 0)) return 0;
    }
    return 1;
}

static int build_iter(Gv3Mech *m, const char *skill, i64 k) {
    zero_mech(m, "g18", 8, 1, MECH_DEF_FUEL);
    if (!add_ins(m, MO_IN, 0, 0, 0, 0, 0)) return 0;
    if (!add_ins(m, MO_MOV, 1, 0, 0, 0, 0)) return 0;
    if (!add_ins(m, MO_LDI, 2, 0, 0, 0, 0)) return 0;
    if (!add_ins(m, MO_LDI, 3, 0, 0, k, 0)) return 0;
    if (!add_ins(m, MO_LDI, 4, 0, 0, 1, 0)) return 0;
    if (!add_ins(m, MO_GE, 5, 2, 3, 0, 0)) return 0;
    if (!add_ins(m, MO_JNZ, 5, 0, 0, 0, 10)) return 0;
    if (!emit_call(m, 1, 1, skill)) return 0;
    if (!add_ins(m, MO_ADD, 2, 2, 4, 0, 0)) return 0;
    if (!add_ins(m, MO_JMP, 0, 0, 0, 0, 5)) return 0;
    if (!add_ins(m, MO_RET, 1, 0, 0, 0, 0)) return 0;
    return 1;
}

static int th_has(i64 *th, u32 n, i64 v) {
    u32 i;
    for (i = 0; i < n; i++) if (th[i] == v) return 1;
    return 0;
}

static void th_add(i64 *th, u32 *n, i64 v) {
    if (*n >= MECH_MAX_TH || th_has(th, *n, v)) return;
    th[(*n)++] = v;
}

int gv3_mechanism_obs(const wchar_t *root, const char *spec, char *report, u32 cap, char *why, u32 wcap) {
    i64 xs[MECH_MAX_OBS], ys[MECH_MAX_OBS];
    char skills[MECH_MAX_SK][MECH_SKN];
    i64 th[MECH_MAX_TH];
    Gv3Mech best, cand;
    u32 nobs = 0, nskill, nth = 0, cand_n = 0, rejected = 0, survivors = 0, have = 0;
    u32 n = 0, i, j, d, t;
    u8 ix[3];
    static const i64 grammar[] = { 0, 1, 2, 3, 4, 5, 8, 10, 16, 32, 48, 50, 64, 100 };
    static const u8 cmps[] = { MO_GT, MO_GE, MO_LT, MO_LE };
    static const i64 hold[] = { -2, 3, 4, 9, 12 };
    if (report && cap) report[0] = 0;
    if (why && wcap) why[0] = 0;
    if (!root || !root[0] || !report || cap < 64) { fail(why, wcap, "mechanism synthesis needs a writable mind root"); return 0; }
    gv3_intel_bind(root);
    gv3_prog_intel_retain_rules();
    if (!parse_obs(spec, xs, ys, &nobs)) { fail(why, wcap, "mechanism obs needs at least four observation pairs"); return 0; }
    nskill = collect_unary(skills, MECH_MAX_SK);
    if (nskill < 1) { fail(why, wcap, "no retained unary skills are available"); return 0; }

    for (i = 0; i < sizeof grammar / sizeof grammar[0]; i++) th_add(th, &nth, grammar[i]);
    for (i = 0; i < nobs; i++) { th_add(th, &nth, xs[i]); th_add(th, &nth, ys[i]); }
    for (i = 0; i < nskill; i++) {
        for (j = 0; j < nobs; j++) {
            i64 y = 0;
            if (gv3_prog_intel_eval(skills[i], &xs[j], 1, &y)) th_add(th, &nth, y);
        }
    }

    /* depth 1..3 composition */
    for (d = 1; d <= 3; d++) {
        u32 lim = 1, k;
        for (k = 0; k < d; k++) lim *= nskill;
        for (t = 0; t < lim && cand_n < MECH_MAX_CAND; t++) {
            u32 v = t;
            for (k = 0; k < d; k++) { ix[k] = (u8)(v % nskill); v /= nskill; }
            cand_n++;
            if (!build_compose(&cand, skills, d, ix) || !gv3_mechanism_validate(&cand, why, wcap) ||
                !eval_obs(&cand, xs, ys, nobs)) { rejected++; continue; }
            if (!consider(&best, &have, &survivors, &cand, why, wcap)) {
                put(report, cap, &n, "CANDIDATES_GENERATED "); putu(report, cap, &n, cand_n); put(report, cap, &n, "\n");
                put(report, cap, &n, "DEVELOPMENT_SURVIVORS "); putu(report, cap, &n, survivors); put(report, cap, &n, "\n");
                put(report, cap, &n, "DISCOVERED_MECHANISM none\nGENESIS_INVENTED 0\n");
                return 0;
            }
        }
    }

    /* conditional templates */
    for (i = 0; i < nskill + 1 && cand_n < MECH_MAX_CAND; i++) {
        int use_pre = i < nskill;
        const char *pre = use_pre ? skills[i] : "";
        u32 c, h, a, b, ap;
        for (c = 0; c < 4; c++) {
            for (h = 0; h < nth; h++) {
                for (a = 0; a < nskill; a++) {
                    for (b = 0; b < nskill; b++) {
                        for (ap = 0; ap < 2; ap++) {
                            if (cand_n >= MECH_MAX_CAND) break;
                            cand_n++;
                            if (!build_cond(&cand, pre, use_pre, cmps[c], th[h], skills[a], skills[b], (int)ap) ||
                                !gv3_mechanism_validate(&cand, why, wcap) || !eval_obs(&cand, xs, ys, nobs)) {
                                rejected++;
                                continue;
                            }
                            if (!consider(&best, &have, &survivors, &cand, why, wcap)) {
                                put(report, cap, &n, "CANDIDATES_GENERATED "); putu(report, cap, &n, cand_n); put(report, cap, &n, "\n");
                                put(report, cap, &n, "DEVELOPMENT_SURVIVORS "); putu(report, cap, &n, survivors); put(report, cap, &n, "\n");
                                put(report, cap, &n, "DISCOVERED_MECHANISM none\nGENESIS_INVENTED 0\n");
                                return 0;
                            }
                        }
                    }
                }
            }
        }
    }

    /* bounded iteration */
    for (i = 0; i < nskill && cand_n < MECH_MAX_CAND; i++) {
        i64 k;
        for (k = 2; k <= 5; k++) {
            cand_n++;
            if (!build_iter(&cand, skills[i], k) || !gv3_mechanism_validate(&cand, why, wcap) ||
                !eval_obs(&cand, xs, ys, nobs)) { rejected++; continue; }
            if (!consider(&best, &have, &survivors, &cand, why, wcap)) {
                put(report, cap, &n, "CANDIDATES_GENERATED "); putu(report, cap, &n, cand_n); put(report, cap, &n, "\n");
                put(report, cap, &n, "DEVELOPMENT_SURVIVORS "); putu(report, cap, &n, survivors); put(report, cap, &n, "\n");
                put(report, cap, &n, "DISCOVERED_MECHANISM none\nGENESIS_INVENTED 0\n");
                return 0;
            }
        }
    }

    put(report, cap, &n, "MECHANISM_CYCLE ACTIVE\n");
    put(report, cap, &n, "CANDIDATES_GENERATED "); putu(report, cap, &n, cand_n); put(report, cap, &n, "\n");
    put(report, cap, &n, "CANDIDATES_REJECTED "); putu(report, cap, &n, rejected); put(report, cap, &n, "\n");
    put(report, cap, &n, "DEVELOPMENT_SURVIVORS "); putu(report, cap, &n, survivors); put(report, cap, &n, "\n");
    if (!have) {
        fail(why, wcap, "no verified mechanism matched the observations");
        put(report, cap, &n, "DISCOVERED_MECHANISM none\nGENESIS_INVENTED 0\nFRONTIER_BREAKTHROUGH 0\n");
        return 0;
    }

    scopy(best.name, MECH_NAME, "g18");
    if (!gv3_mechanism_bind_skills(&best, why, wcap)) return 0;

    /* Freeze, then holdout using the frozen interpreter. */
    put(report, cap, &n, "FROZEN_CANDIDATE g18\n");
    put(report, cap, &n, "MECHANISM_INS "); putu(report, cap, &n, best.nins); put(report, cap, &n, "\n");
    put(report, cap, &n, "MECHANISM_SKILLS "); putu(report, cap, &n, best.nskills); put(report, cap, &n, "\n");
    for (i = 0; i < 5; i++) {
        i64 y = 0, y2 = 0;
        u32 st = 0;
        if (!gv3_mechanism_exec(&best, &hold[i], 1, &y, &st, why, wcap)) {
            fail(why, wcap, "frozen candidate failed holdout evaluation");
            put(report, cap, &n, "HOLDOUT_INDEPENDENT FAIL\nGENESIS_INVENTED 0\n");
            return 0;
        }
        if (!gv3_mechanism_exec(&best, &hold[i], 1, &y2, &st, why, wcap) || y != y2) {
            fail(why, wcap, "frozen candidate holdout was not deterministic");
            return 0;
        }
        put(report, cap, &n, "holdout "); puti(report, cap, &n, hold[i]); put(report, cap, &n, " ");
        puti(report, cap, &n, y); put(report, cap, &n, "\n");
    }
    if (!gv3_mechanism_save(root, &best, why, wcap)) return 0;
    {
        Gv3Mech loaded;
        i64 y = 0, y2 = 0;
        u32 st = 0;
        if (!gv3_mechanism_load(root, "g18", &loaded, why, wcap) ||
            !gv3_mechanism_exec(&loaded, &hold[0], 1, &y, &st, why, wcap) ||
            !gv3_mechanism_exec(&best, &hold[0], 1, &y2, &st, why, wcap) || y != y2) {
            fail(why, wcap, "persisted mechanism failed reuse");
            return 0;
        }
    }
    put(report, cap, &n, "HOLDOUT_INDEPENDENT PASS\nRETAINED 1\nPERSISTED 1\n");
    put(report, cap, &n, "TEACHER_REQUIRED_AT_RUNTIME 0\nGENESIS_INVENTED 0\nFRONTIER_BREAKTHROUGH 0\n");
    put(report, cap, &n, "EXAMINER_CREDIT REQUIRED\nRELEASE HELD\n");
    {
        wchar_t dir[MAX_PATH], path[MAX_PATH];
        joinw(dir, root, L"mechanism");
        CreateDirectoryW(dir, 0);
        joinw(path, root, L"mechanism\\receipt.txt");
        gv_write(path, report, n);
    }
    return 1;
}

int gv3_mechanism_run_named(const wchar_t *root, const char *name, i64 x, char *report, u32 cap, char *why, u32 wcap) {
    Gv3Mech m;
    i64 y = 0;
    u32 st = 0, n = 0;
    const char *use = (name && name[0]) ? name : "last";
    if (report && cap) report[0] = 0;
    if (why && wcap) why[0] = 0;
    gv3_intel_bind(root);
    gv3_prog_intel_retain_rules();
    if (!gv3_mechanism_load(root, use, &m, why, wcap)) return 0;
    if (!gv3_mechanism_exec(&m, &x, 1, &y, &st, why, wcap)) return 0;
    put(report, cap, &n, "mechanism "); put(report, cap, &n, m.name[0] ? m.name : use); put(report, cap, &n, " ");
    puti(report, cap, &n, x); put(report, cap, &n, " "); puti(report, cap, &n, y); put(report, cap, &n, "\n");
    put(report, cap, &n, "answer "); puti(report, cap, &n, y); put(report, cap, &n, "\n");
    put(report, cap, &n, "final_answer "); puti(report, cap, &n, y); put(report, cap, &n, ".\n");
    put(report, cap, &n, "verified 1\nMECHANISM_STATUS OK\nGENESIS_INVENTED 0\nRELEASE HELD\n");
    return 1;
}

int gv3_mechanism_cmd(const wchar_t *root, const char *args, char *report, u32 cap, char *why, u32 wcap) {
    const char *p = args ? args : "";
    char w[32], name[MECH_NAME];
    i64 x = 0;
    if (why && wcap) why[0] = 0;
    if (!spec_word(&p, w, sizeof w)) {
        fail(why, wcap, "mechanism needs check, obs, or run");
        return 0;
    }
    if (seq(w, "check")) return gv3_mechanism_check(root, report, cap, why, wcap);
    if (seq(w, "obs")) return gv3_mechanism_obs(root, args, report, cap, why, wcap);
    if (seq(w, "run")) {
        if (!spec_word(&p, name, sizeof name) || !spec_i64(&p, &x)) {
            fail(why, wcap, "mechanism run needs a name and an input");
            return 0;
        }
        return gv3_mechanism_run_named(root, name, x, report, cap, why, wcap);
    }
    fail(why, wcap, "mechanism needs check, obs, or run");
    return 0;
}
