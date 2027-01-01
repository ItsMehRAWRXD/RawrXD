/* Bounded language emitters for SynProg. Kernel32 only, no CRT. */
#include "gv3_emit_lang.h"

#define EL_SLOT_MAX (SYN_PARAM_MAX + SYN_LOCAL_MAX)
#define EL_DEPTH 32
#define EL_NAME 48

typedef struct {
    const SynProg *p;
    const SynProg *mod;
    u32 nfn;
    char *out;
    u32 cap, n, lab;
    u32 bits;
    u32 uns;
    u32 nslot;
    int slot_off[EL_SLOT_MAX];
    u32 slot_bits[EL_SLOT_MAX];
    u32 slot_uns[EL_SLOT_MAX];
    char slot_name[EL_SLOT_MAX][EL_NAME];
    u32 frame;
    u32 width;
} ElCtx;

static void el_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static int el_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}
static char el_low(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int el_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && el_low(*a) == el_low(*b)) { a++; b++; }
    return *a == 0 && *b == 0;
}
static void el_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int el_id0(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int el_id(char c) { return el_id0(c) || (c >= '0' && c <= '9'); }
static int el_idok(const char *s) {
    u32 i;
    if (!s || !s[0] || !el_id0(s[0])) return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= EL_NAME) return 0;
        if (!el_id(s[i])) return 0;
    }
    return i < EL_NAME;
}
static int el_ok(const SynProg *p, int id) {
    return p && id >= 0 && (u32)id < p->count && p->count <= SYN_NODE_MAX;
}
static int el_put(ElCtx *e, const char *s) {
    if (!e || !e->out || !s) return 0;
    while (*s) {
        if (e->n + 1 >= e->cap) return 0;
        e->out[e->n++] = *s++;
    }
    e->out[e->n] = 0;
    return 1;
}
static int el_i64(ElCtx *e, i64 v) {
    char t[24], u[24];
    u32 i = 24, k = 0;
    u64 x;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else x = (u64)v;
    if (!x) t[--i] = '0';
    else while (x) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    if (neg) t[--i] = '-';
    while (i < 24) u[k++] = t[i++];
    u[k] = 0;
    return el_put(e, u);
}
static int el_u32s(ElCtx *e, u32 v) { return el_i64(e, (i64)v); }

static const char *el_cty(u32 ty) {
    if (ty == SYN_TY_U32) return "unsigned";
    if (ty == SYN_TY_I64) return "long long";
    if (ty == SYN_TY_LONG) return "long";
    return "int";
}
static u32 el_bits(u32 ty) {
    if (ty == SYN_TY_I64) return 64;
    if (ty == SYN_TY_LONG) return 32;
    return 32;
}
static u32 el_unsigned(u32 ty) { return ty == SYN_TY_U32; }

static int el_tyok(u32 ty) {
    return ty == SYN_TY_INT || ty == SYN_TY_I64 || ty == SYN_TY_U32 || ty == SYN_TY_LONG;
}

static int el_masm_reserved(const char *s) {
    static const char *const r[] = {
        "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","eax","ebx","ecx","edx",
        "r8","r9","r10","r11","r12","r13","r14","r15","proc","endp","end","code",
        "public","extern","extrn","invoke","byte","word","dword","qword","ptr",
        "offset","dup","macro","endm","local","option","casemap","include","includelib",
        0
    };
    u32 i;
    if (!s) return 1;
    for (i = 0; r[i]; i++) if (el_ieq(s, r[i])) return 1;
    return 0;
}

int gv3_emit_lang_id(const char *name, u32 *lang) {
    if (!name || !lang) return SEM_INVALID;
    if (el_ieq(name, "c")) { *lang = GV3_ELANG_C; return SEM_OK; }
    if (el_ieq(name, "cpp") || el_ieq(name, "c++") || el_ieq(name, "cxx")) {
        *lang = GV3_ELANG_CPP; return SEM_OK;
    }
    if (el_ieq(name, "masm") || el_ieq(name, "asm") || el_ieq(name, "x64") ||
        el_ieq(name, "ml64") || el_ieq(name, "x86-64") || el_ieq(name, "x86_64")) {
        *lang = GV3_ELANG_MASM; return SEM_OK;
    }
    return SEM_UNKNOWN;
}

static int el_find_slot(const ElCtx *e, const char *name) {
    u32 i;
    for (i = 0; i < e->nslot; i++) if (el_eq(e->slot_name[i], name)) return (int)i;
    return -1;
}
static int el_add_slot(ElCtx *e, const char *name, u32 ty) {
    if (!el_idok(name) || e->nslot >= EL_SLOT_MAX) return 0;
    if (el_find_slot(e, name) >= 0) return 1;
    el_copy(e->slot_name[e->nslot], EL_NAME, name);
    e->slot_bits[e->nslot] = el_bits(ty);
    e->slot_uns[e->nslot] = el_unsigned(ty);
    e->nslot++;
    return 1;
}

static int el_collect(ElCtx *e, int id, u32 depth);
static int el_collect_expr(ElCtx *e, int id, u32 depth) {
    int arg;
    if (!el_ok(e->p, id) || depth > EL_DEPTH) return 0;
    if (e->p->node[id].kind == SYN_NUM) return 1;
    if (e->p->node[id].kind == SYN_VAR) return el_idok(e->p->node[id].name);
    if (e->p->node[id].kind == SYN_UN) return el_collect_expr(e, e->p->node[id].a, depth + 1);
    if (e->p->node[id].kind == SYN_BIN || e->p->node[id].kind == SYN_CMP ||
        e->p->node[id].kind == SYN_LOGIC)
        return el_collect_expr(e, e->p->node[id].a, depth + 1) &&
               el_collect_expr(e, e->p->node[id].b, depth + 1);
    if (e->p->node[id].kind == SYN_CALL) {
        if (!el_idok(e->p->node[id].name)) return 0;
        arg = e->p->node[id].a;
        while (el_ok(e->p, arg)) {
            if (!el_collect_expr(e, arg, depth + 1)) return 0;
            arg = e->p->node[arg].c;
        }
        return 1;
    }
    return 0;
}
static int el_collect(ElCtx *e, int id, u32 depth) {
    int cur;
    if (!el_ok(e->p, id) || depth > EL_DEPTH) return 0;
    if (e->p->node[id].kind == SYN_SEQ) {
        cur = e->p->node[id].a;
        while (el_ok(e->p, cur)) {
            if (!el_collect(e, cur, depth + 1)) return 0;
            cur = e->p->node[cur].c;
        }
        return 1;
    }
    if (e->p->node[id].kind == SYN_RET) return el_collect_expr(e, e->p->node[id].a, 0);
    if (e->p->node[id].kind == SYN_DECL) {
        u32 pi;
        if (!el_tyok(e->p->node[id].ty) || !el_idok(e->p->node[id].name)) return 0;
        for (pi = 0; pi < e->p->nparam; pi++)
            if (el_eq(e->p->pname[pi], e->p->node[id].name)) return 0;
        if (!el_add_slot(e, e->p->node[id].name, e->p->node[id].ty)) return 0;
        if (e->p->node[id].a >= 0 && !el_collect_expr(e, e->p->node[id].a, 0)) return 0;
        return 1;
    }
    if (e->p->node[id].kind == SYN_ASSIGN) {
        if (!el_idok(e->p->node[id].name)) return 0;
        return el_collect_expr(e, e->p->node[id].a, 0);
    }
    if (e->p->node[id].kind == SYN_IF) {
        if (!el_collect_expr(e, e->p->node[id].a, 0)) return 0;
        if (!el_collect(e, e->p->node[id].b, depth + 1)) return 0;
        if (e->p->node[id].num >= 0 && !el_collect(e, (int)e->p->node[id].num, depth + 1)) return 0;
        return 1;
    }
    if (e->p->node[id].kind == SYN_WHILE)
        return el_collect_expr(e, e->p->node[id].a, 0) && el_collect(e, e->p->node[id].b, depth + 1);
    return 0;
}

static int el_has_ret(const SynProg *p, int id, u32 depth) {
    int cur;
    if (!el_ok(p, id) || depth > EL_DEPTH) return 0;
    if (p->node[id].kind == SYN_RET) return 1;
    if (p->node[id].kind == SYN_SEQ) {
        cur = p->node[id].a;
        while (el_ok(p, cur)) {
            if (el_has_ret(p, cur, depth + 1)) return 1;
            cur = p->node[cur].c;
        }
        return 0;
    }
    if (p->node[id].kind == SYN_IF) {
        if (el_has_ret(p, p->node[id].b, depth + 1)) return 1;
        if (p->node[id].num >= 0 && el_has_ret(p, (int)p->node[id].num, depth + 1)) return 1;
        return 0;
    }
    if (p->node[id].kind == SYN_WHILE) return el_has_ret(p, p->node[id].b, depth + 1);
    return 0;
}

static int el_always_ret(const SynProg *p, int id, u32 depth) {
    int cur, last = -1;
    if (!el_ok(p, id) || depth > EL_DEPTH) return 0;
    if (p->node[id].kind == SYN_RET) return 1;
    if (p->node[id].kind == SYN_SEQ) {
        cur = p->node[id].a;
        while (el_ok(p, cur)) {
            last = cur;
            cur = p->node[cur].c;
        }
        return last >= 0 && el_always_ret(p, last, depth + 1);
    }
    if (p->node[id].kind == SYN_IF) {
        if (p->node[id].num < 0) return 0;
        return el_always_ret(p, p->node[id].b, depth + 1) &&
               el_always_ret(p, (int)p->node[id].num, depth + 1);
    }
    return 0;
}

static int el_find_fn(const ElCtx *e, const char *name) {
    u32 i;
    if (!e->mod || !name) return -1;
    for (i = 0; i < e->nfn; i++) if (el_eq(e->mod[i].fname, name)) return (int)i;
    return -1;
}

static int el_prog_ok(const SynProg *p, int masm) {
    u32 i, j;
    if (!p || !p->fname[0] || p->body < 0 || p->count == 0 || p->count > SYN_NODE_MAX) return 0;
    if (!el_idok(p->fname) || !el_tyok(p->rty)) return 0;
    if (p->nparam > SYN_PARAM_MAX || p->nlocal > SYN_LOCAL_MAX) return 0;
    if (masm && p->nparam > 4) return 0;
    if (masm && el_masm_reserved(p->fname)) return 0;
    for (i = 0; i < p->nparam; i++) {
        if (!el_idok(p->pname[i]) || !el_tyok(p->ptype[i])) return 0;
        if (masm && el_masm_reserved(p->pname[i])) return 0;
        for (j = 0; j < i; j++) if (el_eq(p->pname[i], p->pname[j])) return 0;
    }
    for (i = 0; i < p->nlocal; i++) {
        if (p->lname[i][0] && (!el_idok(p->lname[i]) || (masm && el_masm_reserved(p->lname[i]))))
            return 0;
    }
    return el_has_ret(p, p->body, 0);
}

/* ---------------- C / C++ ---------------- */

static int el_c_expr(ElCtx *e, int id, u32 depth);
static int el_c_stmt(ElCtx *e, int id, u32 depth);

static int el_c_expr(ElCtx *e, int id, u32 depth) {
    const char *op = 0;
    int arg, first;
    if (!el_ok(e->p, id) || depth > EL_DEPTH) return 0;
    if (e->p->node[id].kind == SYN_NUM) return el_i64(e, e->p->node[id].num);
    if (e->p->node[id].kind == SYN_VAR) {
        if (!el_idok(e->p->node[id].name)) return 0;
        return el_put(e, e->p->node[id].name);
    }
    if (e->p->node[id].kind == SYN_UN) {
        if (e->p->node[id].op == SEM_OP_NOT) {
            if (!el_put(e, "(!") || !el_c_expr(e, e->p->node[id].a, depth + 1)) return 0;
            return el_put(e, ")");
        }
        if (e->p->node[id].op == SEM_OP_SUB) {
            if (!el_put(e, "(-") || !el_c_expr(e, e->p->node[id].a, depth + 1)) return 0;
            return el_put(e, ")");
        }
        return 0;
    }
    if (e->p->node[id].kind == SYN_BIN || e->p->node[id].kind == SYN_CMP ||
        e->p->node[id].kind == SYN_LOGIC) {
        u32 o = e->p->node[id].op;
        if (o == SEM_OP_ADD) op = " + ";
        else if (o == SEM_OP_SUB) op = " - ";
        else if (o == SEM_OP_MUL) op = " * ";
        else if (o == SEM_OP_DIV) op = " / ";
        else if (o == SEM_OP_MOD) op = " % ";
        else if (o == SEM_OP_EQ) op = " == ";
        else if (o == SEM_OP_NE) op = " != ";
        else if (o == SEM_OP_LT) op = " < ";
        else if (o == SEM_OP_LE) op = " <= ";
        else if (o == SEM_OP_GT) op = " > ";
        else if (o == SEM_OP_GE) op = " >= ";
        else if (o == SEM_OP_AND) op = " && ";
        else if (o == SEM_OP_OR) op = " || ";
        else return 0;
        if (!el_put(e, "(") || !el_c_expr(e, e->p->node[id].a, depth + 1) ||
            !el_put(e, op) || !el_c_expr(e, e->p->node[id].b, depth + 1) || !el_put(e, ")"))
            return 0;
        return 1;
    }
    if (e->p->node[id].kind == SYN_CALL) {
        if (!el_idok(e->p->node[id].name)) return 0;
        if (e->mod && el_find_fn(e, e->p->node[id].name) < 0) return 0;
        if (!el_put(e, e->p->node[id].name) || !el_put(e, "(")) return 0;
        arg = e->p->node[id].a;
        first = 1;
        while (el_ok(e->p, arg)) {
            if (!first && !el_put(e, ", ")) return 0;
            if (!el_c_expr(e, arg, depth + 1)) return 0;
            first = 0;
            arg = e->p->node[arg].c;
        }
        return el_put(e, ")");
    }
    return 0;
}

static int el_c_stmt(ElCtx *e, int id, u32 depth) {
    int cur;
    if (!el_ok(e->p, id) || depth > EL_DEPTH) return 0;
    if (e->p->node[id].kind == SYN_SEQ) {
        cur = e->p->node[id].a;
        while (el_ok(e->p, cur)) {
            if (!el_c_stmt(e, cur, depth + 1)) return 0;
            cur = e->p->node[cur].c;
        }
        return 1;
    }
    if (e->p->node[id].kind == SYN_RET) {
        if (!el_put(e, "    return ") || !el_c_expr(e, e->p->node[id].a, 0) || !el_put(e, ";\r\n"))
            return 0;
        return 1;
    }
    if (e->p->node[id].kind == SYN_DECL) {
        if (!el_idok(e->p->node[id].name) || !el_tyok(e->p->node[id].ty)) return 0;
        if (!el_put(e, "    ") || !el_put(e, el_cty(e->p->node[id].ty)) || !el_put(e, " ") ||
            !el_put(e, e->p->node[id].name))
            return 0;
        if (e->p->node[id].a >= 0) {
            if (!el_put(e, " = ") || !el_c_expr(e, e->p->node[id].a, 0)) return 0;
        } else if (!el_put(e, " = 0")) return 0;
        return el_put(e, ";\r\n");
    }
    if (e->p->node[id].kind == SYN_ASSIGN) {
        if (!el_idok(e->p->node[id].name)) return 0;
        if (!el_put(e, "    ") || !el_put(e, e->p->node[id].name) || !el_put(e, " = ") ||
            !el_c_expr(e, e->p->node[id].a, 0) || !el_put(e, ";\r\n"))
            return 0;
        return 1;
    }
    if (e->p->node[id].kind == SYN_IF) {
        if (!el_put(e, "    if (") || !el_c_expr(e, e->p->node[id].a, 0) || !el_put(e, ") {\r\n") ||
            !el_c_stmt(e, e->p->node[id].b, depth + 1) || !el_put(e, "    }\r\n"))
            return 0;
        if (e->p->node[id].num >= 0) {
            if (!el_put(e, "    else {\r\n") ||
                !el_c_stmt(e, (int)e->p->node[id].num, depth + 1) ||
                !el_put(e, "    }\r\n"))
                return 0;
        }
        return 1;
    }
    if (e->p->node[id].kind == SYN_WHILE) {
        if (!el_put(e, "    while (") || !el_c_expr(e, e->p->node[id].a, 0) || !el_put(e, ") {\r\n") ||
            !el_c_stmt(e, e->p->node[id].b, depth + 1) || !el_put(e, "    }\r\n"))
            return 0;
        return 1;
    }
    return 0;
}

static int el_c_fn(ElCtx *e, u32 lang) {
    u32 i;
    if (lang == GV3_ELANG_CPP && !el_put(e, "extern \"C\" ")) return 0;
    if (!el_put(e, el_cty(e->p->rty)) || !el_put(e, " ") || !el_put(e, e->p->fname) || !el_put(e, "("))
        return 0;
    if (!e->p->nparam) {
        if (!el_put(e, "void")) return 0;
    }
    for (i = 0; i < e->p->nparam; i++) {
        if (i && !el_put(e, ", ")) return 0;
        if (!el_put(e, el_cty(e->p->ptype[i])) || !el_put(e, " ") || !el_put(e, e->p->pname[i]))
            return 0;
    }
    if (!el_put(e, ")\r\n{\r\n") || !el_c_stmt(e, e->p->body, 0))
        return 0;
    if (!el_always_ret(e->p, e->p->body, 0) && !el_put(e, "    return 0;\r\n")) return 0;
    if (!el_put(e, "}\r\n")) return 0;
    return 1;
}

/* ---------------- MASM ---------------- */

static int el_m_load(ElCtx *e, int id, u32 depth);
static int el_m_stmt(ElCtx *e, int id, u32 depth);

static const char *el_mreg(u32 bits) { return bits == 64 ? "rax" : "eax"; }

static int el_m_width_setup(ElCtx *e) {
    u32 i;
    e->width = el_bits(e->p->rty);
    e->uns = el_unsigned(e->p->rty);
    for (i = 0; i < e->p->nparam; i++) {
        if (el_bits(e->p->ptype[i]) == 64) e->width = 64;
        if (e->p->ptype[i] != SYN_TY_U32) e->uns = 0;
        if (e->p->ptype[i] != e->p->rty &&
            !(e->p->rty == SYN_TY_U32 && e->p->ptype[i] == SYN_TY_U32)) {
            if (el_bits(e->p->ptype[i]) != el_bits(e->p->rty) ||
                el_unsigned(e->p->ptype[i]) != el_unsigned(e->p->rty)) {
                e->width = 64;
                e->uns = 0;
            }
        }
    }
    if (e->p->rty != SYN_TY_U32) e->uns = 0;
    return 1;
}

static int el_m_trunc(ElCtx *e) {
    if (e->width == 32 && e->uns) return el_put(e, "    mov eax, eax\r\n");
    if (e->width == 32) return el_put(e, "    movsxd rax, eax\r\n");
    return 1;
}

static int el_m_imm(ElCtx *e, i64 v) {
    if (!el_put(e, e->width == 64 ? "    mov rax, " : "    mov eax, ")) return 0;
    if (!el_i64(e, v) || !el_put(e, "\r\n")) return 0;
    return 1;
}

static int el_m_spill_params(ElCtx *e) {
    u32 i;
    static const char *const r64[] = { "rcx", "rdx", "r8", "r9" };
    static const char *const r32[] = { "ecx", "edx", "r8d", "r9d" };
    for (i = 0; i < e->p->nparam; i++) {
        if (!el_put(e, e->slot_bits[i] == 64 || e->width == 64 ? "    mov QWORD PTR [rbp" : "    mov DWORD PTR [rbp"))
            return 0;
        if (!el_i64(e, e->slot_off[i]) || !el_put(e, "], ")) return 0;
        if (e->slot_bits[i] == 64 || e->width == 64) {
            if (!el_put(e, r64[i])) return 0;
        } else {
            if (!el_put(e, r32[i])) return 0;
        }
        if (!el_put(e, "\r\n")) return 0;
    }
    return 1;
}

static int el_m_load_slot(ElCtx *e, int slot) {
    int off;
    if (slot < 0 || (u32)slot >= e->nslot) return 0;
    off = e->slot_off[slot];
    if (e->width == 64) {
        if (e->slot_bits[slot] == 64) {
            if (!el_put(e, "    mov rax, QWORD PTR [rbp") || !el_i64(e, off) || !el_put(e, "]\r\n"))
                return 0;
        } else if (e->slot_uns[slot]) {
            if (!el_put(e, "    mov eax, DWORD PTR [rbp") || !el_i64(e, off) || !el_put(e, "]\r\n"))
                return 0;
        } else {
            if (!el_put(e, "    movsxd rax, DWORD PTR [rbp") || !el_i64(e, off) || !el_put(e, "]\r\n"))
                return 0;
        }
        return 1;
    }
    if (!el_put(e, "    mov eax, DWORD PTR [rbp") || !el_i64(e, off) || !el_put(e, "]\r\n")) return 0;
    return 1;
}

static int el_m_store_slot(ElCtx *e, int slot) {
    int off;
    if (slot < 0 || (u32)slot >= e->nslot) return 0;
    off = e->slot_off[slot];
    if (e->slot_bits[slot] == 64 || e->width == 64) {
        if (e->width == 32 && !el_m_trunc(e)) return 0;
        if (!el_put(e, "    mov QWORD PTR [rbp") || !el_i64(e, off) || !el_put(e, "], rax\r\n"))
            return 0;
        return 1;
    }
    if (!el_put(e, "    mov DWORD PTR [rbp") || !el_i64(e, off) || !el_put(e, "], eax\r\n")) return 0;
    return 1;
}

static int el_m_binop(ElCtx *e, int id, u32 depth) {
    u32 op = e->p->node[id].op;
    u32 bits = e->width;
    if (e->p->node[id].kind == SYN_LOGIC) {
        u32 lf = e->lab++, le = e->lab++;
        if (op == SEM_OP_AND) {
            if (!el_m_load(e, e->p->node[id].a, depth + 1) || !el_put(e, "    test ") ||
                !el_put(e, el_mreg(bits)) || !el_put(e, ", ") || !el_put(e, el_mreg(bits)) ||
                !el_put(e, "\r\n    jz L") || !el_u32s(e, lf) || !el_put(e, "\r\n"))
                return 0;
            if (!el_m_load(e, e->p->node[id].b, depth + 1) || !el_put(e, "    test ") ||
                !el_put(e, el_mreg(bits)) || !el_put(e, ", ") || !el_put(e, el_mreg(bits)) ||
                !el_put(e, "\r\n    mov rax, 0\r\n    setne al\r\n    jmp L") ||
                !el_u32s(e, le) || !el_put(e, "\r\nL") || !el_u32s(e, lf) ||
                !el_put(e, ":\r\n    xor eax, eax\r\nL") || !el_u32s(e, le) || !el_put(e, ":\r\n"))
                return 0;
            return 1;
        }
        if (op == SEM_OP_OR) {
            if (!el_m_load(e, e->p->node[id].a, depth + 1) || !el_put(e, "    test ") ||
                !el_put(e, el_mreg(bits)) || !el_put(e, ", ") || !el_put(e, el_mreg(bits)) ||
                !el_put(e, "\r\n    jnz L") || !el_u32s(e, lf) || !el_put(e, "\r\n"))
                return 0;
            if (!el_m_load(e, e->p->node[id].b, depth + 1) || !el_put(e, "    test ") ||
                !el_put(e, el_mreg(bits)) || !el_put(e, ", ") || !el_put(e, el_mreg(bits)) ||
                !el_put(e, "\r\n    mov rax, 0\r\n    setne al\r\n    jmp L") ||
                !el_u32s(e, le) || !el_put(e, "\r\nL") || !el_u32s(e, lf) ||
                !el_put(e, ":\r\n    mov eax, 1\r\nL") || !el_u32s(e, le) || !el_put(e, ":\r\n"))
                return 0;
            return 1;
        }
        return 0;
    }
    if (!el_m_load(e, e->p->node[id].b, depth + 1) || !el_put(e, "    push rax\r\n")) return 0;
    if (!el_m_load(e, e->p->node[id].a, depth + 1) || !el_put(e, "    pop rcx\r\n")) return 0;
    if (op == SEM_OP_ADD) {
        if (!el_put(e, bits == 64 ? "    add rax, rcx\r\n" : "    add eax, ecx\r\n")) return 0;
        return el_m_trunc(e);
    }
    if (op == SEM_OP_SUB) {
        if (!el_put(e, bits == 64 ? "    sub rax, rcx\r\n" : "    sub eax, ecx\r\n")) return 0;
        return el_m_trunc(e);
    }
    if (op == SEM_OP_MUL) {
        if (!el_put(e, bits == 64 ? "    imul rax, rcx\r\n" : "    imul eax, ecx\r\n")) return 0;
        return el_m_trunc(e);
    }
    if (op == SEM_OP_DIV || op == SEM_OP_MOD) {
        if (e->uns) {
            if (bits == 64) {
                if (!el_put(e, "    xor rdx, rdx\r\n    div rcx\r\n")) return 0;
            } else {
                if (!el_put(e, "    xor edx, edx\r\n    div ecx\r\n")) return 0;
            }
        } else {
            if (bits == 64) {
                if (!el_put(e, "    cqo\r\n    idiv rcx\r\n")) return 0;
            } else {
                if (!el_put(e, "    cdq\r\n    idiv ecx\r\n")) return 0;
            }
        }
        if (op == SEM_OP_MOD) {
            if (!el_put(e, bits == 64 ? "    mov rax, rdx\r\n" : "    mov eax, edx\r\n")) return 0;
        }
        return el_m_trunc(e);
    }
    if (op == SEM_OP_EQ || op == SEM_OP_NE || op == SEM_OP_LT || op == SEM_OP_LE ||
        op == SEM_OP_GT || op == SEM_OP_GE) {
        if (!el_put(e, bits == 64 ? "    cmp rax, rcx\r\n" : "    cmp eax, ecx\r\n")) return 0;
        if (!el_put(e, "    mov rax, 0\r\n")) return 0;
        if (op == SEM_OP_EQ) return el_put(e, "    sete al\r\n");
        if (op == SEM_OP_NE) return el_put(e, "    setne al\r\n");
        if (e->uns) {
            if (op == SEM_OP_LT) return el_put(e, "    setb al\r\n");
            if (op == SEM_OP_LE) return el_put(e, "    setbe al\r\n");
            if (op == SEM_OP_GT) return el_put(e, "    seta al\r\n");
            return el_put(e, "    setae al\r\n");
        }
        if (op == SEM_OP_LT) return el_put(e, "    setl al\r\n");
        if (op == SEM_OP_LE) return el_put(e, "    setle al\r\n");
        if (op == SEM_OP_GT) return el_put(e, "    setg al\r\n");
        return el_put(e, "    setge al\r\n");
    }
    return 0;
}

static int el_m_call(ElCtx *e, int id, u32 depth) {
    int arg, narg = 0, args[4];
    int fi;
    u32 i;
    if (!el_idok(e->p->node[id].name)) return 0;
    fi = el_find_fn(e, e->p->node[id].name);
    if (e->mod && fi < 0) return 0;
    arg = e->p->node[id].a;
    while (el_ok(e->p, arg)) {
        if (narg >= 4) return 0;
        args[narg++] = arg;
        arg = e->p->node[arg].c;
    }
    if (fi >= 0 && (u32)narg != e->mod[fi].nparam) return 0;
    for (i = 0; i < (u32)narg; i++) {
        if (!el_m_load(e, args[i], depth + 1) || !el_put(e, "    push rax\r\n")) return 0;
    }
    /* Restore Microsoft x64 integer registers from right to left. */
    i = (u32)narg;
    while (i) {
        i--;
        if (i == 0 && !el_put(e, "    pop rcx\r\n")) return 0;
        if (i == 1 && !el_put(e, "    pop rdx\r\n")) return 0;
        if (i == 2 && !el_put(e, "    pop r8\r\n")) return 0;
        if (i == 3 && !el_put(e, "    pop r9\r\n")) return 0;
    }
    /* After an even number of pushes rsp is 16-byte aligned; odd needs 8. */
    if (narg & 1) {
        if (!el_put(e, "    sub rsp, 8\r\n")) return 0;
    }
    if (!el_put(e, "    call ") || !el_put(e, e->p->node[id].name) || !el_put(e, "\r\n")) return 0;
    if (narg & 1) {
        if (!el_put(e, "    add rsp, 8\r\n")) return 0;
    }
    return el_m_trunc(e);
}

static int el_m_load(ElCtx *e, int id, u32 depth) {
    int slot;
    if (!el_ok(e->p, id) || depth > EL_DEPTH) return 0;
    if (e->p->node[id].kind == SYN_NUM) return el_m_imm(e, e->p->node[id].num);
    if (e->p->node[id].kind == SYN_VAR) {
        slot = el_find_slot(e, e->p->node[id].name);
        if (slot < 0) return 0;
        return el_m_load_slot(e, slot);
    }
    if (e->p->node[id].kind == SYN_UN) {
        if (!el_m_load(e, e->p->node[id].a, depth + 1)) return 0;
        if (e->p->node[id].op == SEM_OP_SUB) {
            if (!el_put(e, e->width == 64 ? "    neg rax\r\n" : "    neg eax\r\n")) return 0;
            return el_m_trunc(e);
        }
        if (e->p->node[id].op == SEM_OP_NOT) {
            if (!el_put(e, "    test ") || !el_put(e, el_mreg(e->width)) || !el_put(e, ", ") ||
                !el_put(e, el_mreg(e->width)) ||
                !el_put(e, "\r\n    mov rax, 0\r\n    sete al\r\n"))
                return 0;
            return 1;
        }
        return 0;
    }
    if (e->p->node[id].kind == SYN_BIN || e->p->node[id].kind == SYN_CMP ||
        e->p->node[id].kind == SYN_LOGIC)
        return el_m_binop(e, id, depth);
    if (e->p->node[id].kind == SYN_CALL) return el_m_call(e, id, depth);
    return 0;
}

static int el_m_epilog(ElCtx *e) {
    return el_put(e, "    mov rsp, rbp\r\n    pop rbp\r\n    ret\r\n");
}

static int el_m_stmt(ElCtx *e, int id, u32 depth) {
    int cur, slot;
    u32 lelse, lend, ltop;
    if (!el_ok(e->p, id) || depth > EL_DEPTH) return 0;
    if (e->p->node[id].kind == SYN_SEQ) {
        cur = e->p->node[id].a;
        while (el_ok(e->p, cur)) {
            if (!el_m_stmt(e, cur, depth + 1)) return 0;
            cur = e->p->node[cur].c;
        }
        return 1;
    }
    if (e->p->node[id].kind == SYN_RET) {
        if (!el_m_load(e, e->p->node[id].a, 0)) return 0;
        return el_m_epilog(e);
    }
    if (e->p->node[id].kind == SYN_DECL) {
        slot = el_find_slot(e, e->p->node[id].name);
        if (slot < 0) return 0;
        if (e->p->node[id].a >= 0) {
            if (!el_m_load(e, e->p->node[id].a, 0)) return 0;
        } else if (!el_put(e, "    xor eax, eax\r\n")) return 0;
        return el_m_store_slot(e, slot);
    }
    if (e->p->node[id].kind == SYN_ASSIGN) {
        slot = el_find_slot(e, e->p->node[id].name);
        if (slot < 0) return 0;
        if (!el_m_load(e, e->p->node[id].a, 0)) return 0;
        return el_m_store_slot(e, slot);
    }
    if (e->p->node[id].kind == SYN_IF) {
        lelse = e->lab++;
        lend = e->lab++;
        if (!el_m_load(e, e->p->node[id].a, 0) || !el_put(e, "    test ") ||
            !el_put(e, el_mreg(e->width)) || !el_put(e, ", ") || !el_put(e, el_mreg(e->width)) ||
            !el_put(e, "\r\n    jz L") || !el_u32s(e, lelse) || !el_put(e, "\r\n"))
            return 0;
        if (!el_m_stmt(e, e->p->node[id].b, depth + 1)) return 0;
        if (!el_put(e, "    jmp L") || !el_u32s(e, lend) || !el_put(e, "\r\nL") ||
            !el_u32s(e, lelse) || !el_put(e, ":\r\n"))
            return 0;
        if (e->p->node[id].num >= 0 && !el_m_stmt(e, (int)e->p->node[id].num, depth + 1)) return 0;
        if (!el_put(e, "L") || !el_u32s(e, lend) || !el_put(e, ":\r\n")) return 0;
        return 1;
    }
    if (e->p->node[id].kind == SYN_WHILE) {
        ltop = e->lab++;
        lend = e->lab++;
        if (!el_put(e, "L") || !el_u32s(e, ltop) || !el_put(e, ":\r\n")) return 0;
        if (!el_m_load(e, e->p->node[id].a, 0) || !el_put(e, "    test ") ||
            !el_put(e, el_mreg(e->width)) || !el_put(e, ", ") || !el_put(e, el_mreg(e->width)) ||
            !el_put(e, "\r\n    jz L") || !el_u32s(e, lend) || !el_put(e, "\r\n"))
            return 0;
        if (!el_m_stmt(e, e->p->node[id].b, depth + 1)) return 0;
        if (!el_put(e, "    jmp L") || !el_u32s(e, ltop) || !el_put(e, "\r\nL") ||
            !el_u32s(e, lend) || !el_put(e, ":\r\n"))
            return 0;
        return 1;
    }
    return 0;
}

static int el_m_fn(ElCtx *e) {
    u32 i, bytes;
    el_zero(e->slot_name, sizeof e->slot_name);
    e->nslot = 0;
    for (i = 0; i < e->p->nparam; i++) {
        if (!el_add_slot(e, e->p->pname[i], e->p->ptype[i])) return 0;
        /* Params must stay unique. */
        if (el_find_slot(e, e->p->pname[i]) != (int)i) return 0;
    }
    for (i = 0; i < e->p->nlocal; i++) {
        if (e->p->lname[i][0] && !el_add_slot(e, e->p->lname[i], e->p->rty)) return 0;
    }
    if (!el_collect(e, e->p->body, 0)) return 0;
    if (!el_m_width_setup(e)) return 0;
    for (i = 0; i < e->nslot; i++) e->slot_off[i] = -((int)(i + 1) * 8);
    bytes = 32 + e->nslot * 8;
    bytes = (bytes + 15u) & ~15u;
    e->frame = bytes;
    if (!el_put(e, "PUBLIC ") || !el_put(e, e->p->fname) || !el_put(e, "\r\n") ||
        !el_put(e, e->p->fname) || !el_put(e, " PROC\r\n") ||
        !el_put(e, "    push rbp\r\n    mov rbp, rsp\r\n    sub rsp, ") ||
        !el_u32s(e, e->frame) || !el_put(e, "\r\n"))
        return 0;
    if (!el_m_spill_params(e)) return 0;
    if (!el_m_stmt(e, e->p->body, 0)) return 0;
    if (!el_always_ret(e->p, e->p->body, 0)) {
        if (!el_put(e, "    xor eax, eax\r\n") || !el_m_epilog(e)) return 0;
    }
    if (!el_put(e, e->p->fname) || !el_put(e, " ENDP\r\n")) return 0;
    return 1;
}

static void el_fail(char *out, u32 cap) {
    if (out && cap) out[0] = 0;
}

int gv3_emit_lang_many(const SynProg *fns, u32 nfn, u32 lang, char *out, u32 cap) {
    ElCtx e;
    u32 i;
    int masm = lang == GV3_ELANG_MASM;
    if (!out) return SEM_INVALID;
    if (cap) out[0] = 0;
    if (cap < 16) return cap ? SEM_CAPACITY : SEM_INVALID;
    if (!fns || !nfn || nfn > SYN_FN_MAX) return SEM_INVALID;
    if (lang != GV3_ELANG_C && lang != GV3_ELANG_CPP && lang != GV3_ELANG_MASM) return SEM_UNKNOWN;
    el_zero(&e, sizeof e);
    e.out = out;
    e.cap = cap;
    e.mod = fns;
    e.nfn = nfn;
    if (masm) {
        if (!el_put(&e, "; generated from bounded SynProg IR\r\noption casemap:none\r\n.code\r\n")) {
            el_fail(out, cap); return SEM_CAPACITY;
        }
    }
    for (i = 0; i < nfn; i++) {
        e.p = &fns[i];
        if (!el_prog_ok(&fns[i], masm)) { el_fail(out, cap); return SEM_INVALID; }
        if (masm) {
            if (!el_m_fn(&e)) { el_fail(out, cap); return SEM_CAPACITY; }
        } else {
            if (i && !el_put(&e, "\r\n")) { el_fail(out, cap); return SEM_CAPACITY; }
            if (!el_c_fn(&e, lang)) { el_fail(out, cap); return SEM_CAPACITY; }
        }
    }
    if (masm && !el_put(&e, "END\r\n")) { el_fail(out, cap); return SEM_CAPACITY; }
    return SEM_OK;
}

int gv3_emit_lang(const SynProg *p, u32 lang, char *out, u32 cap) {
    return gv3_emit_lang_many(p, 1, lang, out, cap);
}

int gv3_emit_lang_named_many(const SynProg *fns, u32 nfn, const char *lang, char *out, u32 cap) {
    u32 id = 0;
    int rc;
    if (!out) return SEM_INVALID;
    if (cap) out[0] = 0;
    if (cap < 16) return cap ? SEM_CAPACITY : SEM_INVALID;
    rc = gv3_emit_lang_id(lang, &id);
    if (rc != SEM_OK) return rc;
    return gv3_emit_lang_many(fns, nfn, id, out, cap);
}

int gv3_emit_lang_named(const SynProg *p, const char *lang, char *out, u32 cap) {
    return gv3_emit_lang_named_many(p, 1, lang, out, cap);
}
