/* Grounded response generation from verified numeric results and program IR. */
#include "gv3_sem.h"
#include "gv3_synthesis.h"

int gv3_generate_answer(i64 value, const char *unit, char *out, u32 cap) {
    char n[24]; u32 i = 0, k;
    if (!out || cap < 4) return SEM_INVALID;
    sem_i64(value, n, sizeof n);
    out[0] = 0;
    for (k = 0; n[k] && i + 1 < cap; k++) out[i++] = n[k];
    if (unit && unit[0]) {
        if (i + 1 < cap) out[i++] = ' ';
        for (k = 0; unit[k] && i + 1 < cap; k++) out[i++] = unit[k];
    }
    out[i] = 0;
    return SEM_OK;
}

static int em_put(char *out, u32 cap, u32 *n, const char *s) {
    if (!s) return 1;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}
static int em_ty(char *out, u32 cap, u32 *n, u32 ty) {
    return em_put(out, cap, n, ty == SEM_TY_U32 ? "u32" : "i64");
}
static const char *em_op(u32 op) {
    if (op == SEM_OP_ADD) return " + ";
    if (op == SEM_OP_SUB) return " - ";
    if (op == SEM_OP_MUL) return " * ";
    if (op == SEM_OP_DIV) return " / ";
    if (op == SEM_OP_MOD) return " % ";
    if (op == SEM_OP_EQ) return " == ";
    if (op == SEM_OP_NE) return " != ";
    if (op == SEM_OP_LT) return " < ";
    if (op == SEM_OP_LE) return " <= ";
    if (op == SEM_OP_GT) return " > ";
    if (op == SEM_OP_GE) return " >= ";
    if (op == SEM_OP_AND) return " && ";
    if (op == SEM_OP_OR) return " || ";
    return 0;
}
static int em_expr(const SemGraph *g, int id, char *out, u32 cap, u32 *n, u32 depth);

static int em_args(const SemGraph *g, int id, char *out, u32 cap, u32 *n, u32 depth) {
    int first = 1;
    while (id >= 0 && (u32)id < g->count) {
        if (!first && !em_put(out, cap, n, ", ")) return 0;
        if (!em_expr(g, id, out, cap, n, depth + 1)) return 0;
        first = 0;
        id = g->node[id].c;
    }
    return 1;
}
static int em_expr(const SemGraph *g, int id, char *out, u32 cap, u32 *n, u32 depth) {
    char num[24];
    const char *op;
    if (!g || id < 0 || (u32)id >= g->count || depth > 32) return 0;
    if (g->node[id].kind == SEM_VALUE) {
        sem_i64(g->node[id].num, num, sizeof num);
        return em_put(out, cap, n, num);
    }
    if (g->node[id].kind == SEM_VARIABLE) return em_put(out, cap, n, g->node[id].name);
    if (g->node[id].kind == SEM_PROCEDURE) {
        if (!em_put(out, cap, n, g->node[id].name) || !em_put(out, cap, n, "(")) return 0;
        if (g->node[id].a >= 0 && !em_args(g, g->node[id].a, out, cap, n, depth)) return 0;
        return em_put(out, cap, n, ")");
    }
    if (g->node[id].kind != SEM_EXPRESSION) return 0;
    if (g->node[id].op == SEM_OP_NOT) {
        if (!em_put(out, cap, n, "(!") || !em_expr(g, g->node[id].a, out, cap, n, depth + 1)) return 0;
        return em_put(out, cap, n, ")");
    }
    op = em_op(g->node[id].op);
    if (!op) return 0;
    if (!em_put(out, cap, n, "(") || !em_expr(g, g->node[id].a, out, cap, n, depth + 1) ||
        !em_put(out, cap, n, op) || !em_expr(g, g->node[id].b, out, cap, n, depth + 1) ||
        !em_put(out, cap, n, ")"))
        return 0;
    return 1;
}
static int em_stmt(const SemGraph *g, int id, char *out, u32 cap, u32 *n, u32 depth);

static int em_list(const SemGraph *g, int id, char *out, u32 cap, u32 *n, u32 depth) {
    while (id >= 0 && (u32)id < g->count) {
        if (!em_stmt(g, id, out, cap, n, depth)) return 0;
        if (g->node[id].kind == SEM_PROCEDURE || g->node[id].kind == SEM_RESULT ||
            g->node[id].kind == SEM_VARIABLE || g->node[id].kind == SEM_RELATION ||
            g->node[id].kind == SEM_CONDITION || g->node[id].kind == SEM_QUANTIFIER)
            id = g->node[id].c;
        else break;
    }
    return 1;
}
static int em_stmt(const SemGraph *g, int id, char *out, u32 cap, u32 *n, u32 depth) {
    if (!g || id < 0 || (u32)id >= g->count || depth > 32) return 0;
    if (g->node[id].kind == SEM_RESULT) {
        if (!em_put(out, cap, n, "return ") || !em_expr(g, g->node[id].a, out, cap, n, 0)) return 0;
        return em_put(out, cap, n, "; ");
    }
    if (g->node[id].kind == SEM_VARIABLE && g->node[id].num == 1) {
        if (!em_ty(out, cap, n, g->node[id].unit) || !em_put(out, cap, n, " ") ||
            !em_put(out, cap, n, g->node[id].name))
            return 0;
        if (g->node[id].a >= 0) {
            if (!em_put(out, cap, n, " = ") || !em_expr(g, g->node[id].a, out, cap, n, 0)) return 0;
        }
        return em_put(out, cap, n, "; ");
    }
    if (g->node[id].kind == SEM_RELATION) {
        if (!em_put(out, cap, n, g->node[id].name) || !em_put(out, cap, n, " = ") ||
            !em_expr(g, g->node[id].b, out, cap, n, 0))
            return 0;
        return em_put(out, cap, n, "; ");
    }
    if (g->node[id].kind == SEM_CONDITION) {
        if (!em_put(out, cap, n, "if (") || !em_expr(g, g->node[id].a, out, cap, n, 0) ||
            !em_put(out, cap, n, ") { ") || !em_list(g, g->node[id].b, out, cap, n, depth + 1) ||
            !em_put(out, cap, n, "} "))
            return 0;
        if (g->node[id].num >= 0) {
            if (!em_put(out, cap, n, "else { ") ||
                !em_list(g, (int)g->node[id].num, out, cap, n, depth + 1) ||
                !em_put(out, cap, n, "} "))
                return 0;
        }
        return 1;
    }
    if (g->node[id].kind == SEM_QUANTIFIER) {
        if (!em_put(out, cap, n, "while (") || !em_expr(g, g->node[id].a, out, cap, n, 0) ||
            !em_put(out, cap, n, ") { ") || !em_list(g, g->node[id].b, out, cap, n, depth + 1) ||
            !em_put(out, cap, n, "} "))
            return 0;
        return 1;
    }
    if (g->node[id].kind == SEM_PROCEDURE) {
        if (!em_expr(g, id, out, cap, n, 0)) return 0;
        return em_put(out, cap, n, "; ");
    }
    if (g->node[id].kind == SEM_EXPRESSION || g->node[id].kind == SEM_VALUE ||
        g->node[id].kind == SEM_VARIABLE) {
        if (!em_put(out, cap, n, "return ") || !em_expr(g, id, out, cap, n, 0)) return 0;
        return em_put(out, cap, n, "; ");
    }
    return 0;
}
static int em_fn(const SemGraph *g, int fn, char *out, u32 cap, u32 *n) {
    int p, first = 1;
    if (fn < 0 || (u32)fn >= g->count || g->node[fn].kind != SEM_FUNCTION) return 0;
    if (!em_ty(out, cap, n, g->node[fn].unit) || !em_put(out, cap, n, " ") ||
        !em_put(out, cap, n, g->node[fn].name) || !em_put(out, cap, n, "("))
        return 0;
    p = g->node[fn].b;
    if (p < 0 && !em_put(out, cap, n, "void")) return 0;
    while (p >= 0 && (u32)p < g->count && g->node[p].kind == SEM_VARIABLE) {
        if (!first && !em_put(out, cap, n, ", ")) return 0;
        if (!em_ty(out, cap, n, g->node[p].unit) || !em_put(out, cap, n, " ") ||
            !em_put(out, cap, n, g->node[p].name))
            return 0;
        first = 0;
        p = g->node[p].c;
    }
    if (!em_put(out, cap, n, ") { ") || !em_list(g, g->node[fn].a, out, cap, n, 0) ||
        !em_put(out, cap, n, "}"))
        return 0;
    return 1;
}

int gv3_program_emit(const SemGraph *g, char *out, u32 cap) {
    u32 n = 0;
    int fn;
    if (!g || !out || cap < 8) return SEM_INVALID;
    out[0] = 0;
    if (!g->count || g->node[0].kind != SEM_FUNCTION) return SEM_UNKNOWN;
    fn = 0;
    while (fn >= 0 && (u32)fn < g->count && g->node[fn].kind == SEM_FUNCTION) {
        if (n && !em_put(out, cap, &n, " ")) return SEM_CAPACITY;
        if (!em_fn(g, fn, out, cap, &n)) return SEM_CAPACITY;
        fn = g->node[fn].c;
    }
    return SEM_OK;
}

static const char *sy_ty(u32 ty, u32 lang) {
    if (ty == SYN_TY_U32) return lang == SYN_LANG_C || lang == SYN_LANG_CPP ? "unsigned" : "u32";
    if (ty == SYN_TY_I64) return "long long";
    if (ty == SYN_TY_LONG) return "long";
    return "int";
}
static const char *sy_op(u32 op) {
    if (op == SEM_OP_ADD) return " + ";
    if (op == SEM_OP_SUB) return " - ";
    if (op == SEM_OP_MUL) return " * ";
    if (op == SEM_OP_DIV) return " / ";
    if (op == SEM_OP_MOD) return " % ";
    if (op == SEM_OP_EQ) return " == ";
    if (op == SEM_OP_NE) return " != ";
    if (op == SEM_OP_LT) return " < ";
    if (op == SEM_OP_LE) return " <= ";
    if (op == SEM_OP_GT) return " > ";
    if (op == SEM_OP_GE) return " >= ";
    if (op == SEM_OP_AND) return " && ";
    if (op == SEM_OP_OR) return " || ";
    return 0;
}
static int sy_ok(const SynProg *p, int id) {
    return p && id >= 0 && (u32)id < p->count;
}
static int sy_expr(const SynProg *p, int id, char *out, u32 cap, u32 *n, u32 depth);
static int sy_stmt(const SynProg *p, int id, char *out, u32 cap, u32 *n, u32 depth);

static int sy_expr(const SynProg *p, int id, char *out, u32 cap, u32 *n, u32 depth) {
    char num[24];
    const char *op;
    if (!sy_ok(p, id) || depth > 32) return 0;
    if (p->node[id].kind == SYN_NUM) {
        sem_i64(p->node[id].num, num, sizeof num);
        return em_put(out, cap, n, num);
    }
    if (p->node[id].kind == SYN_VAR) return em_put(out, cap, n, p->node[id].name);
    if (p->node[id].kind == SYN_UN) {
        if (p->node[id].op == SEM_OP_NOT) {
            if (!em_put(out, cap, n, "(!") || !sy_expr(p, p->node[id].a, out, cap, n, depth + 1)) return 0;
            return em_put(out, cap, n, ")");
        }
        if (p->node[id].op == SEM_OP_SUB) {
            if (!em_put(out, cap, n, "(-") || !sy_expr(p, p->node[id].a, out, cap, n, depth + 1)) return 0;
            return em_put(out, cap, n, ")");
        }
        return 0;
    }
    if (p->node[id].kind == SYN_BIN || p->node[id].kind == SYN_CMP || p->node[id].kind == SYN_LOGIC) {
        op = sy_op(p->node[id].op);
        if (!op) return 0;
        if (!em_put(out, cap, n, "(") || !sy_expr(p, p->node[id].a, out, cap, n, depth + 1) ||
            !em_put(out, cap, n, op) || !sy_expr(p, p->node[id].b, out, cap, n, depth + 1) ||
            !em_put(out, cap, n, ")"))
            return 0;
        return 1;
    }
    if (p->node[id].kind == SYN_CALL) {
        int arg = p->node[id].a, first = 1;
        if (!em_put(out, cap, n, p->node[id].name) || !em_put(out, cap, n, "(")) return 0;
        while (sy_ok(p, arg)) {
            if (!first && !em_put(out, cap, n, ", ")) return 0;
            if (!sy_expr(p, arg, out, cap, n, depth + 1)) return 0;
            first = 0;
            arg = p->node[arg].c;
        }
        return em_put(out, cap, n, ")");
    }
    return 0;
}
static int sy_stmt(const SynProg *p, int id, char *out, u32 cap, u32 *n, u32 depth) {
    int cur;
    if (!sy_ok(p, id) || depth > 32) return 0;
    if (p->node[id].kind == SYN_SEQ) {
        cur = p->node[id].a;
        while (sy_ok(p, cur)) {
            if (!sy_stmt(p, cur, out, cap, n, depth + 1)) return 0;
            cur = p->node[cur].c;
        }
        return 1;
    }
    if (p->node[id].kind == SYN_RET) {
        if (!em_put(out, cap, n, "return ") || !sy_expr(p, p->node[id].a, out, cap, n, 0) ||
            !em_put(out, cap, n, "; "))
            return 0;
        return 1;
    }
    if (p->node[id].kind == SYN_DECL) {
        if (!em_put(out, cap, n, sy_ty(p->node[id].ty, p->lang)) || !em_put(out, cap, n, " ") ||
            !em_put(out, cap, n, p->node[id].name))
            return 0;
        if (p->node[id].a >= 0) {
            if (!em_put(out, cap, n, " = ") || !sy_expr(p, p->node[id].a, out, cap, n, 0)) return 0;
        }
        return em_put(out, cap, n, "; ");
    }
    if (p->node[id].kind == SYN_ASSIGN) {
        if (!em_put(out, cap, n, p->node[id].name) || !em_put(out, cap, n, " = ") ||
            !sy_expr(p, p->node[id].a, out, cap, n, 0) || !em_put(out, cap, n, "; "))
            return 0;
        return 1;
    }
    if (p->node[id].kind == SYN_IF) {
        if (!em_put(out, cap, n, "if (") || !sy_expr(p, p->node[id].a, out, cap, n, 0) ||
            !em_put(out, cap, n, ") { ") || !sy_stmt(p, p->node[id].b, out, cap, n, depth + 1) ||
            !em_put(out, cap, n, "} "))
            return 0;
        if (p->node[id].num >= 0) {
            if (!em_put(out, cap, n, "else { ") ||
                !sy_stmt(p, (int)p->node[id].num, out, cap, n, depth + 1) ||
                !em_put(out, cap, n, "} "))
                return 0;
        }
        return 1;
    }
    if (p->node[id].kind == SYN_WHILE) {
        if (!em_put(out, cap, n, "while (") || !sy_expr(p, p->node[id].a, out, cap, n, 0) ||
            !em_put(out, cap, n, ") { ") || !sy_stmt(p, p->node[id].b, out, cap, n, depth + 1) ||
            !em_put(out, cap, n, "} "))
            return 0;
        return 1;
    }
    return 0;
}

static int sy_always_ret(const SynProg *p, int id, u32 depth);
static int sy_c_emit_to(const SynProg *p, char *out, u32 cap, u32 *n) {
    u32 i;
    if (!p->fname[0] || p->body < 0) return 0;
    if (p->lang == SYN_LANG_CPP && !em_put(out, cap, n, "extern \"C\" ")) return 0;
    if (!em_put(out, cap, n, sy_ty(p->rty, p->lang)) || !em_put(out, cap, n, " ") ||
        !em_put(out, cap, n, p->fname) || !em_put(out, cap, n, "("))
        return 0;
    if (!p->nparam && !em_put(out, cap, n, "void")) return 0;
    for (i = 0; i < p->nparam; i++) {
        if (i && !em_put(out, cap, n, ", ")) return 0;
        if (!em_put(out, cap, n, sy_ty(p->ptype[i], p->lang)) || !em_put(out, cap, n, " ") ||
            !em_put(out, cap, n, p->pname[i]))
            return 0;
    }
    if (!em_put(out, cap, n, ") { ") || !sy_stmt(p, p->body, out, cap, n, 0))
        return 0;
    if (!sy_always_ret(p, p->body, 0) && !em_put(out, cap, n, " return 0;")) return 0;
    if (!em_put(out, cap, n, "}\r\n")) return 0;
    return 1;
}

static int sy_masm_load(const SynProg *p, int id, char *out, u32 cap, u32 *n, u32 depth);
static int sy_masm_stmt(const SynProg *p, int id, char *out, u32 cap, u32 *n, u32 *lab, u32 depth);

static int sy_masm_num(char *out, u32 cap, u32 *n, i64 v) {
    char b[24];
    sem_i64(v, b, sizeof b);
    return em_put(out, cap, n, b);
}
static int sy_find_param(const SynProg *p, const char *name) {
    u32 i;
    for (i = 0; i < p->nparam; i++) if (sem_eq(p->pname[i], name)) return (int)i;
    return -1;
}
static int sy_masm_binop(const SynProg *p, int id, char *out, u32 cap, u32 *n, u32 depth) {
    u32 op = p->node[id].op;
    if (!sy_masm_load(p, p->node[id].b, out, cap, n, depth + 1) || !em_put(out, cap, n, "    push rax\r\n"))
        return 0;
    if (!sy_masm_load(p, p->node[id].a, out, cap, n, depth + 1) || !em_put(out, cap, n, "    pop rcx\r\n"))
        return 0;
    if (op == SEM_OP_ADD) return em_put(out, cap, n, "    add rax, rcx\r\n");
    if (op == SEM_OP_SUB) return em_put(out, cap, n, "    sub rax, rcx\r\n");
    if (op == SEM_OP_MUL) return em_put(out, cap, n, "    imul rax, rcx\r\n");
    if (op == SEM_OP_DIV || op == SEM_OP_MOD) {
        if (!em_put(out, cap, n, "    cqo\r\n    idiv rcx\r\n")) return 0;
        if (op == SEM_OP_MOD) return em_put(out, cap, n, "    mov rax, rdx\r\n");
        return 1;
    }
    if (op == SEM_OP_EQ || op == SEM_OP_NE || op == SEM_OP_LT || op == SEM_OP_LE ||
        op == SEM_OP_GT || op == SEM_OP_GE) {
        if (!em_put(out, cap, n, "    cmp rax, rcx\r\n    mov rax, 0\r\n")) return 0;
        if (op == SEM_OP_EQ) return em_put(out, cap, n, "    sete al\r\n");
        if (op == SEM_OP_NE) return em_put(out, cap, n, "    setne al\r\n");
        if (op == SEM_OP_LT) return em_put(out, cap, n, "    setl al\r\n");
        if (op == SEM_OP_LE) return em_put(out, cap, n, "    setle al\r\n");
        if (op == SEM_OP_GT) return em_put(out, cap, n, "    setg al\r\n");
        return em_put(out, cap, n, "    setge al\r\n");
    }
    if (op == SEM_OP_AND || op == SEM_OP_OR) {
        if (!em_put(out, cap, n, "    test rax, rax\r\n    mov rax, 0\r\n    setne al\r\n    push rax\r\n") ||
            !em_put(out, cap, n, "    mov rax, rcx\r\n    test rax, rax\r\n    mov rax, 0\r\n    setne al\r\n    pop rcx\r\n"))
            return 0;
        return em_put(out, cap, n, op == SEM_OP_AND ? "    and rax, rcx\r\n" : "    or rax, rcx\r\n");
    }
    return 0;
}
static int sy_masm_load(const SynProg *p, int id, char *out, u32 cap, u32 *n, u32 depth) {
    int slot;
    if (!sy_ok(p, id) || depth > 24) return 0;
    if (p->node[id].kind == SYN_NUM) {
        if (!em_put(out, cap, n, "    mov rax, ")) return 0;
        if (!sy_masm_num(out, cap, n, p->node[id].num) || !em_put(out, cap, n, "\r\n")) return 0;
        return 1;
    }
    if (p->node[id].kind == SYN_VAR) {
        slot = sy_find_param(p, p->node[id].name);
        if (slot >= 0) {
            char off[8];
            /* rbp frame: saved rbp at [rbp], params spilled at [rbp-4], [rbp-8], ... */
            if (!em_put(out, cap, n, "    movsxd rax, DWORD PTR [rbp-")) return 0;
            sem_i64((i64)((slot + 1) * 4), off, sizeof off);
            if (!em_put(out, cap, n, off) || !em_put(out, cap, n, "]\r\n")) return 0;
            return 1;
        }
        /* locals live in r10-saved stack slots named locN stored after params via rbx frame; use named .data-less stack */
        return 0;
    }
    if (p->node[id].kind == SYN_UN) {
        if (!sy_masm_load(p, p->node[id].a, out, cap, n, depth + 1)) return 0;
        if (p->node[id].op == SEM_OP_SUB) return em_put(out, cap, n, "    neg rax\r\n");
        if (p->node[id].op == SEM_OP_NOT) {
            return em_put(out, cap, n, "    test rax, rax\r\n    mov rax, 0\r\n    sete al\r\n");
        }
        return 0;
    }
    if (p->node[id].kind == SYN_BIN || p->node[id].kind == SYN_CMP || p->node[id].kind == SYN_LOGIC)
        return sy_masm_binop(p, id, out, cap, n, depth);
    return 0;
}

/* MASM path supports straight-line IR plus if/return. Locals/loops abstain at emit. */
static int sy_masm_has_var_local(const SynProg *p, int id, u32 depth) {
    int slot, cur;
    if (!sy_ok(p, id) || depth > 32) return 1;
    if (p->node[id].kind == SYN_VAR) {
        slot = sy_find_param(p, p->node[id].name);
        return slot < 0;
    }
    if (p->node[id].kind == SYN_NUM) return 0;
    if (p->node[id].kind == SYN_UN) return sy_masm_has_var_local(p, p->node[id].a, depth + 1);
    if (p->node[id].kind == SYN_BIN || p->node[id].kind == SYN_CMP || p->node[id].kind == SYN_LOGIC)
        return sy_masm_has_var_local(p, p->node[id].a, depth + 1) ||
               sy_masm_has_var_local(p, p->node[id].b, depth + 1);
    if (p->node[id].kind == SYN_SEQ) {
        cur = p->node[id].a;
        while (sy_ok(p, cur)) {
            if (sy_masm_has_var_local(p, cur, depth + 1)) return 1;
            cur = p->node[cur].c;
        }
        return 0;
    }
    if (p->node[id].kind == SYN_RET) return sy_masm_has_var_local(p, p->node[id].a, depth + 1);
    if (p->node[id].kind == SYN_IF)
        return sy_masm_has_var_local(p, p->node[id].a, depth + 1) ||
               sy_masm_has_var_local(p, p->node[id].b, depth + 1) ||
               (p->node[id].num >= 0 && sy_masm_has_var_local(p, (int)p->node[id].num, depth + 1));
    return 1;
}
static int sy_masm_stmt(const SynProg *p, int id, char *out, u32 cap, u32 *n, u32 *lab, u32 depth) {
    int cur;
    u32 lelse, lend;
    char lb[32];
    if (!sy_ok(p, id) || depth > 24) return 0;
    if (p->node[id].kind == SYN_SEQ) {
        cur = p->node[id].a;
        while (sy_ok(p, cur)) {
            if (!sy_masm_stmt(p, cur, out, cap, n, lab, depth + 1)) return 0;
            cur = p->node[cur].c;
        }
        return 1;
    }
    if (p->node[id].kind == SYN_RET) {
        if (!sy_masm_load(p, p->node[id].a, out, cap, n, 0)) return 0;
        return em_put(out, cap, n, "    mov rsp, rbp\r\n    pop rbp\r\n    ret\r\n");
    }
    if (p->node[id].kind == SYN_IF) {
        lelse = (*lab)++;
        lend = (*lab)++;
        if (!sy_masm_load(p, p->node[id].a, out, cap, n, 0) || !em_put(out, cap, n, "    test rax, rax\r\n    jz L"))
            return 0;
        sem_i64((i64)lelse, lb, sizeof lb);
        if (!em_put(out, cap, n, lb) || !em_put(out, cap, n, "\r\n")) return 0;
        if (!sy_masm_stmt(p, p->node[id].b, out, cap, n, lab, depth + 1)) return 0;
        if (!em_put(out, cap, n, "    jmp L")) return 0;
        sem_i64((i64)lend, lb, sizeof lb);
        if (!em_put(out, cap, n, lb) || !em_put(out, cap, n, "\r\nL")) return 0;
        sem_i64((i64)lelse, lb, sizeof lb);
        if (!em_put(out, cap, n, lb) || !em_put(out, cap, n, ":\r\n")) return 0;
        if (p->node[id].num >= 0 && !sy_masm_stmt(p, (int)p->node[id].num, out, cap, n, lab, depth + 1))
            return 0;
        if (!em_put(out, cap, n, "L")) return 0;
        sem_i64((i64)lend, lb, sizeof lb);
        if (!em_put(out, cap, n, lb) || !em_put(out, cap, n, ":\r\n")) return 0;
        return 1;
    }
    return 0;
}
static int sy_always_ret(const SynProg *p, int id, u32 depth) {
    int cur, last = -1;
    if (!sy_ok(p, id) || depth > 24) return 0;
    if (p->node[id].kind == SYN_RET) return 1;
    if (p->node[id].kind == SYN_SEQ) {
        cur = p->node[id].a;
        while (sy_ok(p, cur)) {
            last = cur;
            cur = p->node[cur].c;
        }
        return last >= 0 && sy_always_ret(p, last, depth + 1);
    }
    if (p->node[id].kind == SYN_IF) {
        if (p->node[id].num < 0) return 0;
        return sy_always_ret(p, p->node[id].b, depth + 1) &&
               sy_always_ret(p, (int)p->node[id].num, depth + 1);
    }
    return 0;
}

static int sy_masm_fn(const SynProg *p, char *out, u32 cap, u32 *n, u32 *lab) {
    if (!p->fname[0] || p->body < 0) return 0;
    if (p->nparam > 4) return 0;
    if (p->rty == SYN_TY_I64) return 0;
    if (sy_masm_has_var_local(p, p->body, 0)) return 0;
    if (!em_put(out, cap, n, p->fname) || !em_put(out, cap, n, " PROC\r\n") ||
        !em_put(out, cap, n, "    push rbp\r\n    mov rbp, rsp\r\n    sub rsp, 32\r\n"))
        return 0;
    if (p->nparam > 0 && !em_put(out, cap, n, "    mov DWORD PTR [rbp-4], ecx\r\n")) return 0;
    if (p->nparam > 1 && !em_put(out, cap, n, "    mov DWORD PTR [rbp-8], edx\r\n")) return 0;
    if (p->nparam > 2 && !em_put(out, cap, n, "    mov DWORD PTR [rbp-12], r8d\r\n")) return 0;
    if (p->nparam > 3 && !em_put(out, cap, n, "    mov DWORD PTR [rbp-16], r9d\r\n")) return 0;
    if (!sy_masm_stmt(p, p->body, out, cap, n, lab, 0)) return 0;
    if (!sy_always_ret(p, p->body, 0)) {
        if (!em_put(out, cap, n, "    xor eax, eax\r\n    mov rsp, rbp\r\n    pop rbp\r\n    ret\r\n")) return 0;
    }
    if (!em_put(out, cap, n, p->fname) || !em_put(out, cap, n, " ENDP\r\n")) return 0;
    return 1;
}
static int sy_masm_emit_many(const SynProg *p, u32 nfn, char *out, u32 cap) {
    u32 n = 0, lab = 0, i;
    if (!nfn || nfn > SYN_FN_MAX) return 0;
    out[0] = 0;
    if (!em_put(out, cap, &n, "; generated from specification IR\r\noption casemap:none\r\n.code\r\n"))
        return 0;
    for (i = 0; i < nfn; i++) {
        if (p[i].lang != SYN_LANG_MASM) return 0;
        if (!sy_masm_fn(&p[i], out, cap, &n, &lab)) return 0;
    }
    return em_put(out, cap, &n, "END\r\n");
}

int gv3_synth_emit_many(const SynProg *p, u32 nfn, char *out, u32 cap) {
    u32 n = 0, i;
    if (!p || !out || cap < 16 || !nfn || nfn > SYN_FN_MAX) return SEM_INVALID;
    out[0] = 0;
    if (p[0].lang == SYN_LANG_MASM) {
        if (!sy_masm_emit_many(p, nfn, out, cap)) { out[0] = 0; return SEM_CAPACITY; }
        return SEM_OK;
    }
    if (p[0].lang != SYN_LANG_C && p[0].lang != SYN_LANG_CPP) return SEM_INVALID;
    for (i = 0; i < nfn; i++) {
        if (p[i].lang != p[0].lang || !p[i].fname[0] || p[i].body < 0) { out[0] = 0; return SEM_INVALID; }
        if (!sy_c_emit_to(&p[i], out, cap, &n)) { out[0] = 0; return SEM_CAPACITY; }
    }
    return SEM_OK;
}

int gv3_synth_emit(const SynProg *p, char *out, u32 cap) {
    if (!p || !out || cap < 16 || !p->fname[0] || p->body < 0) return SEM_INVALID;
    return gv3_synth_emit_many(p, 1, out, cap);
}

#define SYN_EVAL_BIND 16
#define SYN_EVAL_LOOP 4096

typedef struct {
    char name[SYN_EVAL_BIND][SEM_WORD];
    i64 val[SYN_EVAL_BIND];
    u32 n;
} SyEnv;

static int sy_mul_ok(i64 a, i64 b, i64 *out) {
    if (!a || !b) { *out = 0; return 1; }
    if (a > 0) {
        if (b > 0 && a > 9223372036854775807LL / b) return 0;
        if (b < 0 && b < (-9223372036854775807LL - 1) / a) return 0;
    } else {
        if (b > 0 && a < (-9223372036854775807LL - 1) / b) return 0;
        if (b < 0 && a < 9223372036854775807LL / b) return 0;
    }
    *out = a * b; return 1;
}
static int sy_binop(u32 op, i64 l, i64 r, i64 *out) {
    i64 p;
    if (op == SEM_OP_ADD) {
        if (r > 0 && l > 9223372036854775807LL - r) return 0;
        if (r < 0 && l < (-9223372036854775807LL - 1) - r) return 0;
        *out = l + r; return 1;
    }
    if (op == SEM_OP_SUB) {
        if (r < 0 && l > 9223372036854775807LL + r) return 0;
        if (r > 0 && l < (-9223372036854775807LL - 1) + r) return 0;
        *out = l - r; return 1;
    }
    if (op == SEM_OP_MUL) { if (!sy_mul_ok(l, r, &p)) return 0; *out = p; return 1; }
    if (op == SEM_OP_DIV) {
        if (!r) return 0;
        if (l == (-9223372036854775807LL - 1) && r == -1) return 0;
        *out = l / r; return 1;
    }
    if (op == SEM_OP_MOD) {
        if (!r) return 0;
        if (l == (-9223372036854775807LL - 1) && r == -1) return 0;
        *out = l % r; return 1;
    }
    if (op == SEM_OP_EQ) { *out = l == r; return 1; }
    if (op == SEM_OP_NE) { *out = l != r; return 1; }
    if (op == SEM_OP_LT) { *out = l < r; return 1; }
    if (op == SEM_OP_LE) { *out = l <= r; return 1; }
    if (op == SEM_OP_GT) { *out = l > r; return 1; }
    if (op == SEM_OP_GE) { *out = l >= r; return 1; }
    return 0;
}
static int sy_find(SyEnv *e, const char *name) {
    u32 i;
    for (i = 0; i < e->n; i++) if (sem_eq(e->name[i], name)) return (int)i;
    return -1;
}
static int sy_bind(SyEnv *e, const char *name, i64 v) {
    int id = sy_find(e, name);
    if (id >= 0) { e->val[id] = v; return 1; }
    if (e->n >= SYN_EVAL_BIND) return 0;
    sem_copy(e->name[e->n], SEM_WORD, name);
    e->val[e->n++] = v;
    return 1;
}
static i64 sy_cast(i64 v, u32 ty) {
    if (ty == SYN_TY_U32) return (i64)(u32)v;
    if (ty == SYN_TY_INT || ty == SYN_TY_LONG) return (i64)(int)v;
    return v;
}
static int sy_eval_expr(const SynProg *p, int id, SyEnv *e, i64 *out, u32 depth);
static int sy_eval_stmt(const SynProg *p, int id, SyEnv *e, i64 *ret, int *returned, u32 depth);

static int sy_eval_expr(const SynProg *p, int id, SyEnv *e, i64 *out, u32 depth) {
    i64 l, r;
    int slot;
    if (!sy_ok(p, id) || depth > 32) return 0;
    if (p->node[id].kind == SYN_NUM) { *out = p->node[id].num; return 1; }
    if (p->node[id].kind == SYN_VAR) {
        slot = sy_find(e, p->node[id].name);
        if (slot < 0) return 0;
        *out = e->val[slot];
        return 1;
    }
    if (p->node[id].kind == SYN_UN) {
        if (!sy_eval_expr(p, p->node[id].a, e, &l, depth + 1)) return 0;
        if (p->node[id].op == SEM_OP_NOT) { *out = l ? 0 : 1; return 1; }
        if (p->node[id].op == SEM_OP_SUB) {
            if (l == (-9223372036854775807LL - 1)) return 0;
            *out = -l; return 1;
        }
        return 0;
    }
    if (p->node[id].kind == SYN_BIN || p->node[id].kind == SYN_CMP) {
        if (!sy_eval_expr(p, p->node[id].a, e, &l, depth + 1)) return 0;
        if (!sy_eval_expr(p, p->node[id].b, e, &r, depth + 1)) return 0;
        return sy_binop(p->node[id].op, l, r, out);
    }
    if (p->node[id].kind == SYN_LOGIC) {
        if (!sy_eval_expr(p, p->node[id].a, e, &l, depth + 1)) return 0;
        if (p->node[id].op == SEM_OP_AND) {
            if (!l) { *out = 0; return 1; }
            if (!sy_eval_expr(p, p->node[id].b, e, &r, depth + 1)) return 0;
            *out = r ? 1 : 0; return 1;
        }
        if (p->node[id].op == SEM_OP_OR) {
            if (l) { *out = 1; return 1; }
            if (!sy_eval_expr(p, p->node[id].b, e, &r, depth + 1)) return 0;
            *out = r ? 1 : 0; return 1;
        }
        return 0;
    }
    return 0;
}
static int sy_eval_stmt(const SynProg *p, int id, SyEnv *e, i64 *ret, int *returned, u32 depth) {
    i64 v = 0, cond = 0;
    int cur;
    u32 steps;
    if (!sy_ok(p, id) || depth > 32) return 0;
    if (*returned) return 1;
    if (p->node[id].kind == SYN_SEQ) {
        cur = p->node[id].a;
        while (sy_ok(p, cur) && !*returned) {
            if (!sy_eval_stmt(p, cur, e, ret, returned, depth + 1)) return 0;
            cur = p->node[cur].c;
        }
        return 1;
    }
    if (p->node[id].kind == SYN_RET) {
        if (!sy_eval_expr(p, p->node[id].a, e, &v, 0)) return 0;
        *ret = v; *returned = 1; return 1;
    }
    if (p->node[id].kind == SYN_DECL) {
        v = 0;
        if (p->node[id].a >= 0 && !sy_eval_expr(p, p->node[id].a, e, &v, 0)) return 0;
        return sy_bind(e, p->node[id].name, sy_cast(v, p->node[id].ty));
    }
    if (p->node[id].kind == SYN_ASSIGN) {
        if (sy_find(e, p->node[id].name) < 0) return 0;
        if (!sy_eval_expr(p, p->node[id].a, e, &v, 0)) return 0;
        return sy_bind(e, p->node[id].name, v);
    }
    if (p->node[id].kind == SYN_IF) {
        if (!sy_eval_expr(p, p->node[id].a, e, &cond, 0)) return 0;
        if (cond) return sy_eval_stmt(p, p->node[id].b, e, ret, returned, depth + 1);
        if (p->node[id].num >= 0) return sy_eval_stmt(p, (int)p->node[id].num, e, ret, returned, depth + 1);
        return 1;
    }
    if (p->node[id].kind == SYN_WHILE) {
        steps = 0;
        for (;;) {
            if (!sy_eval_expr(p, p->node[id].a, e, &cond, 0)) return 0;
            if (!cond) return 1;
            if (steps >= SYN_EVAL_LOOP) return 0;
            if (!sy_eval_stmt(p, p->node[id].b, e, ret, returned, depth + 1)) return 0;
            if (*returned) return 1;
            steps++;
        }
    }
    return 0;
}

int gv3_synth_eval(const SynProg *p, const i64 *args, u32 nargs, i64 *out) {
    SyEnv e;
    i64 ret = 0;
    int returned = 0;
    u32 i;
    if (!p || !out || nargs != p->nparam) return SEM_INVALID;
    if (nargs && !args) return SEM_INVALID;
    gv_zero(&e, sizeof e);
    for (i = 0; i < p->nparam; i++) {
        if (!sy_bind(&e, p->pname[i], sy_cast(args[i], p->ptype[i]))) return SEM_CAPACITY;
    }
    if (!sy_eval_stmt(p, p->body, &e, &ret, &returned, 0) || !returned) return SEM_UNKNOWN;
    *out = sy_cast(ret, p->rty);
    return SEM_OK;
}
