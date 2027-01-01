/* Bounded x64 MASM integer frontend. Lifts a real subset to SynProg.
   Emission reuses gv3_emit_lang. Kernel32 only, no CRT. */
#include "gv3_lang_masm.h"

#define LM_TOK_MAX 2048
#define LM_INS_MAX 256
#define LM_DEPTH 24
#define LM_NAME SEM_WORD
#define LM_NREG 16
#define LM_STACK 16
#define LM_LOC_MAX SYN_LOCAL_MAX

enum {
    TK_EOF = 0, TK_ID, TK_NUM, TK_COMMA, TK_COLON, TK_LB, TK_RB,
    TK_PLUS, TK_MINUS, TK_STAR, TK_DOT, TK_NL, TK_BAD
};

enum {
    OPN_NONE = 0, OPN_REG, OPN_IMM, OPN_MEM, OPN_LAB
};

enum {
    IN_NOP = 0, IN_MOV, IN_MOVSXD, IN_LEA, IN_ADD, IN_SUB, IN_IMUL,
    IN_INC, IN_DEC, IN_NEG, IN_XOR, IN_IDIV, IN_CQO, IN_CDQ,
    IN_CMP, IN_TEST, IN_PUSH, IN_POP, IN_JMP, IN_JCC, IN_SETCC,
    IN_RET, IN_CALL, IN_SUBRSP, IN_ADDRSP, IN_LEAVE
};

enum {
    CC_E = 1, CC_NE, CC_L, CC_LE, CC_G, CC_GE, CC_Z, CC_NZ
};

enum {
    RG_RAX = 0, RG_RCX, RG_RDX, RG_RBX, RG_RSP, RG_RBP, RG_RSI, RG_RDI,
    RG_R8, RG_R9, RG_R10, RG_R11, RG_R12, RG_R13, RG_R14, RG_R15, RG_NONE = 255
};

typedef struct {
    u32 kind;
    i64 num;
    char text[LM_NAME];
} LmTok;

typedef struct {
    u32 kind, width;
    i64 imm;
    char lab[LM_NAME];
} LmOpnd;

typedef struct {
    u32 op, cc, width;
    LmOpnd a, b;
    char lab[LM_NAME];
    u32 line;
} LmIns;

typedef struct {
    int v[LM_NREG];
    int fl_a, fl_b;
    u32 fl_ok, fl_test;
    int stk[LM_STACK];
    u32 sp;
    int loc_v[LM_LOC_MAX];
} LmSt;

typedef struct {
    SynProg *p;
    LmIns *ins;
    u32 nins;
    u32 nparam, nloc, bits, ty;
    i64 loc_disp[LM_LOC_MAX];
    char loc_name[LM_LOC_MAX][LM_NAME];
    int err;
    u32 tmpn;
    u32 framed;
} LmFn;

static LmTok s_tok[LM_TOK_MAX];
static u32 s_ntok;
static LmIns s_ins[LM_INS_MAX];
static u32 s_nins_tmp;
static const char *s_src;
static u32 s_si;
static int s_err;

static void lm_zero(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}
static u32 lm_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}
static void lm_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (s)
        while (s[i] && i + 1 < cap) {
            d[i] = s[i];
            i++;
        }
    d[i] = 0;
}
static char lm_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}
static int lm_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}
static int lm_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && lm_low(*a) == lm_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}
static int lm_id0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '@' || c == '?';
}
static int lm_id(char c)
{
    return lm_id0(c) || (c >= '0' && c <= '9');
}
static int lm_digit(char c) { return c >= '0' && c <= '9'; }
static int lm_hex(char c)
{
    return lm_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static int lm_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v';
}

static int lm_node(SynProg *p, u32 kind, u32 op, i64 num, int a, int b, const char *name, u32 ty)
{
    SynNode *n;
    if (!p || p->count >= SYN_NODE_MAX)
        return -1;
    n = &p->node[p->count];
    lm_zero(n, sizeof *n);
    n->kind = kind;
    n->op = op;
    n->num = num;
    n->a = a;
    n->b = b;
    n->c = -1;
    n->ty = ty;
    if (name)
        lm_copy(n->name, SEM_WORD, name);
    return (int)p->count++;
}
static int lm_num(SynProg *p, i64 v, u32 ty)
{
    return lm_node(p, SYN_NUM, SEM_OP_NONE, v, -1, -1, 0, ty);
}
static int lm_var(SynProg *p, const char *name, u32 ty)
{
    return lm_node(p, SYN_VAR, SEM_OP_NONE, 0, -1, -1, name, ty);
}
static int lm_bin(SynProg *p, u32 kind, u32 op, int a, int b, u32 ty)
{
    return lm_node(p, kind, op, 0, a, b, 0, ty);
}
static int lm_un(SynProg *p, u32 op, int a, u32 ty)
{
    return lm_node(p, SYN_UN, op, 0, a, -1, 0, ty);
}

static void lm_skip_line_comment(void)
{
    while (s_src[s_si] && s_src[s_si] != '\n')
        s_si++;
}

static int lm_add_tok(u32 kind, i64 num, const char *text)
{
    if (s_ntok >= LM_TOK_MAX) {
        s_err = SEM_CAPACITY;
        return 0;
    }
    s_tok[s_ntok].kind = kind;
    s_tok[s_ntok].num = num;
    s_tok[s_ntok].text[0] = 0;
    if (text)
        lm_copy(s_tok[s_ntok].text, LM_NAME, text);
    s_ntok++;
    return 1;
}

static int lm_parse_num(i64 *out)
{
    u64 v = 0;
    int neg = 0, any = 0, hex = 0;
    u32 i = s_si;
    if (s_src[i] == '-') {
        neg = 1;
        i++;
    }
    if (s_src[i] == '0' && (s_src[i + 1] == 'x' || s_src[i + 1] == 'X')) {
        hex = 1;
        i += 2;
        while (lm_hex(s_src[i])) {
            char c = s_src[i++];
            u32 d = lm_digit(c) ? (u32)(c - '0') : (u32)(lm_low(c) - 'a' + 10);
            v = (v << 4) + d;
            any = 1;
        }
    } else {
        u32 start = i;
        while (lm_hex(s_src[i]))
            i++;
        if (s_src[i] == 'h' || s_src[i] == 'H') {
            hex = 1;
            i = start;
            if (s_src[i] == '0') {
                /* keep */
            }
            while (lm_hex(s_src[i])) {
                char c = s_src[i++];
                u32 d = lm_digit(c) ? (u32)(c - '0') : (u32)(lm_low(c) - 'a' + 10);
                if (!lm_digit(c) && (c < 'A' || (c > 'F' && c < 'a') || c > 'f'))
                    return 0;
                v = (v << 4) + d;
                any = 1;
            }
            if (s_src[i] != 'h' && s_src[i] != 'H')
                return 0;
            i++;
        } else {
            i = start;
            while (lm_digit(s_src[i])) {
                v = v * 10 + (u64)(s_src[i] - '0');
                i++;
                any = 1;
            }
        }
    }
    if (!any)
        return 0;
    if (hex && (s_src[i] == 'h' || s_src[i] == 'H'))
        i++;
    s_si = i;
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}

static int lm_lex(const char *src)
{
    char buf[LM_NAME];
    u32 n;
    i64 v;
    s_src = src;
    s_si = 0;
    s_ntok = 0;
    s_err = 0;
    if (!src) {
        s_err = SEM_INVALID;
        return 0;
    }
    if (lm_len(src) >= GV3_LM_SRC_MAX) {
        s_err = SEM_CAPACITY;
        return 0;
    }
    while (s_src[s_si]) {
        while (lm_space(s_src[s_si]))
            s_si++;
        if (!s_src[s_si])
            break;
        if (s_src[s_si] == '\n') {
            s_si++;
            if (!lm_add_tok(TK_NL, 0, 0))
                return 0;
            continue;
        }
        if (s_src[s_si] == ';') {
            lm_skip_line_comment();
            continue;
        }
        if (s_src[s_si] == ',') {
            s_si++;
            if (!lm_add_tok(TK_COMMA, 0, 0))
                return 0;
            continue;
        }
        if (s_src[s_si] == ':') {
            s_si++;
            if (!lm_add_tok(TK_COLON, 0, 0))
                return 0;
            continue;
        }
        if (s_src[s_si] == '[') {
            s_si++;
            if (!lm_add_tok(TK_LB, 0, 0))
                return 0;
            continue;
        }
        if (s_src[s_si] == ']') {
            s_si++;
            if (!lm_add_tok(TK_RB, 0, 0))
                return 0;
            continue;
        }
        if (s_src[s_si] == '+') {
            s_si++;
            if (!lm_add_tok(TK_PLUS, 0, 0))
                return 0;
            continue;
        }
        if (s_src[s_si] == '*') {
            s_si++;
            if (!lm_add_tok(TK_STAR, 0, 0))
                return 0;
            continue;
        }
        if (s_src[s_si] == '.') {
            s_si++;
            if (!lm_add_tok(TK_DOT, 0, 0))
                return 0;
            continue;
        }
        if (s_src[s_si] == '-') {
            if (lm_digit(s_src[s_si + 1]) ||
                (s_src[s_si + 1] == '0' && (s_src[s_si + 2] == 'x' || s_src[s_si + 2] == 'X'))) {
                if (!lm_parse_num(&v) || !lm_add_tok(TK_NUM, v, 0)) {
                    s_err = SEM_INVALID;
                    return 0;
                }
                continue;
            }
            s_si++;
            if (!lm_add_tok(TK_MINUS, 0, 0))
                return 0;
            continue;
        }
        if (lm_digit(s_src[s_si]) ||
            (s_src[s_si] == '0' && (s_src[s_si + 1] == 'x' || s_src[s_si + 1] == 'X'))) {
            if (!lm_parse_num(&v) || !lm_add_tok(TK_NUM, v, 0)) {
                s_err = SEM_INVALID;
                return 0;
            }
            continue;
        }
        if (lm_id0(s_src[s_si]) || s_src[s_si] == '.') {
            n = 0;
            while (lm_id(s_src[s_si]) && n + 1 < LM_NAME)
                buf[n++] = s_src[s_si++];
            buf[n] = 0;
            if (lm_id(s_src[s_si])) {
                s_err = SEM_CAPACITY;
                return 0;
            }
            if (!lm_add_tok(TK_ID, 0, buf))
                return 0;
            continue;
        }
        s_err = SEM_UNKNOWN;
        return 0;
    }
    return lm_add_tok(TK_EOF, 0, 0);
}

static u32 lm_ti;
static LmTok *lm_cur(void)
{
    if (lm_ti >= s_ntok)
        return &s_tok[s_ntok ? s_ntok - 1 : 0];
    return &s_tok[lm_ti];
}
static void lm_eat_nl(void)
{
    while (lm_cur()->kind == TK_NL)
        lm_ti++;
}
static int lm_accept(u32 k)
{
    if (lm_cur()->kind == k) {
        lm_ti++;
        return 1;
    }
    return 0;
}

static u32 lm_reg_id(const char *s, u32 *width)
{
    static const char *const r64[] = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
    };
    static const char *const r32[] = {
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"
    };
    u32 i;
    for (i = 0; i < 16; i++) {
        if (lm_ieq(s, r64[i])) {
            if (width)
                *width = 64;
            return i;
        }
        if (lm_ieq(s, r32[i])) {
            if (width)
                *width = 32;
            return i;
        }
    }
    return RG_NONE;
}

static int lm_is_ptr_kw(const char *s)
{
    return lm_ieq(s, "ptr") || lm_ieq(s, "qword") || lm_ieq(s, "dword") ||
           lm_ieq(s, "word") || lm_ieq(s, "byte");
}

static u32 lm_cc_of(const char *s)
{
    if (lm_ieq(s, "je") || lm_ieq(s, "jz"))
        return CC_E;
    if (lm_ieq(s, "jne") || lm_ieq(s, "jnz"))
        return CC_NE;
    if (lm_ieq(s, "jl") || lm_ieq(s, "jnge"))
        return CC_L;
    if (lm_ieq(s, "jle") || lm_ieq(s, "jng"))
        return CC_LE;
    if (lm_ieq(s, "jg") || lm_ieq(s, "jnle"))
        return CC_G;
    if (lm_ieq(s, "jge") || lm_ieq(s, "jnl"))
        return CC_GE;
    return 0;
}
static u32 lm_setcc_of(const char *s)
{
    if (lm_ieq(s, "sete") || lm_ieq(s, "setz"))
        return CC_E;
    if (lm_ieq(s, "setne") || lm_ieq(s, "setnz"))
        return CC_NE;
    if (lm_ieq(s, "setl") || lm_ieq(s, "setnge"))
        return CC_L;
    if (lm_ieq(s, "setle") || lm_ieq(s, "setng"))
        return CC_LE;
    if (lm_ieq(s, "setg") || lm_ieq(s, "setnle"))
        return CC_G;
    if (lm_ieq(s, "setge") || lm_ieq(s, "setnl"))
        return CC_GE;
    return 0;
}

static int lm_unsupported_id(const char *s)
{
    static const char *const bad[] = {
        "syscall", "sysenter", "int", "into", "cpuid", "rdtsc", "rdtscp",
        "invoke", "macro", "endm", "procframe", "movaps", "movups", "movdqa",
        "movdqu", "addss", "addsd", "mulss", "mulsd", "xmm0", "ymm0",
        "zmm0", "st0", "fld", "fstp", "div", "mul", "shl", "shr", "sar",
        "sal", "rol", "ror", "and", "or", "not", "xchg", "cmpxchg",
        "lock", "rep", "repe", "repne", "movsb", "stosq", "scasq",
        "in", "out", "cli", "sti", "hlt", "ud2", "enter",
        "local", "uses", "vararg", "export", "proto",
        "jb", "jnae", "jc", "jbe", "jna", "ja", "jnbe", "jae", "jnb", "jnc",
        "setb", "seta", "setbe", "setae", "cmova", "cmovb",
        "offset", "dup", "short",
        0
    };
    u32 i;
    if (!s)
        return 1;
    if ((lm_low(s[0]) == 'x' || lm_low(s[0]) == 'y' || lm_low(s[0]) == 'z') &&
        lm_low(s[1]) == 'm' && lm_digit(s[2]))
        return 1;
    for (i = 0; bad[i]; i++)
        if (lm_ieq(s, bad[i]))
            return 1;
    return 0;
}

static int lm_parse_mem(LmOpnd *o)
{
    i64 disp = 0;
    int sign = 1;
    u32 w = 0, rid;
    lm_zero(o, sizeof *o);
    o->kind = OPN_MEM;
    o->width = 64;
    if (lm_cur()->kind == TK_ID &&
        (lm_ieq(lm_cur()->text, "qword") || lm_ieq(lm_cur()->text, "dword") ||
         lm_ieq(lm_cur()->text, "word") || lm_ieq(lm_cur()->text, "byte"))) {
        if (lm_ieq(lm_cur()->text, "dword"))
            o->width = 32;
        else if (lm_ieq(lm_cur()->text, "qword"))
            o->width = 64;
        else {
            s_err = SEM_UNKNOWN;
            return 0;
        }
        lm_ti++;
        if (lm_cur()->kind == TK_ID && lm_ieq(lm_cur()->text, "ptr"))
            lm_ti++;
    }
    if (!lm_accept(TK_LB)) {
        s_err = SEM_INVALID;
        return 0;
    }
    if (lm_cur()->kind != TK_ID) {
        s_err = SEM_INVALID;
        return 0;
    }
    rid = lm_reg_id(lm_cur()->text, &w);
    if (rid != RG_RBP) {
        s_err = SEM_UNKNOWN;
        return 0;
    }
    lm_ti++;
    if (lm_cur()->kind == TK_STAR) {
        s_err = SEM_UNKNOWN;
        return 0;
    }
    while (lm_cur()->kind == TK_PLUS || lm_cur()->kind == TK_MINUS || lm_cur()->kind == TK_NUM) {
        if (lm_cur()->kind == TK_PLUS) {
            sign = 1;
            lm_ti++;
            continue;
        }
        if (lm_cur()->kind == TK_MINUS) {
            sign = -1;
            lm_ti++;
            continue;
        }
        disp += (i64)sign * lm_cur()->num;
        sign = 1;
        lm_ti++;
    }
    if (!lm_accept(TK_RB)) {
        s_err = SEM_INVALID;
        return 0;
    }
    o->imm = disp;
    return 1;
}

static int lm_parse_opnd(LmOpnd *o, int allow_lab)
{
    u32 w = 0, rid;
    lm_zero(o, sizeof *o);
    if (lm_cur()->kind == TK_NUM) {
        o->kind = OPN_IMM;
        o->imm = lm_cur()->num;
        o->width = 64;
        lm_ti++;
        return 1;
    }
    if (lm_cur()->kind == TK_LB ||
        (lm_cur()->kind == TK_ID && lm_is_ptr_kw(lm_cur()->text)))
        return lm_parse_mem(o);
    if (lm_cur()->kind != TK_ID) {
        s_err = SEM_INVALID;
        return 0;
    }
    rid = lm_reg_id(lm_cur()->text, &w);
    if (rid != RG_NONE) {
        o->kind = OPN_REG;
        o->width = w;
        o->imm = (i64)rid;
        lm_ti++;
        return 1;
    }
    if (allow_lab) {
        o->kind = OPN_LAB;
        lm_copy(o->lab, LM_NAME, lm_cur()->text);
        lm_ti++;
        return 1;
    }
    s_err = SEM_UNKNOWN;
    return 0;
}

static int lm_need_nl_or_eof(void)
{
    if (lm_cur()->kind == TK_NL || lm_cur()->kind == TK_EOF)
        return 1;
    s_err = SEM_INVALID;
    return 0;
}

static int lm_add_ins(const LmIns *in)
{
    if (s_nins_tmp >= LM_INS_MAX) {
        s_err = SEM_CAPACITY;
        return 0;
    }
    s_ins[s_nins_tmp++] = *in;
    return 1;
}

static int lm_parse_instr_or_label(int *ended)
{
    LmIns in;
    char id[LM_NAME];
    u32 cc;
    lm_zero(&in, sizeof in);
    *ended = 0;
    lm_eat_nl();
    if (lm_cur()->kind == TK_EOF)
        return 0;
    if (lm_cur()->kind != TK_ID) {
        s_err = SEM_INVALID;
        return 0;
    }
    lm_copy(id, LM_NAME, lm_cur()->text);
    lm_ti++;
    if (lm_cur()->kind == TK_COLON) {
        lm_ti++;
        in.op = IN_NOP;
        lm_copy(in.lab, LM_NAME, id);
        in.line = lm_ti;
        return lm_add_ins(&in);
    }
    if (lm_ieq(id, "endp")) {
        *ended = 1;
        return 1;
    }
    if (lm_unsupported_id(id)) {
        s_err = SEM_UNKNOWN;
        return 0;
    }
    if (lm_ieq(id, "nop")) {
        in.op = IN_NOP;
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    if (lm_ieq(id, "ret") || lm_ieq(id, "retn")) {
        in.op = IN_RET;
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    if (lm_ieq(id, "leave")) {
        in.op = IN_LEAVE;
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    if (lm_ieq(id, "cqo")) {
        in.op = IN_CQO;
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    if (lm_ieq(id, "cdq")) {
        in.op = IN_CDQ;
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    if (lm_ieq(id, "jmp")) {
        in.op = IN_JMP;
        if (!lm_parse_opnd(&in.a, 1) || in.a.kind != OPN_LAB) {
            s_err = SEM_INVALID;
            return 0;
        }
        lm_copy(in.lab, LM_NAME, in.a.lab);
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    cc = lm_cc_of(id);
    if (cc) {
        in.op = IN_JCC;
        in.cc = cc;
        if (!lm_parse_opnd(&in.a, 1) || in.a.kind != OPN_LAB) {
            s_err = SEM_INVALID;
            return 0;
        }
        lm_copy(in.lab, LM_NAME, in.a.lab);
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    cc = lm_setcc_of(id);
    if (cc) {
        in.op = IN_SETCC;
        in.cc = cc;
        if (!lm_parse_opnd(&in.a, 0) || in.a.kind != OPN_REG) {
            s_err = SEM_INVALID;
            return 0;
        }
        in.width = in.a.width;
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    if (lm_ieq(id, "call")) {
        in.op = IN_CALL;
        if (!lm_parse_opnd(&in.a, 1) || in.a.kind != OPN_LAB) {
            s_err = SEM_UNKNOWN;
            return 0;
        }
        lm_copy(in.lab, LM_NAME, in.a.lab);
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    if (lm_ieq(id, "push") || lm_ieq(id, "pop") || lm_ieq(id, "idiv") ||
        lm_ieq(id, "inc") || lm_ieq(id, "dec") || lm_ieq(id, "neg")) {
        if (lm_ieq(id, "push"))
            in.op = IN_PUSH;
        else if (lm_ieq(id, "pop"))
            in.op = IN_POP;
        else if (lm_ieq(id, "idiv"))
            in.op = IN_IDIV;
        else if (lm_ieq(id, "inc"))
            in.op = IN_INC;
        else if (lm_ieq(id, "dec"))
            in.op = IN_DEC;
        else
            in.op = IN_NEG;
        if (!lm_parse_opnd(&in.a, 0))
            return 0;
        if (in.a.kind != OPN_REG && !(in.op == IN_IDIV && in.a.kind == OPN_IMM)) {
            if (in.op == IN_PUSH && in.a.kind == OPN_IMM) {
                /* allow */
            } else if (in.a.kind != OPN_REG) {
                s_err = SEM_UNKNOWN;
                return 0;
            }
        }
        in.width = in.a.width ? in.a.width : 64;
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    if (lm_ieq(id, "mov") || lm_ieq(id, "movsxd") || lm_ieq(id, "lea") ||
        lm_ieq(id, "add") || lm_ieq(id, "sub") || lm_ieq(id, "imul") ||
        lm_ieq(id, "xor") || lm_ieq(id, "cmp") || lm_ieq(id, "test")) {
        if (lm_ieq(id, "mov"))
            in.op = IN_MOV;
        else if (lm_ieq(id, "movsxd"))
            in.op = IN_MOVSXD;
        else if (lm_ieq(id, "lea"))
            in.op = IN_LEA;
        else if (lm_ieq(id, "add"))
            in.op = IN_ADD;
        else if (lm_ieq(id, "sub"))
            in.op = IN_SUB;
        else if (lm_ieq(id, "imul"))
            in.op = IN_IMUL;
        else if (lm_ieq(id, "xor"))
            in.op = IN_XOR;
        else if (lm_ieq(id, "cmp"))
            in.op = IN_CMP;
        else
            in.op = IN_TEST;
        if (!lm_parse_opnd(&in.a, 0) || !lm_accept(TK_COMMA) || !lm_parse_opnd(&in.b, 0)) {
            s_err = s_err ? s_err : SEM_INVALID;
            return 0;
        }
        in.width = in.a.width ? in.a.width : (in.b.width ? in.b.width : 64);
        if (in.op == IN_SUB && in.a.kind == OPN_REG && (u32)in.a.imm == RG_RSP && in.b.kind == OPN_IMM) {
            in.op = IN_SUBRSP;
            return lm_need_nl_or_eof() && lm_add_ins(&in);
        }
        if (in.op == IN_ADD && in.a.kind == OPN_REG && (u32)in.a.imm == RG_RSP && in.b.kind == OPN_IMM) {
            in.op = IN_ADDRSP;
            return lm_need_nl_or_eof() && lm_add_ins(&in);
        }
        return lm_need_nl_or_eof() && lm_add_ins(&in);
    }
    s_err = SEM_UNKNOWN;
    return 0;
}

static int lm_dir_skip_public(void)
{
    if (lm_cur()->kind == TK_ID && lm_ieq(lm_cur()->text, "public")) {
        lm_ti++;
        if (lm_cur()->kind != TK_ID) {
            s_err = SEM_INVALID;
            return 0;
        }
        lm_ti++;
        return 1;
    }
    return 0;
}

static int lm_skip_module_dir(void)
{
    lm_eat_nl();
    if (lm_cur()->kind == TK_DOT) {
        lm_ti++;
        if (lm_cur()->kind != TK_ID) {
            s_err = SEM_INVALID;
            return -1;
        }
        if (lm_ieq(lm_cur()->text, "code")) {
            lm_ti++;
            return 1;
        }
        s_err = SEM_UNKNOWN;
        return -1;
    }
    if (lm_cur()->kind == TK_ID && lm_ieq(lm_cur()->text, "option")) {
        lm_ti++;
        if (lm_cur()->kind != TK_ID || !lm_ieq(lm_cur()->text, "casemap")) {
            s_err = SEM_UNKNOWN;
            return -1;
        }
        lm_ti++;
        if (!lm_accept(TK_COLON) || lm_cur()->kind != TK_ID || !lm_ieq(lm_cur()->text, "none")) {
            s_err = SEM_UNKNOWN;
            return -1;
        }
        lm_ti++;
        return 1;
    }
    if (lm_dir_skip_public())
        return 1;
    if (lm_cur()->kind == TK_ID && lm_ieq(lm_cur()->text, "end")) {
        lm_ti++;
        return 2;
    }
    return 0;
}

static int lm_parse_one_proc(char *fname, u32 fcap)
{
    int ended = 0;
    s_nins_tmp = 0;
    lm_eat_nl();
    if (lm_cur()->kind != TK_ID) {
        s_err = SEM_INVALID;
        return 0;
    }
    lm_copy(fname, fcap, lm_cur()->text);
    lm_ti++;
    if (lm_cur()->kind != TK_ID || !lm_ieq(lm_cur()->text, "proc")) {
        s_err = SEM_INVALID;
        return 0;
    }
    lm_ti++;
    if (lm_cur()->kind == TK_ID) {
        s_err = SEM_UNKNOWN;
        return 0;
    }
    while (lm_parse_instr_or_label(&ended)) {
        if (ended)
            break;
    }
    if (s_err)
        return 0;
    if (!ended) {
        s_err = SEM_INVALID;
        return 0;
    }
    /* optional matching name before already-consumed endp: we consumed endp as id.
       The parser saw "endp" as instruction id and set ended. There may be
       "name ENDP" form: we would have seen name then ENDP. Handle both. */
    return s_nins_tmp > 0;
}

/* The "name ENDP" form: after body, token is name then ENDP. Current
   lm_parse_instr_or_label treats a lone "endp" as end. If source is
   "foo ENDP", id=foo, next is ENDP not colon, then unsupported. Fix: */
static int lm_parse_one_proc_fixed(char *fname, u32 fcap)
{
    int ended = 0;
    s_nins_tmp = 0;
    lm_eat_nl();
    if (lm_cur()->kind != TK_ID) {
        s_err = SEM_INVALID;
        return 0;
    }
    lm_copy(fname, fcap, lm_cur()->text);
    lm_ti++;
    if (lm_cur()->kind != TK_ID || !lm_ieq(lm_cur()->text, "proc")) {
        s_err = SEM_INVALID;
        return 0;
    }
    lm_ti++;
    if (lm_cur()->kind == TK_ID && !lm_ieq(lm_cur()->text, "endp")) {
        s_err = SEM_UNKNOWN;
        return 0;
    }
    for (;;) {
        char id[LM_NAME];
        u32 save;
        lm_eat_nl();
        if (lm_cur()->kind == TK_EOF) {
            s_err = SEM_INVALID;
            return 0;
        }
        if (lm_cur()->kind != TK_ID) {
            s_err = SEM_INVALID;
            return 0;
        }
        save = lm_ti;
        lm_copy(id, LM_NAME, lm_cur()->text);
        lm_ti++;
        if (lm_ieq(id, "endp")) {
            ended = 1;
            break;
        }
        if (lm_cur()->kind == TK_ID && lm_ieq(lm_cur()->text, "endp")) {
            lm_ti++;
            ended = 1;
            break;
        }
        lm_ti = save;
        if (!lm_parse_instr_or_label(&ended))
            return 0;
        if (ended)
            break;
    }
    if (!ended || s_nins_tmp == 0) {
        s_err = s_err ? s_err : SEM_INVALID;
        return 0;
    }
    return 1;
}

static int lm_find_lab(LmIns *ins, u32 n, const char *lab)
{
    u32 i;
    for (i = 0; i < n; i++)
        if (ins[i].lab[0] && lm_ieq(ins[i].lab, lab) && ins[i].op == IN_NOP)
            return (int)i;
    /* labels stored on the labeled instruction itself if we attached them.
       Our parser emits a separate NOP with lab set. */
    for (i = 0; i < n; i++)
        if (ins[i].lab[0] && lm_ieq(ins[i].lab, lab))
            return (int)i;
    return -1;
}

static int lm_reg_read_before_write(LmIns *ins, u32 n, u32 rg)
{
    u32 i;
    for (i = 0; i < n; i++) {
        LmIns *x = &ins[i];
        int dest_reg = 0;
        u32 d = RG_NONE;
        if (x->op == IN_NOP || x->op == IN_JMP || x->op == IN_JCC || x->op == IN_RET ||
            x->op == IN_LEAVE || x->op == IN_SUBRSP || x->op == IN_ADDRSP ||
            x->op == IN_CQO || x->op == IN_CDQ)
            continue;
        if (x->a.kind == OPN_REG)
            d = (u32)x->a.imm;
        if (x->op == IN_MOV || x->op == IN_MOVSXD || x->op == IN_LEA || x->op == IN_POP ||
            x->op == IN_SETCC || x->op == IN_XOR || x->op == IN_ADD || x->op == IN_SUB ||
            x->op == IN_IMUL || x->op == IN_INC || x->op == IN_DEC || x->op == IN_NEG)
            dest_reg = x->a.kind == OPN_REG;
        if (x->op == IN_CMP || x->op == IN_TEST || x->op == IN_PUSH || x->op == IN_IDIV ||
            x->op == IN_CALL)
            dest_reg = 0;
        if (x->b.kind == OPN_REG && (u32)x->b.imm == rg)
            return 1;
        if (x->a.kind == OPN_REG && (u32)x->a.imm == rg && !dest_reg)
            return 1;
        if (x->op == IN_IDIV && rg == RG_RAX)
            return 1;
        if (x->op == IN_CALL && (rg == RG_RCX || rg == RG_RDX || rg == RG_R8 || rg == RG_R9))
            return 1;
        if (dest_reg && d == rg)
            return 0;
        if (x->op == IN_XOR && x->a.kind == OPN_REG && x->b.kind == OPN_REG &&
            (u32)x->a.imm == rg && (u32)x->b.imm == rg)
            return 0;
    }
    return 0;
}

static int lm_uses_width64(LmIns *ins, u32 n)
{
    u32 i;
    for (i = 0; i < n; i++) {
        if (ins[i].a.kind == OPN_REG && ins[i].a.width == 64)
            return 1;
        if (ins[i].b.kind == OPN_REG && ins[i].b.width == 64)
            return 1;
        if (ins[i].a.kind == OPN_MEM && ins[i].a.width == 64)
            return 1;
        if (ins[i].op == IN_CQO || ins[i].op == IN_MOVSXD)
            return 1;
    }
    return 0;
}

static int lm_add_loc(LmFn *f, i64 disp)
{
    u32 i;
    char name[LM_NAME];
    u32 n = 0, v;
    i64 d = disp < 0 ? -disp : disp;
    for (i = 0; i < f->nloc; i++)
        if (f->loc_disp[i] == disp)
            return (int)i;
    if (f->nloc >= LM_LOC_MAX) {
        f->err = SEM_CAPACITY;
        return -1;
    }
    name[n++] = 'L';
    v = (u32)d;
    if (!v)
        name[n++] = '0';
    else {
        char t[12];
        u32 k = 0;
        while (v) {
            t[k++] = (char)('0' + (v % 10));
            v /= 10;
        }
        while (k)
            name[n++] = t[--k];
        if (n + 1 >= LM_NAME) {
            f->err = SEM_CAPACITY;
            return -1;
        }
    }
    if (disp < 0)
        name[n++] = 'm';
    else
        name[n++] = 'p';
    name[n] = 0;
    f->loc_disp[f->nloc] = disp;
    lm_copy(f->loc_name[f->nloc], LM_NAME, name);
    lm_copy(f->p->lname[f->nloc], SEM_WORD, name);
    f->nloc++;
    f->p->nlocal = f->nloc;
    return (int)(f->nloc - 1);
}

static int lm_find_loc(LmFn *f, i64 disp)
{
    u32 i;
    for (i = 0; i < f->nloc; i++)
        if (f->loc_disp[i] == disp)
            return (int)i;
    return lm_add_loc(f, disp);
}

static const char *lm_pname(u32 i)
{
    static const char *const n[] = { "a", "b", "c", "d" };
    return i < 4 ? n[i] : "a";
}
static u32 lm_abi_reg(u32 i)
{
    static const u32 r[] = { RG_RCX, RG_RDX, RG_R8, RG_R9 };
    return i < 4 ? r[i] : RG_NONE;
}
static int lm_home_disp(i64 disp, u32 *idx)
{
    if (disp == 16) {
        *idx = 0;
        return 1;
    }
    if (disp == 24) {
        *idx = 1;
        return 1;
    }
    if (disp == 32) {
        *idx = 2;
        return 1;
    }
    if (disp == 40) {
        *idx = 3;
        return 1;
    }
    return 0;
}

static void lm_st_init(LmSt *s)
{
    u32 i;
    lm_zero(s, sizeof *s);
    for (i = 0; i < LM_NREG; i++)
        s->v[i] = -1;
    for (i = 0; i < LM_LOC_MAX; i++)
        s->loc_v[i] = -1;
    s->fl_a = -1;
    s->fl_b = -1;
}

static int lm_st_copy(LmSt *d, const LmSt *s)
{
    *d = *s;
    return 1;
}

static int lm_need(LmFn *f, int id)
{
    if (id < 0) {
        f->err = SEM_UNKNOWN;
        return 0;
    }
    return 1;
}

static int lm_imm_node(LmFn *f, i64 v)
{
    int id = lm_num(f->p, v, f->ty);
    if (id < 0)
        f->err = SEM_CAPACITY;
    return id;
}

static int lm_load_opnd(LmFn *f, LmSt *s, const LmOpnd *o)
{
    u32 home;
    int loc, id;
    if (o->kind == OPN_IMM)
        return lm_imm_node(f, o->imm);
    if (o->kind == OPN_REG) {
        u32 r = (u32)o->imm;
        if (r >= LM_NREG) {
            f->err = SEM_INVALID;
            return -1;
        }
        if (s->v[r] < 0) {
            f->err = SEM_UNKNOWN;
            return -1;
        }
        return s->v[r];
    }
    if (o->kind == OPN_MEM) {
        if (lm_home_disp(o->imm, &home) && home < f->nparam)
            return s->v[lm_abi_reg(home)] >= 0 ? s->v[lm_abi_reg(home)]
                                              : lm_var(f->p, f->p->pname[home], f->ty);
        loc = lm_find_loc(f, o->imm);
        if (loc < 0)
            return -1;
        if (s->loc_v[loc] >= 0)
            return s->loc_v[loc];
        id = lm_var(f->p, f->loc_name[loc], f->ty);
        if (id < 0)
            f->err = SEM_CAPACITY;
        return id;
    }
    f->err = SEM_UNKNOWN;
    return -1;
}

static int lm_emit_stmt_chain(int *head, int *tail, int stmt)
{
    if (stmt < 0)
        return 0;
    if (*head < 0)
        *head = stmt;
    else {
        /* tail is last node; follow c */
    }
    *tail = stmt;
    return 1;
}

static int lm_append(SynProg *p, int *head, int stmt)
{
    int cur;
    if (stmt < 0)
        return 0;
    if (*head < 0) {
        *head = stmt;
        return 1;
    }
    cur = *head;
    while (p->node[cur].c >= 0)
        cur = p->node[cur].c;
    p->node[cur].c = stmt;
    return 1;
}

static int lm_store_mem(LmFn *f, LmSt *s, i64 disp, int val, int *head)
{
    int loc, asg, seqn;
    u32 home;
    if (lm_home_disp(disp, &home) && home < 4) {
        s->v[lm_abi_reg(home)] = val;
        return 1;
    }
    loc = lm_find_loc(f, disp);
    if (loc < 0)
        return 0;
    s->loc_v[loc] = val;
    asg = lm_node(f->p, SYN_ASSIGN, SEM_OP_NONE, 0, val, -1, f->loc_name[loc], f->ty);
    if (asg < 0) {
        f->err = SEM_CAPACITY;
        return 0;
    }
    seqn = asg;
    return lm_append(f->p, head, seqn);
}

static u32 lm_flip_cc(u32 cc)
{
    if (cc == CC_E || cc == CC_Z)
        return CC_NE;
    if (cc == CC_NE || cc == CC_NZ)
        return CC_E;
    if (cc == CC_L)
        return CC_GE;
    if (cc == CC_LE)
        return CC_G;
    if (cc == CC_G)
        return CC_LE;
    if (cc == CC_GE)
        return CC_L;
    return cc;
}

static int lm_cc_expr(LmFn *f, LmSt *s, u32 cc)
{
    int a = s->fl_a, b = s->fl_b, e;
    u32 op;
    if (!s->fl_ok || a < 0 || b < 0) {
        f->err = SEM_UNKNOWN;
        return -1;
    }
    if (cc == CC_Z)
        cc = CC_E;
    if (cc == CC_NZ)
        cc = CC_NE;
    if (cc == CC_E)
        op = SEM_OP_EQ;
    else if (cc == CC_NE)
        op = SEM_OP_NE;
    else if (cc == CC_L)
        op = SEM_OP_LT;
    else if (cc == CC_LE)
        op = SEM_OP_LE;
    else if (cc == CC_G)
        op = SEM_OP_GT;
    else if (cc == CC_GE)
        op = SEM_OP_GE;
    else {
        f->err = SEM_UNKNOWN;
        return -1;
    }
    e = lm_bin(f->p, SYN_CMP, op, a, b, f->ty);
    if (e < 0)
        f->err = SEM_CAPACITY;
    return e;
}

static int lm_exec_one(LmFn *f, LmSt *s, LmIns *in, int *head)
{
    int va, vb, vn;
    u32 r, r2;
    if (in->op == IN_NOP || in->op == IN_SUBRSP || in->op == IN_ADDRSP || in->op == IN_LEAVE)
        return 1;
    if (in->op == IN_CQO || in->op == IN_CDQ) {
        if (s->v[RG_RAX] < 0) {
            f->err = SEM_UNKNOWN;
            return 0;
        }
        /* cqo/cdq overwrite rdx with the sign of rax. The following idiv
           must use a different divisor register. rdx becomes unknown until idiv
           writes the remainder. */
        s->v[RG_RDX] = -1;
        return 1;
    }
    if (in->op == IN_PUSH) {
        if (s->sp >= LM_STACK) {
            f->err = SEM_CAPACITY;
            return 0;
        }
        va = lm_load_opnd(f, s, &in->a);
        if (va < 0)
            return 0;
        s->stk[s->sp++] = va;
        if (in->a.kind == OPN_REG && (u32)in->a.imm == RG_RBP)
            f->framed = 1;
        return 1;
    }
    if (in->op == IN_POP) {
        if (!s->sp || in->a.kind != OPN_REG) {
            f->err = SEM_INVALID;
            return 0;
        }
        r = (u32)in->a.imm;
        s->v[r] = s->stk[--s->sp];
        return 1;
    }
    if (in->op == IN_MOV || in->op == IN_MOVSXD || in->op == IN_LEA) {
        if (in->op == IN_LEA) {
            if (in->a.kind != OPN_REG || in->b.kind != OPN_MEM) {
                f->err = SEM_UNKNOWN;
                return 0;
            }
            va = lm_load_opnd(f, s, &in->b);
            if (va < 0)
                return 0;
            s->v[(u32)in->a.imm] = va;
            return 1;
        }
        va = lm_load_opnd(f, s, &in->b);
        if (va < 0)
            return 0;
        if (in->a.kind == OPN_REG) {
            s->v[(u32)in->a.imm] = va;
            return 1;
        }
        if (in->a.kind == OPN_MEM)
            return lm_store_mem(f, s, in->a.imm, va, head);
        f->err = SEM_UNKNOWN;
        return 0;
    }
    if (in->op == IN_XOR) {
        if (in->a.kind != OPN_REG || in->b.kind != OPN_REG || in->a.imm != in->b.imm) {
            f->err = SEM_UNKNOWN;
            return 0;
        }
        s->v[(u32)in->a.imm] = lm_imm_node(f, 0);
        return s->v[(u32)in->a.imm] >= 0;
    }
    if (in->op == IN_ADD || in->op == IN_SUB || in->op == IN_IMUL) {
        u32 op = in->op == IN_ADD ? SEM_OP_ADD : in->op == IN_SUB ? SEM_OP_SUB : SEM_OP_MUL;
        if (in->a.kind != OPN_REG) {
            f->err = SEM_UNKNOWN;
            return 0;
        }
        va = lm_load_opnd(f, s, &in->a);
        vb = lm_load_opnd(f, s, &in->b);
        if (va < 0 || vb < 0)
            return 0;
        vn = lm_bin(f->p, SYN_BIN, op, va, vb, f->ty);
        if (vn < 0) {
            f->err = SEM_CAPACITY;
            return 0;
        }
        s->v[(u32)in->a.imm] = vn;
        return 1;
    }
    if (in->op == IN_INC || in->op == IN_DEC) {
        u32 op = in->op == IN_INC ? SEM_OP_ADD : SEM_OP_SUB;
        if (in->a.kind != OPN_REG) {
            f->err = SEM_UNKNOWN;
            return 0;
        }
        va = lm_load_opnd(f, s, &in->a);
        vb = lm_imm_node(f, 1);
        if (va < 0 || vb < 0)
            return 0;
        vn = lm_bin(f->p, SYN_BIN, op, va, vb, f->ty);
        if (vn < 0) {
            f->err = SEM_CAPACITY;
            return 0;
        }
        s->v[(u32)in->a.imm] = vn;
        return 1;
    }
    if (in->op == IN_NEG) {
        if (in->a.kind != OPN_REG) {
            f->err = SEM_UNKNOWN;
            return 0;
        }
        va = lm_load_opnd(f, s, &in->a);
        if (va < 0)
            return 0;
        vn = lm_un(f->p, SEM_OP_SUB, va, f->ty);
        if (vn < 0) {
            f->err = SEM_CAPACITY;
            return 0;
        }
        s->v[(u32)in->a.imm] = vn;
        return 1;
    }
    if (in->op == IN_IDIV) {
        va = s->v[RG_RAX];
        vb = lm_load_opnd(f, s, &in->a);
        if (va < 0 || vb < 0) {
            f->err = SEM_UNKNOWN;
            return 0;
        }
        vn = lm_bin(f->p, SYN_BIN, SEM_OP_DIV, va, vb, f->ty);
        r = (u32)lm_bin(f->p, SYN_BIN, SEM_OP_MOD, va, vb, f->ty);
        if (vn < 0 || (int)r < 0) {
            f->err = SEM_CAPACITY;
            return 0;
        }
        s->v[RG_RAX] = vn;
        s->v[RG_RDX] = (int)r;
        return 1;
    }
    if (in->op == IN_CMP || in->op == IN_TEST) {
        va = lm_load_opnd(f, s, &in->a);
        if (in->op == IN_TEST) {
            vb = va;
            if (in->b.kind == OPN_REG && in->a.kind == OPN_REG && in->a.imm == in->b.imm)
                vb = lm_imm_node(f, 0);
            else
                vb = lm_load_opnd(f, s, &in->b);
            s->fl_test = 1;
        } else {
            vb = lm_load_opnd(f, s, &in->b);
            s->fl_test = 0;
        }
        if (va < 0 || vb < 0)
            return 0;
        s->fl_a = va;
        s->fl_b = vb;
        s->fl_ok = 1;
        return 1;
    }
    if (in->op == IN_SETCC) {
        u32 cc = in->cc;
        int ce;
        if (in->a.kind != OPN_REG) {
            f->err = SEM_INVALID;
            return 0;
        }
        /* setcc writes 8-bit; we model as 0/1 in the parent register. */
        r = (u32)in->a.imm;
        /* al/cl aliases already mapped as eax via parser? We only accept
           full register names. Also accept if dest is rax after mov rax,0. */
        ce = lm_cc_expr(f, s, cc);
        if (ce < 0)
            return 0;
        s->v[r] = ce;
        (void)r2;
        return 1;
    }
    if (in->op == IN_CALL) {
        int args[4];
        u32 narg = 0, i;
        int calln, prev = -1;
        /* Microsoft x64: live rcx, rdx, r8, r9 hold args. Count until unknown. */
        for (i = 0; i < 4; i++) {
            u32 ar = lm_abi_reg(i);
            if (s->v[ar] < 0)
                break;
            args[narg++] = s->v[ar];
        }
        if (!narg && f->nparam) {
            f->err = SEM_UNKNOWN;
            return 0;
        }
        calln = lm_node(f->p, SYN_CALL, SEM_OP_NONE, 0, -1, -1, in->lab, f->ty);
        if (calln < 0) {
            f->err = SEM_CAPACITY;
            return 0;
        }
        for (i = 0; i < narg; i++) {
            int an = args[i];
            /* wrap arg in a dummy node? CALL a points at first arg node;
               existing nodes can be reused if we chain c. Chaining c on
               shared expr nodes is unsafe. Copy by making SEQ? Emitter
               walks arg = node.a then node.c. Args must be dedicated. */
            int wrap = lm_node(f->p, f->p->node[an].kind, f->p->node[an].op,
                               f->p->node[an].num, f->p->node[an].a, f->p->node[an].b,
                               f->p->node[an].name, f->ty);
            if (wrap < 0) {
                f->err = SEM_CAPACITY;
                return 0;
            }
            if (i == 0)
                f->p->node[calln].a = wrap;
            else
                f->p->node[prev].c = wrap;
            prev = wrap;
        }
        s->v[RG_RAX] = calln;
        s->v[RG_RCX] = -1;
        s->v[RG_RDX] = -1;
        s->v[RG_R8] = -1;
        s->v[RG_R9] = -1;
        s->v[RG_R10] = -1;
        s->v[RG_R11] = -1;
        return 1;
    }
    f->err = SEM_UNKNOWN;
    return 0;
}

static int lm_is_ctrl(u32 op)
{
    return op == IN_JMP || op == IN_JCC || op == IN_RET;
}

static u32 lm_prev_real(LmFn *f, u32 idx)
{
    while (idx > 0) {
        idx--;
        if (f->ins[idx].op != IN_NOP)
            return idx;
    }
    return 0;
}

static int lm_exec_range(LmFn *f, LmSt *s, u32 from, u32 to, int *head)
{
    u32 i;
    for (i = from; i < to; i++) {
        if (lm_is_ctrl(f->ins[i].op))
            break;
        if (!lm_exec_one(f, s, &f->ins[i], head))
            return 0;
    }
    return 1;
}

static int lm_written_in(LmFn *f, u32 from, u32 to, u32 rg)
{
    u32 i;
    for (i = from; i < to; i++) {
        LmIns *x = &f->ins[i];
        if (x->a.kind == OPN_REG && (u32)x->a.imm == rg &&
            x->op != IN_CMP && x->op != IN_TEST && x->op != IN_PUSH && x->op != IN_IDIV)
            return 1;
        if (x->op == IN_IDIV && (rg == RG_RAX || rg == RG_RDX))
            return 1;
        if (x->op == IN_CALL && rg <= RG_R11)
            return 1;
        if (x->op == IN_CQO && rg == RG_RDX)
            return 1;
        if (x->op == IN_POP && x->a.kind == OPN_REG && (u32)x->a.imm == rg)
            return 1;
    }
    return 0;
}

static int lm_ensure_tmp(LmFn *f, LmSt *s, u32 rg, int *head)
{
    char name[LM_NAME];
    int loc, asg, vn;
    u32 i;
    if (s->v[rg] < 0)
        s->v[rg] = lm_imm_node(f, 0);
    if (s->v[rg] < 0)
        return 0;
    /* already a simple var of an existing local/param? still need assignable
       storage if the register will change. Always give a dedicated temp. */
    if (f->p->node[s->v[rg]].kind == SYN_VAR) {
        for (i = 0; i < f->nloc; i++)
            if (lm_eq(f->p->node[s->v[rg]].name, f->loc_name[i]))
                return 1;
    }
    if (f->nloc >= LM_LOC_MAX) {
        f->err = SEM_CAPACITY;
        return 0;
    }
    name[0] = 'T';
    name[1] = (char)('0' + (f->tmpn % 10));
    name[2] = (char)('0' + (rg % 10));
    name[3] = 0;
    f->tmpn++;
    loc = (int)f->nloc;
    f->loc_disp[f->nloc] = 1000 + (i64)rg + (i64)f->tmpn * 32;
    lm_copy(f->loc_name[f->nloc], LM_NAME, name);
    lm_copy(f->p->lname[f->nloc], SEM_WORD, name);
    f->nloc++;
    f->p->nlocal = f->nloc;
    vn = s->v[rg];
    asg = lm_node(f->p, SYN_DECL, SEM_OP_NONE, 0, vn, -1, name, f->ty);
    if (asg < 0) {
        f->err = SEM_CAPACITY;
        return 0;
    }
    if (!lm_append(f->p, head, asg))
        return 0;
    s->loc_v[loc] = vn;
    vn = lm_var(f->p, name, f->ty);
    if (vn < 0) {
        f->err = SEM_CAPACITY;
        return 0;
    }
    s->v[rg] = vn;
    return 1;
}

static int lm_materialize_written(LmFn *f, LmSt *s, u32 from, u32 to, int *head)
{
    u32 r;
    for (r = 0; r < LM_NREG; r++) {
        if (r == RG_RSP || r == RG_RBP)
            continue;
        if (lm_written_in(f, from, to, r)) {
            if (!lm_ensure_tmp(f, s, r, head))
                return 0;
        }
    }
    return 1;
}

static int lm_flush_regs_to_tmps(LmFn *f, LmSt *s, int *head)
{
    u32 r, i;
    for (r = 0; r < LM_NREG; r++) {
        if (r == RG_RSP || r == RG_RBP)
            continue;
        if (s->v[r] < 0)
            continue;
        if (f->p->node[s->v[r]].kind == SYN_VAR) {
            int isloc = 0;
            for (i = 0; i < f->nloc; i++)
                if (lm_eq(f->p->node[s->v[r]].name, f->loc_name[i]))
                    isloc = 1;
            if (isloc) {
                int asg = lm_node(f->p, SYN_ASSIGN, SEM_OP_NONE, 0, s->v[r], -1,
                                  f->p->node[s->v[r]].name, f->ty);
                /* value already in that var; skip */
                (void)asg;
                continue;
            }
        }
        if (!lm_ensure_tmp(f, s, r, head))
            return 0;
        {
            int asg = lm_node(f->p, SYN_ASSIGN, SEM_OP_NONE, 0, s->v[r], -1,
                              f->p->node[s->v[r]].name, f->ty);
            /* after ensure, s->v[r] is VAR tmp; assigning var to itself is useless.
               We needed assign of OLD value. ensure already DECL'd old value. */
            (void)asg;
        }
    }
    return 1;
}

static int lm_commit_tmps(LmFn *f, LmSt *s, int *head)
{
    u32 r, i;
    for (r = 0; r < LM_NREG; r++) {
        int asg;
        const char *nm;
        if (s->v[r] < 0)
            continue;
        if (f->p->node[s->v[r]].kind != SYN_VAR)
            continue;
        nm = f->p->node[s->v[r]].name;
        for (i = 0; i < f->nloc; i++) {
            if (lm_eq(nm, f->loc_name[i])) {
                asg = lm_node(f->p, SYN_ASSIGN, SEM_OP_NONE, 0, s->v[r], -1, nm, f->ty);
                /* assigning var to itself: skip */
                (void)asg;
                break;
            }
        }
    }
    (void)head;
    return 1;
}

static int lm_var_is_loc(LmFn *f, int id, u32 *loc)
{
    u32 i;
    if (id < 0 || (u32)id >= f->p->count)
        return 0;
    if (f->p->node[id].kind != SYN_VAR)
        return 0;
    for (i = 0; i < f->nloc; i++) {
        if (lm_eq(f->p->node[id].name, f->loc_name[i])) {
            if (loc)
                *loc = i;
            return 1;
        }
    }
    return 0;
}

static int lm_rebind_tmps(LmFn *f, const LmSt *home, LmSt *s)
{
    u32 r, loc;
    for (r = 0; r < LM_NREG; r++) {
        if (home->v[r] >= 0 && lm_var_is_loc(f, home->v[r], &loc))
            s->v[r] = home->v[r];
    }
    return 1;
}

static int lm_assign_live_tmps(LmFn *f, LmSt *before, LmSt *after, int *head)
{
    u32 r, loc;
    for (r = 0; r < LM_NREG; r++) {
        int val, asg, vn;
        if (before->v[r] < 0 || after->v[r] < 0)
            continue;
        if (!lm_var_is_loc(f, before->v[r], &loc))
            continue;
        val = after->v[r];
        if (val != before->v[r] &&
            !(f->p->node[val].kind == SYN_VAR &&
              lm_eq(f->p->node[val].name, f->loc_name[loc]))) {
            asg = lm_node(f->p, SYN_ASSIGN, SEM_OP_NONE, 0, val, -1, f->loc_name[loc], f->ty);
            if (asg < 0) {
                f->err = SEM_CAPACITY;
                return 0;
            }
            if (!lm_append(f->p, head, asg))
                return 0;
        }
        vn = lm_var(f->p, f->loc_name[loc], f->ty);
        if (vn < 0) {
            f->err = SEM_CAPACITY;
            return 0;
        }
        after->v[r] = vn;
        after->loc_v[loc] = vn;
    }
    return 1;
}

static int lm_refresh_flags(LmFn *f, LmSt *s, u32 jcc_at, int *head)
{
    u32 c = jcc_at;
    while (c > 0) {
        c--;
        if (f->ins[c].op == IN_CMP || f->ins[c].op == IN_TEST)
            return lm_exec_one(f, s, &f->ins[c], head);
        if (lm_is_ctrl(f->ins[c].op))
            break;
        if (f->ins[c].lab[0])
            break;
    }
    f->err = SEM_UNKNOWN;
    return 0;
}

static int lm_wrap_seq(LmFn *f, int head);

static int lm_ends_with_ret(LmFn *f, u32 from, u32 to)
{
    u32 i = to;
    while (i > from) {
        i--;
        if (f->ins[i].op == IN_NOP && f->ins[i].lab[0])
            continue;
        if (f->ins[i].op == IN_NOP)
            continue;
        return f->ins[i].op == IN_RET;
    }
    return 0;
}

static int lm_lift(LmFn *f, LmSt *s, u32 from, u32 to, int *head, u32 depth);

static int lm_lift_ret(LmFn *f, LmSt *s, int *head)
{
    int rv, rn;
    if (s->v[RG_RAX] < 0) {
        f->err = SEM_UNKNOWN;
        return 0;
    }
    rv = s->v[RG_RAX];
    rn = lm_node(f->p, SYN_RET, SEM_OP_NONE, 0, rv, -1, 0, f->ty);
    if (rn < 0) {
        f->err = SEM_CAPACITY;
        return 0;
    }
    return lm_append(f->p, head, rn);
}

static int lm_lift(LmFn *f, LmSt *s, u32 from, u32 to, int *head, u32 depth)
{
    u32 i;
    if (depth > LM_DEPTH) {
        f->err = SEM_CAPACITY;
        return 0;
    }
    i = from;
    while (i < to) {
        LmIns *in;
        while (i < to && f->ins[i].op == IN_NOP && !lm_is_ctrl(f->ins[i].op)) {
            /* labeled nop: just a marker */
            if (!lm_exec_one(f, s, &f->ins[i], head) && f->ins[i].op != IN_NOP)
                return 0;
            i++;
        }
        if (i >= to)
            break;
        in = &f->ins[i];
        if (!lm_is_ctrl(in->op)) {
            u32 j = i;
            while (j < to && !lm_is_ctrl(f->ins[j].op))
                j++;
            if (!lm_exec_range(f, s, i, j, head))
                return 0;
            i = j;
            continue;
        }
        if (in->op == IN_RET) {
            if (!lm_lift_ret(f, s, head))
                return 0;
            return 1;
        }
        if (in->op == IN_JCC) {
            int tgt = lm_find_lab(f->ins, f->nins, in->lab);
            int cond, thenh = -1, elseh = -1, ifn;
            u32 fall, tend, elsend, join;
            LmSt st0, st1, st2;
            if (tgt < 0) {
                f->err = SEM_UNKNOWN;
                return 0;
            }
            cond = lm_cc_expr(f, s, in->cc);
            if (cond < 0)
                return 0;
            /* while: target is end after body that jmps back to a label at/before jcc */
            if ((u32)tgt > i + 1 && (u32)tgt <= to) {
                u32 back = (u32)tgt;
                u32 body_end = (u32)tgt;
                int is_while = 0;
                u32 k;
                if (body_end > i + 1) {
                    u32 prev = lm_prev_real(f, body_end);
                    if (f->ins[prev].op == IN_JMP) {
                        int bt = lm_find_lab(f->ins, f->nins, f->ins[prev].lab);
                        if (bt >= 0 && (u32)bt <= i)
                            is_while = 1;
                    }
                }
                (void)back;
                (void)k;
                if (is_while) {
                    int wh, bodyh = -1, ncond;
                    LmSt loopst, homest;
                    u32 body_to = (u32)tgt;
                    u32 prevj = lm_prev_real(f, body_to);
                    if (f->ins[prevj].op == IN_JMP)
                        body_to = prevj;
                    if (!lm_materialize_written(f, s, i + 1, (u32)tgt, head))
                        return 0;
                    /* Condition registers must also be readable temps if the
                       body mutates them, even when the body writes a different
                       destination. Materialize flag sources by refreshing cmp
                       after any needed spills of live values. */
                    if (!lm_refresh_flags(f, s, i, head))
                        return 0;
                    ncond = lm_cc_expr(f, s, lm_flip_cc(in->cc));
                    if (ncond < 0)
                        return 0;
                    lm_st_copy(&homest, s);
                    lm_st_copy(&loopst, s);
                    if (!lm_lift(f, &loopst, i + 1, body_to, &bodyh, depth + 1))
                        return 0;
                    if (!lm_assign_live_tmps(f, &homest, &loopst, &bodyh))
                        return 0;
                    if (bodyh < 0) {
                        f->err = SEM_INVALID;
                        return 0;
                    }
                    bodyh = lm_wrap_seq(f, bodyh);
                    if (bodyh < 0) {
                        f->err = SEM_CAPACITY;
                        return 0;
                    }
                    wh = lm_node(f->p, SYN_WHILE, SEM_OP_NONE, 0, ncond, bodyh, 0, f->ty);
                    if (wh < 0) {
                        f->err = SEM_CAPACITY;
                        return 0;
                    }
                    if (!lm_append(f->p, head, wh))
                        return 0;
                    lm_st_copy(s, &homest);
                    i = (u32)tgt;
                    continue;
                }
            }
            /* if / if-else: jump taken skips fallthrough */
            fall = i + 1;
            if ((u32)tgt <= fall || (u32)tgt > to) {
                /* backward jcc not part of while: fail closed */
                f->err = SEM_UNKNOWN;
                return 0;
            }
            tend = (u32)tgt;
            join = (u32)tgt;
            elseh = -1;
            if (tend > fall && f->ins[lm_prev_real(f, tend)].op == IN_JMP) {
                int jt = lm_find_lab(f->ins, f->nins, f->ins[lm_prev_real(f, tend)].lab);
                if (jt > tgt && (u32)jt <= to) {
                    elsend = (u32)jt;
                    join = (u32)jt;
                    tend = lm_prev_real(f, (u32)tgt); /* exclude jmp */
                    lm_st_copy(&st0, s);
                    if (!lm_materialize_written(f, &st0, fall, join, head))
                        return 0;
                    if (!lm_refresh_flags(f, &st0, i, head))
                        return 0;
                    lm_st_copy(s, &st0);
                    lm_st_copy(&st1, s);
                    lm_st_copy(&st2, s);
                    cond = lm_cc_expr(f, s, lm_flip_cc(in->cc));
                    if (cond < 0)
                        return 0;
                    if (!lm_lift(f, &st1, fall, tend, &thenh, depth + 1))
                        return 0;
                    if (!lm_ends_with_ret(f, fall, tend)) {
                        if (!lm_assign_live_tmps(f, s, &st1, &thenh))
                            return 0;
                    }
                    if (!lm_lift(f, &st2, (u32)tgt, elsend, &elseh, depth + 1))
                        return 0;
                    if (!lm_ends_with_ret(f, (u32)tgt, elsend)) {
                        if (!lm_assign_live_tmps(f, s, &st2, &elseh))
                            return 0;
                    }
                    if (thenh < 0)
                        thenh = lm_node(f->p, SYN_SEQ, SEM_OP_NONE, 0, -1, -1, 0, f->ty);
                    else
                        thenh = lm_wrap_seq(f, thenh);
                    if (elseh >= 0)
                        elseh = lm_wrap_seq(f, elseh);
                    ifn = lm_node(f->p, SYN_IF, SEM_OP_NONE, elseh, cond, thenh, 0, f->ty);
                    if (ifn < 0 || thenh < 0) {
                        f->err = SEM_CAPACITY;
                        return 0;
                    }
                    if (!lm_append(f->p, head, ifn))
                        return 0;
                    lm_st_copy(s, &st0);
                    lm_rebind_tmps(f, &st0, s);
                    i = join;
                    continue;
                }
            }
            /* if without else: jcc skips then-body to tgt */
            lm_st_copy(&st0, s);
            if (!lm_materialize_written(f, &st0, fall, (u32)tgt, head))
                return 0;
            if (!lm_refresh_flags(f, &st0, i, head))
                return 0;
            lm_st_copy(s, &st0);
            lm_st_copy(&st1, s);
            cond = lm_cc_expr(f, s, lm_flip_cc(in->cc));
            if (cond < 0)
                return 0;
            if (!lm_lift(f, &st1, fall, (u32)tgt, &thenh, depth + 1))
                return 0;
            if (!lm_ends_with_ret(f, fall, (u32)tgt)) {
                if (!lm_assign_live_tmps(f, s, &st1, &thenh))
                    return 0;
            }
            if (thenh < 0) {
                f->err = SEM_INVALID;
                return 0;
            }
            thenh = lm_wrap_seq(f, thenh);
            if (thenh < 0) {
                f->err = SEM_CAPACITY;
                return 0;
            }
            ifn = lm_node(f->p, SYN_IF, SEM_OP_NONE, -1, cond, thenh, 0, f->ty);
            if (ifn < 0) {
                f->err = SEM_CAPACITY;
                return 0;
            }
            if (!lm_append(f->p, head, ifn))
                return 0;
            lm_st_copy(s, &st0);
            i = (u32)tgt;
            continue;
        }
        if (in->op == IN_JMP) {
            int tgt = lm_find_lab(f->ins, f->nins, in->lab);
            if (tgt < 0) {
                f->err = SEM_UNKNOWN;
                return 0;
            }
            if ((u32)tgt <= i) {
                /* back-edge handled by while */
                return 1;
            }
            /* forward jmp: skip to target if the skipped region is the else
               already consumed; otherwise unstructured */
            if ((u32)tgt <= to) {
                i = (u32)tgt;
                continue;
            }
            f->err = SEM_UNKNOWN;
            return 0;
        }
        f->err = SEM_UNKNOWN;
        return 0;
    }
    return 1;
}

static int lm_wrap_seq(LmFn *f, int head)
{
    int seq;
    if (head < 0)
        return -1;
    if (f->p->node[head].c < 0)
        return head;
    seq = lm_node(f->p, SYN_SEQ, SEM_OP_NONE, 0, head, -1, 0, f->ty);
    return seq;
}

static int lm_collect_mem_locs(LmFn *f)
{
    u32 i;
    for (i = 0; i < f->nins; i++) {
        u32 home;
        if (f->ins[i].a.kind == OPN_MEM) {
            if (!(lm_home_disp(f->ins[i].a.imm, &home) && f->framed)) {
                if (lm_add_loc(f, f->ins[i].a.imm) < 0)
                    return 0;
            }
        }
        if (f->ins[i].b.kind == OPN_MEM) {
            if (!(lm_home_disp(f->ins[i].b.imm, &home) && f->framed)) {
                if (lm_add_loc(f, f->ins[i].b.imm) < 0)
                    return 0;
            }
        }
    }
    return 1;
}

static int lm_lift_fn(SynProg *p, const char *fname, LmIns *ins, u32 nins)
{
    LmFn f;
    LmSt s;
    u32 i, nparam = 0;
    int head = -1;
    static const u32 abi[] = { RG_RCX, RG_RDX, RG_R8, RG_R9 };
    lm_zero(&f, sizeof f);
    lm_zero(p, sizeof *p);
    p->body = -1;
    p->lang = SYN_LANG_MASM;
    lm_copy(p->fname, SEM_WORD, fname);
    f.p = p;
    f.ins = ins;
    f.nins = nins;
    f.bits = lm_uses_width64(ins, nins) ? 64 : 32;
    f.ty = f.bits == 64 ? SYN_TY_I64 : SYN_TY_INT;
    p->rty = f.ty;
    for (i = 0; i < nins; i++) {
        if (ins[i].op == IN_PUSH && ins[i].a.kind == OPN_REG && (u32)ins[i].a.imm == RG_RBP)
            f.framed = 1;
        if (ins[i].a.kind == OPN_MEM || ins[i].b.kind == OPN_MEM)
            f.framed = 1;
    }
    if (lm_reg_read_before_write(ins, nins, RG_R9))
        nparam = 4;
    else if (lm_reg_read_before_write(ins, nins, RG_R8))
        nparam = 3;
    else if (lm_reg_read_before_write(ins, nins, RG_RDX))
        nparam = 2;
    else if (lm_reg_read_before_write(ins, nins, RG_RCX))
        nparam = 1;
    f.nparam = nparam;
    p->nparam = nparam;
    for (i = 0; i < nparam; i++) {
        lm_copy(p->pname[i], SEM_WORD, lm_pname(i));
        p->ptype[i] = f.ty;
    }
    if (!lm_collect_mem_locs(&f))
        return f.err ? f.err : SEM_CAPACITY;
    lm_st_init(&s);
    for (i = 0; i < nparam; i++) {
        int v = lm_var(p, p->pname[i], f.ty);
        if (v < 0)
            return SEM_CAPACITY;
        s.v[abi[i]] = v;
    }
    /* skip canonical prologue */
    {
        u32 start = 0;
        if (nins >= 2 && ins[0].op == IN_PUSH && ins[0].a.kind == OPN_REG &&
            (u32)ins[0].a.imm == RG_RBP && ins[1].op == IN_MOV &&
            ins[1].a.kind == OPN_REG && (u32)ins[1].a.imm == RG_RBP &&
            ins[1].b.kind == OPN_REG && (u32)ins[1].b.imm == RG_RSP) {
            start = 2;
            if (start < nins && ins[start].op == IN_SUBRSP)
                start++;
            f.framed = 1;
        }
        if (!lm_lift(&f, &s, start, nins, &head, 0))
            return f.err ? f.err : SEM_UNKNOWN;
    }
    if (head < 0)
        return SEM_INVALID;
    p->body = lm_wrap_seq(&f, head);
    if (p->body < 0)
        return SEM_CAPACITY;
    /* DECL user locals that were only assigned */
    p->count = p->count;
    return SEM_OK;
}

static int lm_prog_init_unused(SynProg *p)
{
    (void)p;
    return 0;
}

int gv3_lang_masm_parse(const char *src, SynProg *fns, u32 cap, u32 *nfn)
{
    u32 n = 0;
    int dir;
    char fname[LM_NAME];
    if (nfn)
        *nfn = 0;
    if (!src || !fns || !cap)
        return SEM_INVALID;
    if (!lm_lex(src))
        return s_err ? s_err : SEM_INVALID;
    lm_ti = 0;
    for (;;) {
        dir = lm_skip_module_dir();
        if (dir < 0)
            return s_err ? s_err : SEM_UNKNOWN;
        if (dir == 2)
            break;
        if (dir == 1)
            continue;
        lm_eat_nl();
        if (lm_cur()->kind == TK_EOF)
            break;
        if (lm_cur()->kind == TK_ID && lm_ieq(lm_cur()->text, "end"))
            break;
        if (n >= cap || n >= SYN_FN_MAX)
            return SEM_CAPACITY;
        if (!lm_parse_one_proc_fixed(fname, LM_NAME))
            return s_err ? s_err : SEM_INVALID;
        {
            int rc = lm_lift_fn(&fns[n], fname, s_ins, s_nins_tmp);
            if (rc != SEM_OK)
                return rc;
        }
        n++;
    }
    if (!n)
        return SEM_INVALID;
    if (nfn)
        *nfn = n;
    (void)lm_parse_one_proc;
    (void)lm_need;
    (void)lm_emit_stmt_chain;
    (void)lm_flush_regs_to_tmps;
    (void)lm_commit_tmps;
    (void)lm_prog_init_unused;
    return SEM_OK;
}

int gv3_lang_masm_emit_many(const SynProg *fns, u32 nfn, char *out, u32 cap)
{
    return gv3_emit_lang_many(fns, nfn, GV3_ELANG_MASM, out, cap);
}

int gv3_lang_masm_emit(const SynProg *p, char *out, u32 cap)
{
    return gv3_emit_lang(p, GV3_ELANG_MASM, out, cap);
}

int gv3_lang_masm_roundtrip(const char *src, char *out, u32 cap)
{
    SynProg fns[SYN_FN_MAX];
    u32 nfn = 0;
    int rc;
    if (!out)
        return SEM_INVALID;
    if (cap)
        out[0] = 0;
    rc = gv3_lang_masm_parse(src, fns, SYN_FN_MAX, &nfn);
    if (rc != SEM_OK)
        return rc;
    return gv3_lang_masm_emit_many(fns, nfn, out, cap);
}

int gv3_lang_masm_supported(const char *src)
{
    SynProg fns[SYN_FN_MAX];
    u32 nfn = 0;
    return gv3_lang_masm_parse(src, fns, SYN_FN_MAX, &nfn);
}
