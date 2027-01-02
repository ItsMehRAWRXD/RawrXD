/* Native bounded Python synthesis (Kernel32 only, zero CRT). */
#include "gv3_py_synth.h"
#include "gv3_aixd_ir.h"
#include "gv3_lang_synth.h"
#include "gv3_py_scalar.h"

#define PS_NAME 64u
#define PS_PARAMS 8u
#define PS_SRC 32768u

enum {
    PS_NONE = 0,
    PS_ADD, PS_SUB, PS_MUL, PS_DIV, PS_MOD,
    PS_SQ, PS_ABS, PS_NEG, PS_INC, PS_DEC,
    PS_MAX_LIST, PS_MIN_LIST, PS_SUM_LIST, PS_LEN_LIST, PS_REV_SEQ,
    PS_EVEN, PS_ODD, PS_POS, PS_NEG_P, PS_ZERO_P,
    PS_CMP_LT, PS_CMP_LE, PS_CMP_GT, PS_CMP_GE, PS_CMP_EQ, PS_CMP_NE,
    PS_SCALAR_EXPR
};

typedef struct {
    char name[PS_NAME];
    char params[PS_PARAMS][PS_NAME];
    u32 nparams;
    u32 op;
    int is_bool;
    char expr[256];
    char rhs[128];
} PsSpec;

static char ps_low(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static u32 ps_len(const char *s) { u32 n = 0; while (s && s[n]) n++; return n; }
static void ps_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void ps_cat(char *d, u32 cap, u32 *n, const char *s) {
    u32 i = 0;
    if (!d || !n || !cap) return;
    while (s && s[i] && *n + 1 < cap) d[(*n)++] = s[i++];
    d[*n] = 0;
}
static int ps_is_id0(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static int ps_is_id(char c) { return ps_is_id0(c) || (c >= '0' && c <= '9'); }

static const char *ps_find_ci(const char *hay, const char *needle) {
    u32 nl = ps_len(needle);
    if (!nl) return hay;
    for (u32 i = 0; hay && hay[i]; i++) {
        u32 j = 0;
        for (; j < nl && hay[i + j] && ps_low(hay[i + j]) == ps_low(needle[j]); j++) {}
        if (j == nl) return hay + i;
    }
    return 0;
}
static int ps_has_word_ci(const char *s, const char *w) {
    u32 wl = ps_len(w);
    for (u32 i = 0; s && s[i]; i++) {
        u32 j = 0;
        for (; j < wl && s[i + j] && ps_low(s[i + j]) == ps_low(w[j]); j++) {}
        if (j == wl && (i == 0 || !ps_is_id(s[i - 1])) && !ps_is_id(s[i + j])) return 1;
    }
    return 0;
}

static int ps_parse_sig(const char *q, PsSpec *sp, const char **after_sig) {
    const char *p = q, *lp = 0, *ie, *is;
    const char *fp = ps_find_ci(q, "function");
    if (fp) { p = fp + 8; while (*p == ' ' || *p == '\t') p++; }
    else {
        const char *dp = ps_find_ci(q, "def ");
        if (dp) { p = dp + 4; while (*p == ' ') p++; }
    }
    for (const char *s = p; *s && (s - q) < 400; s++) if (*s == '(') { lp = s; break; }
    if (!lp) return 0;
    ie = lp;
    while (ie > p && (ie[-1] == ' ' || ie[-1] == '\t')) ie--;
    is = ie;
    while (is > p && ps_is_id(is[-1])) is--;
    if (is >= ie || !ps_is_id0(*is) || (u32)(ie - is) >= PS_NAME) return 0;
    for (u32 i = 0; i < (u32)(ie - is); i++) sp->name[i] = is[i];
    sp->name[ie - is] = 0;
    {
        const char *c = lp + 1;
        sp->nparams = 0;
        while (*c && *c != ')') {
            char tmp[PS_NAME];
            u32 k = 0;
            while (*c == ' ' || *c == '\t') c++;
            if (*c == ')') break;
            if (!ps_is_id0(*c)) return 0;
            while (ps_is_id(*c) && k + 1 < PS_NAME) tmp[k++] = *c++;
            if (ps_is_id(*c)) return 0; /* never truncate an identifier */
            tmp[k] = 0;
            if (!pys_identifier(tmp)) return 0;
            for (u32 i = 0; i < sp->nparams; ++i) if (pys_equal(tmp, sp->params[i])) return 0;
            if (sp->nparams >= PS_PARAMS) return 0;
            ps_copy(sp->params[sp->nparams++], PS_NAME, tmp);
            while (*c == ' ' || *c == '\t') c++;
            if (*c == ':') while (*c && *c != ',' && *c != ')') c++;
            if (*c == ',') { ++c; continue; }
            if (*c != ')') return 0;
        }
        if (*c != ')') return 0;
        *after_sig = c + 1;
    }
    return sp->nparams > 0 && pys_identifier(sp->name);
}

/* Full-expression bounded Python integer evaluation. No substrings are
   silently substituted for the requested expression. */
static void ps_names(PsSpec *sp, const char **names) {
    for (u32 i = 0; i < sp->nparams; ++i) names[i] = sp->params[i];
}
static int eval_scalar_expr(PsSpec *sp, const char *expr, const i64 *vals, i64 *out) {
    const char *names[PS_PARAMS];
    ps_names(sp, names);
    return gv3_py_scalar_eval(expr, names, vals, sp->nparams, out, 0);
}
static const char *ps_find_word_ci(const char *s, const char *w) {
    const char *p = s;
    u32 n = ps_len(w);
    while ((p = ps_find_ci(p, w)) != 0) {
        if ((p == s || !ps_is_id(p[-1])) && !ps_is_id(p[n])) return p;
        ++p;
    }
    return 0;
}

/* Recognize body semantics into PsSpec (general verbs/nouns/symbols). */
static int ps_recognize(const char *q, PsSpec *sp) {
    const char *body = 0, *after_sig = 0;
#ifdef _WIN32
    gv_zero(sp, sizeof *sp);
#else
    for (u32 i = 0; i < sizeof *sp; ++i) ((u8 *)sp)[i] = 0;
#endif
    if (!ps_parse_sig(q, sp, &after_sig)) return 0;
    body = ps_find_word_ci(after_sig, "returns");
    if (body) body += 7;
    else {
        body = ps_find_word_ci(after_sig, "return");
        body = body ? body + 6 : after_sig;
    }
    while (*body == ' ' || *body == '\t' || *body == ':') body++;
    /* Strip trailing period for clean comparison */
    {
        char b[512];
        u32 bl = 0;
        while (body[bl] && bl + 1 < sizeof b) { b[bl] = body[bl]; bl++; }
        if (body[bl]) return 0; /* do not silently truncate the requested body */
        while (bl > 0 && (b[bl - 1] == '.' || b[bl - 1] == ' ' || b[bl - 1] == '?' || b[bl - 1] == '\n' || b[bl - 1] == '\r')) bl--;
        b[bl] = 0;

        /* Recognize the entire scalar expression first. Preserve literal,
           unary and parenthesized prefixes. Python // and % semantics differ
           from C; unsupported expressions must not be converted silently. */
        {
            const char *expr=b;
            const char *names[PS_PARAMS];
            i64 vals[PS_PARAMS] = {0}, out = 0;
            int status, boolean = 0;
            if (ps_find_ci(expr, "the expression ") == expr) expr += 15;
            else if (ps_find_ci(expr, "the value of ") == expr) expr += 13;
            ps_names(sp, names);
            for (u32 i = 0; i < sp->nparams; ++i) vals[i] = 7 + (i64)i;
            status=gv3_py_scalar_eval(expr, names, vals, sp->nparams, &out, &boolean);
            if (status != PYS_SYNTAX) {
                if (ps_len(expr) >= sizeof sp->expr) return 0;
                ps_copy(sp->expr, sizeof sp->expr, expr);
                sp->op=PS_SCALAR_EXPR;
                sp->is_bool=boolean;
                return 1; /* domain cases are checked across sample inputs below */
            }
            /* Explicit but unsupported expressions are not natural-language
               keyword requests. Do not reduce a conditional expression to a
               single unrelated predicate. */
            if (expr != b || (*expr >= '0' && *expr <= '9') ||
                *expr == '(' || *expr == '+' || *expr == '-') return 0;
            if (ps_is_id0(*expr)) {
                const char *end=expr;
                while (ps_is_id(*end)) ++end;
                while (*end==' ' || *end=='\t') ++end;
                if (*end=='+' || *end=='-' || *end=='*' || *end=='/' ||
                    *end=='%' || *end=='<' || *end=='>' || *end=='=' || *end=='!')
                    return 0;
            }
        }

        /* Sequence/list/string operations */
        if (ps_has_word_ci(b, "reversed") || ps_has_word_ci(b, "reverse") || ps_has_word_ci(b, "backwards") ||
            ps_has_word_ci(b, "backward")) {
            sp->op = PS_REV_SEQ; return 1;
        }
        if (ps_has_word_ci(b, "maximum") || ps_has_word_ci(b, "max") || ps_has_word_ci(b, "largest") ||
            ps_has_word_ci(b, "biggest")) {
            if (sp->nparams >= 1) { sp->op = PS_MAX_LIST; return 1; }
        }
        if (ps_has_word_ci(b, "minimum") || ps_has_word_ci(b, "min") || ps_has_word_ci(b, "smallest") ||
            ps_has_word_ci(b, "lowest")) {
            if (sp->nparams >= 1) { sp->op = PS_MIN_LIST; return 1; }
        }
        if (ps_has_word_ci(b, "sum") && (ps_has_word_ci(b, "list") || ps_has_word_ci(b, "all") || ps_has_word_ci(b, "elements") || ps_has_word_ci(b, "items"))) {
            sp->op = PS_SUM_LIST; return 1;
        }
        if ((ps_has_word_ci(b, "length") || ps_has_word_ci(b, "number of elements") || ps_has_word_ci(b, "size")) && sp->nparams == 1) {
            sp->op = PS_LEN_LIST; return 1;
        }
        /* Parity predicates */
        if (ps_has_word_ci(b, "even")) { sp->op = PS_EVEN; sp->is_bool = 1; return 1; }
        if (ps_has_word_ci(b, "odd")) { sp->op = PS_ODD; sp->is_bool = 1; return 1; }
        if ((ps_has_word_ci(b, "positive") || ps_has_word_ci(b, "greater than zero")) && !ps_has_word_ci(b, "less")) {
            sp->op = PS_POS; sp->is_bool = 1; return 1;
        }
        if (ps_has_word_ci(b, "negative")) { sp->op = PS_NEG_P; sp->is_bool = 1; return 1; }

        /* Unary shapes */
        if (ps_has_word_ci(b, "square") || ps_has_word_ci(b, "squared")) { sp->op = PS_SQ; return 1; }
        if (ps_has_word_ci(b, "absolute")) { sp->op = PS_ABS; return 1; }
        if (ps_has_word_ci(b, "negation") || ps_has_word_ci(b, "negate")) { sp->op = PS_NEG; return 1; }

        /* Comparison predicates expressed with words (two parameters) */
        if (sp->nparams >= 2) {
            u32 cw = 0;
            if (ps_has_word_ci(b, "less than or equal") || ps_has_word_ci(b, "at most")) cw = PS_CMP_LE;
            else if (ps_has_word_ci(b, "less than")) cw = PS_CMP_LT;
            else if (ps_has_word_ci(b, "greater than or equal") || ps_has_word_ci(b, "at least")) cw = PS_CMP_GE;
            else if (ps_has_word_ci(b, "greater than")) cw = PS_CMP_GT;
            if (cw) {
                ps_copy(sp->expr, sizeof sp->expr, sp->params[0]);
                ps_copy(sp->rhs, sizeof sp->rhs, sp->params[1]);
                sp->op = cw; sp->is_bool = 1;
                return 1;
            }
        }

    }
    return 0;
}

/* Internal C evaluation of PsSpec on typed test vectors. */
static int ps_oracle_scalar(PsSpec *sp, const i64 *in, i64 *out) {
    const char *p0 = sp->nparams > 0 ? sp->params[0] : "x";
    (void)p0;
    switch (sp->op) {
    case PS_ADD: return sp->nparams >= 2 ? (*out = in[0] + in[1], 1) : 0;
    case PS_SUB: return sp->nparams >= 2 ? (*out = in[0] - in[1], 1) : 0;
    case PS_MUL: return sp->nparams >= 2 ? (*out = in[0] * in[1], 1) : 0;
    case PS_DIV: if (sp->nparams < 2 || !in[1]) return 0; *out = in[0] / in[1]; return 1;
    case PS_MOD: if (sp->nparams < 2 || !in[1]) return 0; *out = in[0] % in[1]; return 1;
    case PS_SQ: *out = in[0] * in[0]; return 1;
    case PS_ABS: *out = in[0] < 0 ? -in[0] : in[0]; return 1;
    case PS_NEG: *out = -in[0]; return 1;
    case PS_INC: *out = in[0] + 1; return 1;
    case PS_DEC: *out = in[0] - 1; return 1;
    case PS_EVEN: *out = (in[0] % 2 == 0) ? 1 : 0; return 1;
    case PS_ODD: *out = (in[0] % 2 != 0) ? 1 : 0; return 1;
    case PS_POS: *out = in[0] > 0 ? 1 : 0; return 1;
    case PS_NEG_P: *out = in[0] < 0 ? 1 : 0; return 1;
    case PS_ZERO_P: *out = in[0] == 0 ? 1 : 0; return 1;
    case PS_CMP_LT: *out = in[0] < in[1] ? 1 : 0; return 1;
    case PS_CMP_LE: *out = in[0] <= in[1] ? 1 : 0; return 1;
    case PS_CMP_GT: *out = in[0] > in[1] ? 1 : 0; return 1;
    case PS_CMP_GE: *out = in[0] >= in[1] ? 1 : 0; return 1;
    case PS_CMP_EQ: *out = in[0] == in[1] ? 1 : 0; return 1;
    case PS_CMP_NE: *out = in[0] != in[1] ? 1 : 0; return 1;
    case PS_SCALAR_EXPR:
        if (sp->expr[0]) {
            return eval_scalar_expr(sp, sp->expr, in, out) == PYS_OK;
        }
        return 0;
    default: return 0;
    }
}

/* Emit clean Python body for a recognized spec. Returns 1 on success. */
static int ps_emit_python(PsSpec *sp, char *out, u32 cap) {
    u32 n = 0;
    out[0] = 0;
    if (sp->op == PS_SCALAR_EXPR) {
        const char *names[PS_PARAMS];
        ps_names(sp, names);
        return gv3_py_scalar_emit(sp->name, names, sp->nparams, sp->expr, out, cap);
    }
    ps_cat(out, cap, &n, "def ");
    ps_cat(out, cap, &n, sp->name);
    ps_cat(out, cap, &n, "(");
    for (u32 i = 0; i < sp->nparams; i++) {
        if (i) ps_cat(out, cap, &n, ", ");
        ps_cat(out, cap, &n, sp->params[i]);
    }
    ps_cat(out, cap, &n, "):\n    return ");
    {
        const char *p0 = sp->nparams > 0 ? sp->params[0] : "x";
        const char *p1 = sp->nparams > 1 ? sp->params[1] : "y";
        switch (sp->op) {
        case PS_REV_SEQ:
            ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, "[::-1]"); break;
        case PS_MAX_LIST:
            ps_cat(out, cap, &n, "max("); ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, ")"); break;
        case PS_MIN_LIST:
            ps_cat(out, cap, &n, "min("); ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, ")"); break;
        case PS_SUM_LIST:
            ps_cat(out, cap, &n, "sum("); ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, ")"); break;
        case PS_LEN_LIST:
            ps_cat(out, cap, &n, "len("); ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, ")"); break;
        case PS_EVEN:
            ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, " % 2 == 0"); break;
        case PS_ODD:
            ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, " % 2 != 0"); break;
        case PS_POS:
            ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, " > 0"); break;
        case PS_NEG_P:
            ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, " < 0"); break;
        case PS_SQ:
            ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, " * "); ps_cat(out, cap, &n, p0); break;
        case PS_NEG:
            ps_cat(out, cap, &n, "-"); ps_cat(out, cap, &n, p0); break;
        case PS_ABS:
            ps_cat(out, cap, &n, "abs("); ps_cat(out, cap, &n, p0); ps_cat(out, cap, &n, ")"); break;
        case PS_CMP_LT:
            ps_cat(out, cap, &n, sp->expr[0] ? sp->expr : p0); ps_cat(out, cap, &n, " < ");
            ps_cat(out, cap, &n, sp->rhs[0] ? sp->rhs : p1); break;
        case PS_CMP_LE:
            ps_cat(out, cap, &n, sp->expr[0] ? sp->expr : p0); ps_cat(out, cap, &n, " <= ");
            ps_cat(out, cap, &n, sp->rhs[0] ? sp->rhs : p1); break;
        case PS_CMP_GT:
            ps_cat(out, cap, &n, sp->expr[0] ? sp->expr : p0); ps_cat(out, cap, &n, " > ");
            ps_cat(out, cap, &n, sp->rhs[0] ? sp->rhs : p1); break;
        case PS_CMP_GE:
            ps_cat(out, cap, &n, sp->expr[0] ? sp->expr : p0); ps_cat(out, cap, &n, " >= ");
            ps_cat(out, cap, &n, sp->rhs[0] ? sp->rhs : p1); break;
        case PS_CMP_EQ:
            ps_cat(out, cap, &n, sp->expr[0] ? sp->expr : p0); ps_cat(out, cap, &n, " == ");
            ps_cat(out, cap, &n, sp->rhs[0] ? sp->rhs : p1); break;
        case PS_CMP_NE:
            ps_cat(out, cap, &n, sp->expr[0] ? sp->expr : p0); ps_cat(out, cap, &n, " != ");
            ps_cat(out, cap, &n, sp->rhs[0] ? sp->rhs : p1); break;
        default:
            if (sp->op == PS_SCALAR_EXPR && sp->expr[0]) ps_cat(out, cap, &n, sp->expr);
            else return 0;
        }
    }
    if (n + 1 >= cap) { out[0] = 0; return 0; }
    ps_cat(out, cap, &n, "\n");
    return n > 10;
}

/* Internal bounded candidate checks. For scalar expressions, sample the
   checked parser/evaluator; domain failures such as division by zero are
   distinct from syntactic failure. This is not an independent execution of
   the generated Python; tests/genesis_py_scalar_portable.py exercises the
   exact scalar implementation against Python separately. Existing list
   lowering remains structural only and is not independently certified. */
static int ps_verify_internal(PsSpec *sp) {
    if (sp->op != PS_SCALAR_EXPR) {
        if ((sp->op >= PS_CMP_LT && sp->op <= PS_CMP_NE) ||
            (sp->op >= PS_ADD && sp->op <= PS_MOD)) {
            if (sp->nparams != 2) return 0;
        } else if (sp->nparams != 1) return 0;
    }
    if (sp->op == PS_MAX_LIST || sp->op == PS_MIN_LIST || sp->op == PS_SUM_LIST || sp->op == PS_REV_SEQ || sp->op == PS_LEN_LIST)
        return 1; /* existing structural check, not a behavioral proof */
    {
        i64 cases[8][PS_PARAMS] = {
            {0,0,0,0}, {1,1,1,1}, {2,3,4,5}, {-4,9,-2,3},
            {5,-7,2,-3}, {12,5,1,2}, {-7,-3,1,4}, {7,2,3,4}
        };
        u32 valid = 0;
        for (u32 c = 0; c < 8; ++c) {
            i64 a = 0;
            if (sp->op == PS_SCALAR_EXPR) {
                int status = eval_scalar_expr(sp, sp->expr, cases[c], &a);
                if (status == PYS_SYNTAX) return 0;
                if (status == PYS_OK) ++valid;
            } else {
                if (!ps_oracle_scalar(sp, cases[c], &a)) return 0;
                ++valid;
            }
        }
        return valid >= 2;
    }
}

/* Also cross-verify arithmetic specs through AixdIr IR emission to prove language-synth reachability. */
static int ps_crosscheck_aixd(PsSpec *sp) {
    AixdIr ir;
    if (sp->op != PS_ADD && sp->op != PS_SUB && sp->op != PS_MUL && sp->op != PS_SQ) return 1;
    if (gv3_aixd_init(&ir) != SEM_OK) return 0;
    {
        int p0 = gv3_aixd_param(&ir, sp->params[0], AIXD_TY_I64, -1);
        int p1 = -1, body = -1, fn = -1;
        if (p0 < 0) return 0;
        if (sp->nparams > 1) {
            p1 = gv3_aixd_param(&ir, sp->params[1], AIXD_TY_I64, p0); /* linked via c */
            if (p1 < 0 || gv3_aixd_set_c(&ir, p0, p1) != SEM_OK) return 0;
        }
        if (sp->op == PS_ADD) {
            int a = gv3_aixd_var(&ir, sp->params[0], AIXD_TY_I64);
            int b = gv3_aixd_var(&ir, sp->params[1], AIXD_TY_I64);
            body = gv3_aixd_binary(&ir, AIXD_OP_ADD, a, b, AIXD_TY_I64);
        } else if (sp->op == PS_SUB) {
            int a = gv3_aixd_var(&ir, sp->params[0], AIXD_TY_I64);
            int b = gv3_aixd_var(&ir, sp->params[1], AIXD_TY_I64);
            body = gv3_aixd_binary(&ir, AIXD_OP_SUB, a, b, AIXD_TY_I64);
        } else if (sp->op == PS_MUL) {
            int a = gv3_aixd_var(&ir, sp->params[0], AIXD_TY_I64);
            int b = gv3_aixd_var(&ir, sp->params[1], AIXD_TY_I64);
            body = gv3_aixd_binary(&ir, AIXD_OP_MUL, a, b, AIXD_TY_I64);
        } else {
            int a = gv3_aixd_var(&ir, sp->params[0], AIXD_TY_I64);
            int b = gv3_aixd_var(&ir, sp->params[0], AIXD_TY_I64);
            body = gv3_aixd_binary(&ir, AIXD_OP_MUL, a, b, AIXD_TY_I64);
        }
        if (body < 0) return 0;
        body = gv3_aixd_return(&ir, body, -1);
        fn = gv3_aixd_fn(&ir, sp->name, AIXD_TY_I64, p0, body);
        if (fn < 0 || gv3_aixd_typecheck(&ir) != SEM_OK) return 0;
        {
            i64 inputs[2][2] = {{2, 3}, {-5, 7}};
            for (u32 i = 0; i < 2; i++) {
                i64 got = 0;
                i64 arg1 = inputs[i][0], arg2 = sp->nparams > 1 ? inputs[i][1] : 0;
                /* evaluate using scalar args */
                AixdVal av[2], ov;
                av[0].ty = AIXD_TY_I64; av[0].i = arg1; av[0].fbits = 0; av[0].handle = 0;
                av[1].ty = AIXD_TY_I64; av[1].i = arg2; av[1].fbits = 0; av[1].handle = 0;
                if (gv3_aixd_eval(&ir, 0, av, sp->nparams > 1 ? 2 : 1, &ov) != SEM_OK) return 0;
                got = ov.i;
                {
                    i64 exp = 0;
                    i64 ins[2]; ins[0] = arg1; ins[1] = arg2;
                    if (sp->op == PS_ADD) exp = arg1 + arg2;
                    else if (sp->op == PS_SUB) exp = arg1 - arg2;
                    else if (sp->op == PS_MUL) exp = arg1 * arg2;
                    else exp = arg1 * arg1;
                    (void)ins;
                    if (got != exp) return 0;
                }
            }
        }
    }
    return 1;
}

int gv3_py_synth_nl(const char *query, char *out, u32 cap, char *why, u32 wcap) {
    PsSpec sp;
    if (out && cap) out[0] = 0;
    if (why && wcap) why[0] = 0;
    if (!query || !out || cap < 64) return 0;
    /* Must be a programming synthesis request (def/function/python) — never intercept ordinary math Q&A. */
    if (!ps_has_word_ci(query, "function") && !ps_has_word_ci(query, "python") &&
        !ps_has_word_ci(query, "program") && !ps_has_word_ci(query, "def") &&
        !ps_has_word_ci(query, "implement") && !ps_has_word_ci(query, "synthesize")) {
        return 0;
    }
    if (!ps_recognize(query, &sp)) {
        if (why && wcap) ps_copy(why, wcap, "function specification is outside the bounded Python synthesis subset");
        return 0;
    }
    if (!ps_verify_internal(&sp) || !ps_crosscheck_aixd(&sp)) {
        if (why && wcap) ps_copy(why, wcap, "candidate synthesis failed bounded internal checks");
        return 0;
    }
    if (!ps_emit_python(&sp, out, cap)) {
        if (why && wcap) ps_copy(why, wcap, "Python emission failed");
        return 0;
    }
    return 1;
}

int gv3_py_synth_selftest(char *report, u32 rcap) {
    static const char *const prompts[] = {
        "Write a Python function calc_alpha(u, v) that returns u - v.",
        "Write a Python function sqr_value(k) that returns k * k.",
        "Write a Python function big_arr(arr) that returns the maximum value in the non-empty list arr.",
        "Write a Python function flip_text(txt) that returns txt reversed.",
        "Write a Python function is_odd_int(m) that returns True if m is odd, otherwise False.",
        "Write a Python function gt_zero(q) that returns True if q is positive, otherwise False.",
        "Write a Python function affine(a, B) that Returns 2*a + B.",
        "Write a Python function grouped(a, B) that returns (a + B) * 2.",
        "Write a Python function quotient(a, B) that returns a // B.",
        "Write a Python function remainder(a, B) that returns a % B.",
        "Write a Python function eq_int(a, B) that returns a == B.",
        "Write a Python function bad(a, B) that returns a / B.",
        "Write a Python function bad(a, B) that returns a + B if a is negative, otherwise B.",
        "Write a Python function bad(a, a) that returns a + 1.",
        "Write a Python function bad(a,,B) that returns a + B.",
        "Write a Python function bad(a, B that returns a + B."
    };
    static const char *const expected[] = {
        "def calc_alpha(u, v):\n    return u - v\n",
        "def sqr_value(k):\n    return k * k\n",
        "def big_arr(arr):\n    return max(arr)\n",
        "def flip_text(txt):\n    return txt[::-1]\n",
        "def is_odd_int(m):\n    return m % 2 != 0\n",
        "def gt_zero(q):\n    return q > 0\n",
        "def affine(a, B):\n    return 2*a + B\n",
        "def grouped(a, B):\n    return (a + B) * 2\n",
        "def quotient(a, B):\n    return a // B\n",
        "def remainder(a, B):\n    return a % B\n",
        "def eq_int(a, B):\n    return a == B\n",
        0,0,0,0,0
    };
    u32 pass=0, n=0;
    const u32 count=(u32)(sizeof prompts / sizeof prompts[0]);
    char buf[1024], why[128];
    if (!report || rcap < 128) return 0;
    report[0]=0;
    for (u32 i=0;i<count;++i) {
        int rc=gv3_py_synth_nl(prompts[i],buf,sizeof buf,why,sizeof why);
        int ok=expected[i] ? (rc && pys_equal(buf,expected[i])) : (!rc && !buf[0]);
        if (ok) ++pass;
        ps_cat(report,rcap,&n,ok ? "case ok: " : "case fail: ");
        ps_cat(report,rcap,&n,prompts[i]);
        ps_cat(report,rcap,&n,"\n");
    }
    /* Retain the existing marker. Write nothing out of bounds if the caller
       provides a smaller report buffer. */
    {
        char marker[24]="PY_SYNTH_SELFTEST=0\n";
        marker[18]=(pass==count) ? '1' : '0';
        if (n + ps_len(marker) >= rcap) { n=0; report[0]=0; }
        ps_cat(report,rcap,&n,marker);
    }
    return pass==count;
}
