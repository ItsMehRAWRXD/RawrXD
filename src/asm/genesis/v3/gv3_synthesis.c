/* Specification-driven synthesis: parse NL/structured specs into IR, then emit. */
#include "gv3_synthesis.h"

#define SYN_EX_MAX 8
#define SYN_TOK_MAX 160
#define SYN_POOL 10

typedef struct { i64 in[4]; i64 out; u32 arity; } SynEx;

typedef struct {
    char text[SEM_WORD];
    i64 num;
    u32 is_num;
} SynTok;

typedef struct {
    const char *spec;
    SynTok tok[SYN_TOK_MAX];
    u32 ntok;
    u32 lang, rty, nparam, arity;
    char fname[SEM_WORD];
    char pname[SYN_PARAM_MAX][SEM_WORD];
    u32 ptype[SYN_PARAM_MAX];
    u32 used[SYN_TOK_MAX];
    u32 op, nops, ops[SYN_FN_MAX];
    int have_op;
    int unknown;
    int saw_sig;
} SynSpec;

enum {
    OP_NONE = 0, OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD, OP_MIN, OP_MAX, OP_ABS,
    OP_SQUARE, OP_NEG, OP_FACT, OP_SUMTO, OP_EQ, OP_LT, OP_GT, OP_LE, OP_GE, OP_NE,
    OP_IDENT
};

int syn_prog_init(SynProg *p) {
    if (!p) return SEM_INVALID;
    gv_zero(p, sizeof *p);
    p->body = -1;
    p->rty = SYN_TY_INT;
    p->lang = SYN_LANG_C;
    p->fname[0] = 0;
    return SEM_OK;
}
int syn_node(SynProg *p, u32 kind, u32 op, i64 num, int a, int b, const char *name, u32 ty) {
    SynNode *n;
    if (!p || p->count >= SYN_NODE_MAX) return -1;
    n = &p->node[p->count];
    gv_zero(n, sizeof *n);
    n->kind = kind; n->op = op; n->num = num; n->a = a; n->b = b; n->c = -1; n->ty = ty;
    if (name) sem_copy(n->name, SEM_WORD, name);
    return (int)p->count++;
}

static char syn_low(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int syn_id0(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static int syn_id(char c) { return syn_id0(c) || (c >= '0' && c <= '9'); }
static int syn_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'; }

static int syn_tok_add(SynSpec *s, const char *t, i64 num, u32 is_num) {
    if (s->ntok >= SYN_TOK_MAX) return 0;
    sem_copy(s->tok[s->ntok].text, SEM_WORD, t);
    s->tok[s->ntok].num = num;
    s->tok[s->ntok].is_num = is_num;
    s->ntok++;
    return 1;
}
static int syn_tokenize(SynSpec *s, const char *spec) {
    u32 i = 0, k;
    char buf[SEM_WORD];
    i64 v;
    s->ntok = 0;
    while (spec[i]) {
        while (spec[i] && syn_space(spec[i])) i++;
        if (!spec[i]) break;
        if (spec[i] == '-' && spec[i + 1] >= '0' && spec[i + 1] <= '9') {
            k = 0; buf[k++] = spec[i++];
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1 < SEM_WORD) buf[k++] = spec[i++];
            buf[k] = 0;
            if (!sem_parse_i64(buf, &v) || !syn_tok_add(s, buf, v, 1)) return 0;
            continue;
        }
        if (spec[i] >= '0' && spec[i] <= '9') {
            k = 0;
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1 < SEM_WORD) buf[k++] = spec[i++];
            buf[k] = 0;
            if (!sem_parse_i64(buf, &v) || !syn_tok_add(s, buf, v, 1)) return 0;
            continue;
        }
        if (syn_id0(spec[i])) {
            k = 0;
            while (syn_id(spec[i]) && k + 1 < SEM_WORD) buf[k++] = syn_low(spec[i++]);
            while (syn_id(spec[i])) i++;
            buf[k] = 0;
            if (!syn_tok_add(s, buf, 0, 0)) return 0;
            continue;
        }
        if (spec[i] == '-' && spec[i + 1] == '>') { if (!syn_tok_add(s, "->", 0, 0)) return 0; i += 2; continue; }
        if (spec[i] == '=' && spec[i + 1] == '>') { if (!syn_tok_add(s, "=>", 0, 0)) return 0; i += 2; continue; }
        buf[0] = spec[i]; buf[1] = 0;
        if (!syn_tok_add(s, buf, 0, 0)) return 0;
        i++;
    }
    return 1;
}

static int syn_ieq_tok(const SynSpec *s, u32 i, const char *w) {
    return i < s->ntok && sem_ieq(s->tok[i].text, w);
}
static void syn_mark(SynSpec *s, u32 i) { if (i < s->ntok) s->used[i] = 1; }
static int syn_find_word(const SynSpec *s, const char *w) {
    u32 i;
    for (i = 0; i < s->ntok; i++) if (syn_ieq_tok(s, i, w)) return (int)i;
    return -1;
}
static int syn_has_raw(const char *spec, const char *needle) {
    u32 i, j;
    if (!spec || !needle) return 0;
    for (i = 0; spec[i]; i++) {
        for (j = 0; needle[j]; j++) {
            if (syn_low(spec[i + j]) != needle[j]) break;
        }
        if (!needle[j]) return 1;
    }
    return 0;
}

static int syn_stop(const char *w) {
    return sem_ieq(w, "a") || sem_ieq(w, "an") || sem_ieq(w, "the") || sem_ieq(w, "that") ||
           sem_ieq(w, "which") || sem_ieq(w, "to") || sem_ieq(w, "of") || sem_ieq(w, "and") ||
           sem_ieq(w, "with") || sem_ieq(w, "please") || sem_ieq(w, "write") || sem_ieq(w, "implement") ||
           sem_ieq(w, "create") || sem_ieq(w, "make") || sem_ieq(w, "give") || sem_ieq(w, "me") ||
           sem_ieq(w, "function") || sem_ieq(w, "procedure") || sem_ieq(w, "fn") || sem_ieq(w, "method") ||
           sem_ieq(w, "code") || sem_ieq(w, "program") || sem_ieq(w, "returns") || sem_ieq(w, "return") ||
           sem_ieq(w, "returning") || sem_ieq(w, "given") || sem_ieq(w, "takes") || sem_ieq(w, "taking") ||
           sem_ieq(w, "receives") || sem_ieq(w, "argument") || sem_ieq(w, "arguments") ||
           sem_ieq(w, "parameter") || sem_ieq(w, "parameters") || sem_ieq(w, "input") ||
           sem_ieq(w, "inputs") || sem_ieq(w, "value") || sem_ieq(w, "values") ||
           sem_ieq(w, "number") || sem_ieq(w, "numbers") || sem_ieq(w, "named") || sem_ieq(w, "name") ||
           sem_ieq(w, "called") || sem_ieq(w, "compute") || sem_ieq(w, "calculate") ||
           sem_ieq(w, "produce") || sem_ieq(w, "yield") || sem_ieq(w, "its") || sem_ieq(w, "their") ||
           sem_ieq(w, "from") || sem_ieq(w, "for") || sem_ieq(w, "in") || sem_ieq(w, "on") ||
           sem_ieq(w, "by") || sem_ieq(w, "as") || sem_ieq(w, "is") || sem_ieq(w, "be") ||
           sem_ieq(w, "will") || sem_ieq(w, "should") || sem_ieq(w, "must") || sem_ieq(w, "using") ||
           sem_ieq(w, "via") || sem_ieq(w, "into") || sem_ieq(w, "onto") || sem_ieq(w, "than") ||
           sem_ieq(w, "then") || sem_ieq(w, "else") || sem_ieq(w, "if") || sem_ieq(w, "when") ||
           sem_ieq(w, "lang") || sem_ieq(w, "language") || sem_ieq(w, "ret") || sem_ieq(w, "params") ||
           sem_ieq(w, "param") || sem_ieq(w, "body") || sem_ieq(w, "op") || sem_ieq(w, "signature") ||
           sem_ieq(w, "examples") || sem_ieq(w, "example") || sem_ieq(w, "train") ||
           sem_ieq(w, "holdout") || sem_ieq(w, "check") || sem_ieq(w, "verify") ||
           sem_ieq(w, "helper") || sem_ieq(w, "evaluate") || sem_ieq(w, "first") ||
           sem_ieq(w, "second") || sem_ieq(w, "third") || sem_ieq(w, "original") ||
           sem_ieq(w, "compilable") || sem_ieq(w, "source") ||
           sem_ieq(w, "module") || sem_ieq(w, "functions") || sem_ieq(w, "procedures") ||
           sem_ieq(w, "methods") || sem_ieq(w, "library") || sem_ieq(w, "unit") ||
           sem_ieq(w, "plus") || sem_ieq(w, "both") || sem_ieq(w, "each") ||
           sem_ieq(w, "several") || sem_ieq(w, "multiple") || sem_ieq(w, "together") ||
           sem_ieq(w, "containing") || sem_ieq(w, "contains") || sem_ieq(w, "including") ||
           sem_ieq(w, "even") || sem_ieq(w, "odd") || sem_ieq(w, "positive") ||
           sem_ieq(w, "negative") || sem_ieq(w, "nonzero") || sem_ieq(w, "letters") ||
           sem_ieq(w, "characters") || sem_ieq(w, "chars") || sem_ieq(w, "text") ||
           sem_ieq(w, "word") || sem_ieq(w, "words") || sem_ieq(w, "sequence") ||
           sem_ieq(w, "sequences") || sem_ieq(w, "collection") || sem_ieq(w, "collections") ||
           sem_ieq(w, "items") || sem_ieq(w, "elements") || sem_ieq(w, "among") ||
           sem_ieq(w, "reverse") || sem_ieq(w, "reversed") || sem_ieq(w, "reversing") ||
           sem_ieq(w, "filter") || sem_ieq(w, "filters") || sem_ieq(w, "filtering") ||
           sem_ieq(w, "count") || sem_ieq(w, "counts") || sem_ieq(w, "counting") ||
           sem_ieq(w, "keep") || sem_ieq(w, "keeping") || sem_ieq(w, "retain") ||
           sem_ieq(w, "largest") || sem_ieq(w, "smallest") || sem_ieq(w, "greatest");
}
static int syn_type_word(const char *w, u32 *ty) {
    if (sem_ieq(w, "int") || sem_ieq(w, "ints") || sem_ieq(w, "integer") || sem_ieq(w, "integers")) {
        *ty = SYN_TY_INT; return 1;
    }
    if (sem_ieq(w, "i64")) { *ty = SYN_TY_I64; return 1; }
    if (sem_ieq(w, "long")) { *ty = SYN_TY_LONG; return 1; }
    if (sem_ieq(w, "u32") || sem_ieq(w, "unsigned")) { *ty = SYN_TY_U32; return 1; }
    return 0;
}
static int syn_banned(const char *w) {
    return sem_ieq(w, "python") || sem_ieq(w, "python3") || sem_ieq(w, "javascript") ||
           sem_ieq(w, "js") || sem_ieq(w, "java") || sem_ieq(w, "rust") ||
           sem_ieq(w, "ruby") || sem_ieq(w, "php") || sem_ieq(w, "typescript") ||
           sem_ieq(w, "ts") || sem_ieq(w, "golang") || sem_ieq(w, "csharp") ||
           sem_ieq(w, "kotlin") || sem_ieq(w, "swift") || sem_ieq(w, "lua") ||
           sem_ieq(w, "perl") || sem_ieq(w, "haskell") || sem_ieq(w, "scala") ||
           sem_ieq(w, "dart") || sem_ieq(w, "zig") || sem_ieq(w, "julia") ||
           sem_ieq(w, "groovy") || sem_ieq(w, "powershell") || sem_ieq(w, "bash") ||
           sem_ieq(w, "glsl") || sem_ieq(w, "hlsl") || sem_ieq(w, "cuda") ||
           sem_ieq(w, "wasm") || sem_ieq(w, "nim") || sem_ieq(w, "ocaml") ||
           sem_ieq(w, "erlang") || sem_ieq(w, "elixir") || sem_ieq(w, "matlab") ||
           sem_ieq(w, "fortran") || sem_ieq(w, "cobol") || sem_ieq(w, "lisp") ||
           sem_ieq(w, "scheme") || sem_ieq(w, "verilog") || sem_ieq(w, "vhdl") ||
           sem_ieq(w, "nodejs") || sem_ieq(w, "node") ||
           sem_ieq(w, "array") || sem_ieq(w, "arrays") || sem_ieq(w, "string") ||
           sem_ieq(w, "strings") || sem_ieq(w, "pointer") || sem_ieq(w, "pointers") ||
           sem_ieq(w, "malloc") || sem_ieq(w, "file") || sem_ieq(w, "files") ||
           sem_ieq(w, "socket") || sem_ieq(w, "thread") || sem_ieq(w, "sort") ||
           sem_ieq(w, "quicksort") || sem_ieq(w, "mergesort") || sem_ieq(w, "hash") ||
           sem_ieq(w, "hashmap") || sem_ieq(w, "json") || sem_ieq(w, "xml") ||
           sem_ieq(w, "class") || sem_ieq(w, "classes") || sem_ieq(w, "template") ||
           sem_ieq(w, "vector") || sem_ieq(w, "list") || sem_ieq(w, "matrix") ||
           sem_ieq(w, "float") || sem_ieq(w, "double") || sem_ieq(w, "struct") ||
           sem_ieq(w, "structs") || sem_ieq(w, "union") || sem_ieq(w, "object") ||
           sem_ieq(w, "interface") ||
           sem_ieq(w, "heap") || sem_ieq(w, "network") || sem_ieq(w, "http") ||
           sem_ieq(w, "sql") || sem_ieq(w, "recursive") || sem_ieq(w, "recursion") ||
           sem_ieq(w, "unrestricted") || sem_ieq(w, "kernel") || sem_ieq(w, "driver") ||
           sem_ieq(w, "window") || sem_ieq(w, "gui") || sem_ieq(w, "shader") ||
           sem_ieq(w, "shaders");
}
static int syn_seq_noun(const char *w) {
    return sem_ieq(w, "string") || sem_ieq(w, "strings") || sem_ieq(w, "array") ||
           sem_ieq(w, "arrays") || sem_ieq(w, "list") || sem_ieq(w, "lists");
}
static int syn_unsupported_lang(const SynSpec *sp) {
    u32 i;
    if (syn_has_raw(sp->spec, "python") || syn_has_raw(sp->spec, "javascript") ||
        syn_has_raw(sp->spec, "typescript") || syn_has_raw(sp->spec, "shader"))
        return 1;
    for (i = 0; i < sp->ntok; i++) {
        if (syn_banned(sp->tok[i].text) &&
            (sem_ieq(sp->tok[i].text, "python") || sem_ieq(sp->tok[i].text, "python3") ||
             sem_ieq(sp->tok[i].text, "javascript") || sem_ieq(sp->tok[i].text, "js") ||
             sem_ieq(sp->tok[i].text, "java") || sem_ieq(sp->tok[i].text, "rust") ||
             sem_ieq(sp->tok[i].text, "ruby") || sem_ieq(sp->tok[i].text, "php") ||
             sem_ieq(sp->tok[i].text, "typescript") || sem_ieq(sp->tok[i].text, "ts") ||
             sem_ieq(sp->tok[i].text, "golang") || sem_ieq(sp->tok[i].text, "csharp") ||
             sem_ieq(sp->tok[i].text, "kotlin") || sem_ieq(sp->tok[i].text, "swift") ||
             sem_ieq(sp->tok[i].text, "lua") || sem_ieq(sp->tok[i].text, "perl") ||
             sem_ieq(sp->tok[i].text, "haskell") || sem_ieq(sp->tok[i].text, "scala") ||
             sem_ieq(sp->tok[i].text, "dart") || sem_ieq(sp->tok[i].text, "zig") ||
             sem_ieq(sp->tok[i].text, "shader") || sem_ieq(sp->tok[i].text, "shaders") ||
             sem_ieq(sp->tok[i].text, "glsl") || sem_ieq(sp->tok[i].text, "hlsl") ||
             sem_ieq(sp->tok[i].text, "cuda") || sem_ieq(sp->tok[i].text, "wasm")))
            return 1;
        if (syn_ieq_tok(sp, i, "c") && i + 1 < sp->ntok && sem_eq(sp->tok[i + 1].text, "#"))
            return 1;
    }
    return 0;
}
static u32 syn_op_word(const char *w) {
    if (sem_ieq(w, "add") || sem_ieq(w, "adds") || sem_ieq(w, "adding") || sem_ieq(w, "sum") ||
        sem_ieq(w, "plus") || sem_ieq(w, "addition")) return OP_ADD;
    if (sem_ieq(w, "subtract") || sem_ieq(w, "subtracts") || sem_ieq(w, "minus") ||
        sem_ieq(w, "difference") || sem_ieq(w, "sub")) return OP_SUB;
    if (sem_ieq(w, "multiply") || sem_ieq(w, "multiplies") || sem_ieq(w, "product") ||
        sem_ieq(w, "times") || sem_ieq(w, "mul")) return OP_MUL;
    if (sem_ieq(w, "divide") || sem_ieq(w, "divides") || sem_ieq(w, "quotient") || sem_ieq(w, "div")) return OP_DIV;
    if (sem_ieq(w, "remainder") || sem_ieq(w, "modulo") || sem_ieq(w, "mod")) return OP_MOD;
    if (sem_ieq(w, "min") || sem_ieq(w, "minimum") || sem_ieq(w, "smaller") || sem_ieq(w, "lesser") ||
        sem_ieq(w, "smallest")) return OP_MIN;
    if (sem_ieq(w, "max") || sem_ieq(w, "maximum") || sem_ieq(w, "larger") || sem_ieq(w, "bigger") ||
        sem_ieq(w, "greater") || sem_ieq(w, "largest") || sem_ieq(w, "greatest"))
        return OP_MAX;
    if (sem_ieq(w, "abs") || sem_ieq(w, "absolute")) return OP_ABS;
    if (sem_ieq(w, "square") || sem_ieq(w, "squared")) return OP_SQUARE;
    if (sem_ieq(w, "negate") || sem_ieq(w, "negation") || sem_ieq(w, "opposite")) return OP_NEG;
    if (sem_ieq(w, "factorial") || sem_ieq(w, "fact")) return OP_FACT;
    if (sem_ieq(w, "identity") || sem_ieq(w, "itself")) return OP_IDENT;
    if (sem_ieq(w, "equal") || sem_ieq(w, "equals") || sem_ieq(w, "equality")) return OP_EQ;
    return OP_NONE;
}
static u32 syn_arity_word(const SynSpec *s, u32 i) {
    if (s->tok[i].is_num) {
        if (s->tok[i].num == 1) return 1;
        if (s->tok[i].num == 2) return 2;
        if (s->tok[i].num == 3) return 3;
        if (s->tok[i].num == 4) return 4;
        return 0;
    }
    if (sem_ieq(s->tok[i].text, "one") || sem_ieq(s->tok[i].text, "unary") || sem_ieq(s->tok[i].text, "single")) return 1;
    if (sem_ieq(s->tok[i].text, "two") || sem_ieq(s->tok[i].text, "binary") || sem_ieq(s->tok[i].text, "pair")) return 2;
    if (sem_ieq(s->tok[i].text, "three") || sem_ieq(s->tok[i].text, "ternary")) return 3;
    if (sem_ieq(s->tok[i].text, "four")) return 4;
    return 0;
}

static int ir_num(SynProg *p, i64 v) { return syn_node(p, SYN_NUM, 0, v, -1, -1, 0, 0); }
static int ir_var(SynProg *p, const char *name) { return syn_node(p, SYN_VAR, 0, 0, -1, -1, name, 0); }
static int ir_bin(SynProg *p, u32 op, int a, int b) { return syn_node(p, SYN_BIN, op, 0, a, b, 0, 0); }
static int ir_cmp(SynProg *p, u32 op, int a, int b) { return syn_node(p, SYN_CMP, op, 0, a, b, 0, 0); }
static int ir_un(SynProg *p, u32 op, int a) { return syn_node(p, SYN_UN, op, 0, a, -1, 0, 0); }
static int ir_ret(SynProg *p, int e) { return syn_node(p, SYN_RET, 0, 0, e, -1, 0, 0); }
static int ir_decl(SynProg *p, const char *name, int init, u32 ty) {
    return syn_node(p, SYN_DECL, 0, 0, init, -1, name, ty);
}
static int ir_assign(SynProg *p, const char *name, int e) {
    return syn_node(p, SYN_ASSIGN, 0, 0, e, -1, name, 0);
}
static int ir_if(SynProg *p, int cond, int th, int el) {
    return syn_node(p, SYN_IF, 0, (i64)el, cond, th, 0, 0);
}
static int ir_while(SynProg *p, int cond, int body) {
    return syn_node(p, SYN_WHILE, 0, 0, cond, body, 0, 0);
}
static int ir_seq2(SynProg *p, int a, int b) {
    int s;
    if (a < 0) return b;
    if (b < 0) return a;
    p->node[a].c = b;
    p->node[b].c = -1;
    s = syn_node(p, SYN_SEQ, 0, 0, a, -1, 0, 0);
    return s;
}
static int ir_seqn(SynProg *p, int *st, u32 n) {
    u32 i;
    int seq;
    if (!n) return -1;
    for (i = 0; i + 1 < n; i++) p->node[st[i]].c = st[i + 1];
    p->node[st[n - 1]].c = -1;
    seq = syn_node(p, SYN_SEQ, 0, 0, st[0], -1, 0, 0);
    return seq;
}

static void syn_default_params(SynSpec *sp) {
    u32 i;
    static const char *const dn[] = { "a", "b", "c", "d" };
    if (!sp->nparam) sp->nparam = sp->arity ? sp->arity : 0;
    for (i = 0; i < sp->nparam; i++) {
        if (!sp->pname[i][0]) sem_copy(sp->pname[i], SEM_WORD, dn[i]);
        if (!sp->ptype[i]) sp->ptype[i] = sp->rty;
    }
}
static void syn_default_op_arity(SynSpec *sp) {
    if (sp->arity) return;
    if (sp->op == OP_ABS || sp->op == OP_SQUARE || sp->op == OP_NEG || sp->op == OP_FACT ||
        sp->op == OP_SUMTO || sp->op == OP_IDENT)
        sp->arity = 1;
    else if (sp->have_op) sp->arity = 2;
}

static int syn_parse_lang(SynSpec *sp) {
    u32 i;
    sp->lang = SYN_LANG_C;
    if (syn_has_raw(sp->spec, "c++") || syn_has_raw(sp->spec, "cpp") || syn_has_raw(sp->spec, "cplusplus"))
        sp->lang = SYN_LANG_CPP;
    if (syn_has_raw(sp->spec, "masm") || syn_has_raw(sp->spec, "assembly"))
        sp->lang = SYN_LANG_MASM;
    for (i = 0; i < sp->ntok; i++) {
        if (syn_ieq_tok(sp, i, "masm") || syn_ieq_tok(sp, i, "assembly") || syn_ieq_tok(sp, i, "asm")) {
            sp->lang = SYN_LANG_MASM; syn_mark(sp, i);
        } else if (syn_ieq_tok(sp, i, "cpp") || syn_ieq_tok(sp, i, "cplusplus")) {
            sp->lang = SYN_LANG_CPP; syn_mark(sp, i);
        } else if (syn_ieq_tok(sp, i, "c")) {
            syn_mark(sp, i);
        }
    }
    return 1;
}
static int syn_parse_types(SynSpec *sp) {
    u32 i, ty;
    sp->rty = SYN_TY_INT;
    for (i = 0; i < sp->ntok; i++) {
        if (syn_type_word(sp->tok[i].text, &ty)) {
            sp->rty = ty;
            syn_mark(sp, i);
        }
    }
    return 1;
}
static int syn_valid_name(const char *w) {
    u32 ty;
    if (!w || !w[0] || !syn_id0(w[0])) return 0;
    if (syn_stop(w) || syn_banned(w) || syn_op_word(w) || syn_type_word(w, &ty)) return 0;
    if (sem_ieq(w, "c") || sem_ieq(w, "cpp") || sem_ieq(w, "masm") || sem_ieq(w, "asm")) return 0;
    return 1;
}
static int syn_requested_ident(const char *w) {
    u32 ty;
    if (!w || !w[0] || !syn_id0(w[0])) return 0;
    if (syn_banned(w) || syn_type_word(w, &ty)) return 0;
    if (sem_ieq(w, "c") || sem_ieq(w, "cpp") || sem_ieq(w, "masm") || sem_ieq(w, "asm")) return 0;
    return 1;
}
static int syn_parse_name(SynSpec *sp) {
    u32 i;
    sem_copy(sp->fname, SEM_WORD, "");
    for (i = 0; i + 1 < sp->ntok; i++) {
        if ((syn_ieq_tok(sp, i, "named") || syn_ieq_tok(sp, i, "called") || syn_ieq_tok(sp, i, "name")) &&
            syn_requested_ident(sp->tok[i + 1].text)) {
            sem_copy(sp->fname, SEM_WORD, sp->tok[i + 1].text);
            syn_mark(sp, i); syn_mark(sp, i + 1);
            return 1;
        }
        if ((syn_ieq_tok(sp, i, "function") || syn_ieq_tok(sp, i, "fn") || syn_ieq_tok(sp, i, "procedure")) &&
            syn_valid_name(sp->tok[i + 1].text) && i + 2 < sp->ntok && sem_eq(sp->tok[i + 2].text, "(")) {
            sem_copy(sp->fname, SEM_WORD, sp->tok[i + 1].text);
            syn_mark(sp, i); syn_mark(sp, i + 1);
            return 1;
        }
        if (syn_valid_name(sp->tok[i].text) && sem_eq(sp->tok[i + 1].text, "(")) {
            sem_copy(sp->fname, SEM_WORD, sp->tok[i].text);
            syn_mark(sp, i);
            return 1;
        }
    }
    return 1;
}
static int syn_parse_sig_params(SynSpec *sp) {
    u32 i, n = 0, ty;
    int start = -1;
    sp->saw_sig = 0;
    for (i = 0; i < sp->ntok; i++) if (sem_eq(sp->tok[i].text, "(")) { start = (int)i; break; }
    if (start < 0) return 1;
    sp->saw_sig = 1;
    syn_mark(sp, (u32)start);
    i = (u32)start + 1;
    if (i < sp->ntok && syn_ieq_tok(sp, i, "void")) { syn_mark(sp, i); sp->nparam = 0; sp->arity = 0; return 1; }
    while (i < sp->ntok && !sem_eq(sp->tok[i].text, ")")) {
        if (sem_eq(sp->tok[i].text, ",")) { syn_mark(sp, i); i++; continue; }
        ty = sp->rty;
        if (syn_type_word(sp->tok[i].text, &ty)) { syn_mark(sp, i); i++; }
        if (i >= sp->ntok || !syn_id0(sp->tok[i].text[0]) || n >= SYN_PARAM_MAX) return 0;
        sem_copy(sp->pname[n], SEM_WORD, sp->tok[i].text);
        sp->ptype[n] = ty;
        syn_mark(sp, i);
        n++; i++;
    }
    if (i < sp->ntok && sem_eq(sp->tok[i].text, ")")) syn_mark(sp, i);
    sp->nparam = n;
    sp->arity = n;
    return 1;
}
static int syn_parse_ops(SynSpec *sp) {
    u32 i, op, ar, k, dup;
    sp->have_op = 0;
    sp->op = OP_NONE;
    sp->nops = 0;
    for (i = 0; i < sp->ntok; i++) {
        if (sp->tok[i].is_num) continue;
        op = syn_op_word(sp->tok[i].text);
        if (op == OP_MAX && sem_ieq(sp->tok[i].text, "greater")) {
            /* "greater of" is max; "greater than" is comparison. */
            if (i + 1 < sp->ntok && syn_ieq_tok(sp, i + 1, "than")) op = OP_GT;
        }
        if (!op && (syn_ieq_tok(sp, i, "less") && i + 1 < sp->ntok && syn_ieq_tok(sp, i + 1, "than"))) op = OP_LT;
        if (!op && syn_ieq_tok(sp, i, "sum") && i + 2 < sp->ntok &&
            (syn_ieq_tok(sp, i + 1, "from") || syn_ieq_tok(sp, i + 1, "to") || syn_ieq_tok(sp, i + 1, "upto")))
            op = OP_SUMTO;
        if (!op) continue;
        dup = 0;
        for (k = 0; k < sp->nops; k++) if (sp->ops[k] == op) dup = 1;
        if (!dup) {
            if (sp->nops >= SYN_FN_MAX) return 0;
            sp->ops[sp->nops++] = op;
        }
        sp->have_op = 1;
        sp->op = sp->ops[0];
        syn_mark(sp, i);
        if (op == OP_GT && i + 1 < sp->ntok && syn_ieq_tok(sp, i + 1, "than")) syn_mark(sp, i + 1);
        if (op == OP_LT && i + 1 < sp->ntok && syn_ieq_tok(sp, i + 1, "than")) syn_mark(sp, i + 1);
        if (op == OP_SUMTO) {
            if (i + 1 < sp->ntok) syn_mark(sp, i + 1);
            if (i + 2 < sp->ntok) syn_mark(sp, i + 2);
        }
    }
    for (i = 0; i < sp->ntok; i++) {
        ar = syn_arity_word(sp, i);
        if (ar) { sp->arity = ar; syn_mark(sp, i); }
    }
    return 1;
}
static int syn_scan_banned_unknown(SynSpec *sp) {
    u32 i, ty;
    sp->unknown = 0;
    for (i = 0; i < sp->ntok; i++) {
        const char *w = sp->tok[i].text;
        if (sp->tok[i].is_num || sp->used[i]) continue;
        if (!syn_id0(w[0]) && w[0] != '_') { syn_mark(sp, i); continue; }
        if (syn_banned(w) && !syn_seq_noun(w)) { sp->unknown = 1; return 0; }
        if (syn_stop(w) || syn_op_word(w) || syn_type_word(w, &ty) || syn_arity_word(sp, i) ||
            sem_ieq(w, "c") || sem_ieq(w, "cpp") || sem_ieq(w, "masm") || sem_ieq(w, "asm") ||
            sem_ieq(w, "than") || sem_ieq(w, "less") || sem_ieq(w, "from") || sem_ieq(w, "upto") ||
            syn_seq_noun(w)) {
            syn_mark(sp, i);
            continue;
        }
        if (sp->nparam) {
            u32 k, hit = 0;
            for (k = 0; k < sp->nparam; k++) if (sem_ieq(w, sp->pname[k])) hit = 1;
            if (hit) { syn_mark(sp, i); continue; }
        }
        if (sp->fname[0] && sem_ieq(w, sp->fname)) { syn_mark(sp, i); continue; }
        if ((sem_ieq(w, "that") || sem_ieq(w, "synthesized")) &&
            !(sp->fname[0] && sem_ieq(w, sp->fname))) {
            syn_mark(sp, i);
            continue;
        }
        sp->unknown = 1;
        return 0;
    }
    return 1;
}

static const char *syn_op_fname(u32 op) {
    if (op == OP_ADD) return "add";
    if (op == OP_SUB) return "subtract";
    if (op == OP_MUL) return "multiply";
    if (op == OP_DIV) return "divide";
    if (op == OP_MOD) return "remainder";
    if (op == OP_MIN) return "minimum";
    if (op == OP_MAX) return "maximum";
    if (op == OP_ABS) return "absolute";
    if (op == OP_SQUARE) return "square";
    if (op == OP_NEG) return "negate";
    if (op == OP_FACT) return "factorial";
    if (op == OP_SUMTO) return "sum_to";
    if (op == OP_EQ) return "equal";
    if (op == OP_LT) return "less_than";
    if (op == OP_GT) return "greater_than";
    if (op == OP_IDENT) return "identity";
    return 0;
}
static int syn_masm_reserved(const char *w) {
    return sem_ieq(w, "add") || sem_ieq(w, "sub") || sem_ieq(w, "mul") || sem_ieq(w, "div") ||
           sem_ieq(w, "and") || sem_ieq(w, "or") || sem_ieq(w, "xor") || sem_ieq(w, "not") ||
           sem_ieq(w, "mov") || sem_ieq(w, "cmp") || sem_ieq(w, "jmp") || sem_ieq(w, "ret") ||
           sem_ieq(w, "call") || sem_ieq(w, "push") || sem_ieq(w, "pop") || sem_ieq(w, "neg") ||
           sem_ieq(w, "inc") || sem_ieq(w, "dec") || sem_ieq(w, "lea") || sem_ieq(w, "test") ||
           sem_ieq(w, "nop") || sem_ieq(w, "end") || sem_ieq(w, "proc");
}
static const char *syn_masm_alias(const char *w) {
    if (sem_ieq(w, "add")) return "addition";
    if (sem_ieq(w, "sub")) return "subtract";
    if (sem_ieq(w, "mul")) return "multiply";
    if (sem_ieq(w, "div")) return "divide";
    return 0;
}

static int syn_build_minmax(SynProg *p, SynSpec *sp, u32 is_min) {
    int v0, v1, c01, t, e;
    int loc, csel, iff2, ret, body[4];
    u32 cmp = is_min ? SEM_OP_LT : SEM_OP_GT;
    if (sp->nparam < 2) return 0;
    v0 = ir_var(p, sp->pname[0]);
    v1 = ir_var(p, sp->pname[1]);
    if (v0 < 0 || v1 < 0) return 0;
    if (sp->nparam == 2) {
        c01 = ir_cmp(p, cmp, v0, v1);
        t = ir_ret(p, ir_var(p, sp->pname[0]));
        e = ir_ret(p, ir_var(p, sp->pname[1]));
        p->body = ir_if(p, c01, t, e);
        return p->body >= 0;
    }
    if (sp->nparam == 3) {
        loc = ir_decl(p, "sel", ir_num(p, 0), sp->rty);
        csel = ir_if(p,
                     ir_cmp(p, cmp, ir_var(p, sp->pname[0]), ir_var(p, sp->pname[1])),
                     ir_assign(p, "sel", ir_var(p, sp->pname[0])),
                     ir_assign(p, "sel", ir_var(p, sp->pname[1])));
        iff2 = ir_if(p,
                     ir_cmp(p, cmp, ir_var(p, "sel"), ir_var(p, sp->pname[2])),
                     ir_assign(p, "sel", ir_var(p, "sel")),
                     ir_assign(p, "sel", ir_var(p, sp->pname[2])));
        ret = ir_ret(p, ir_var(p, "sel"));
        body[0] = loc; body[1] = csel; body[2] = iff2; body[3] = ret;
        p->nlocal = 1;
        sem_copy(p->lname[0], SEM_WORD, "sel");
        p->body = ir_seqn(p, body, 4);
        return p->body >= 0;
    }
    return 0;
}

static int syn_build_loop_fact(SynProg *p, SynSpec *sp) {
    int body[6], loopb[2], w, cond;
    if (sp->nparam < 1) return 0;
    p->nlocal = 2;
    sem_copy(p->lname[0], SEM_WORD, "r");
    sem_copy(p->lname[1], SEM_WORD, "i");
    body[0] = ir_decl(p, "r", ir_num(p, 1), sp->rty);
    body[1] = ir_decl(p, "i", ir_num(p, 1), sp->rty);
    loopb[0] = ir_assign(p, "r", ir_bin(p, SEM_OP_MUL, ir_var(p, "r"), ir_var(p, "i")));
    loopb[1] = ir_assign(p, "i", ir_bin(p, SEM_OP_ADD, ir_var(p, "i"), ir_num(p, 1)));
    cond = ir_cmp(p, SEM_OP_LE, ir_var(p, "i"), ir_var(p, sp->pname[0]));
    w = ir_while(p, cond, ir_seq2(p, loopb[0], loopb[1]));
    body[2] = w;
    body[3] = ir_ret(p, ir_var(p, "r"));
    p->body = ir_seqn(p, body, 4);
    return p->body >= 0;
}
static int syn_build_loop_sumto(SynProg *p, SynSpec *sp) {
    int body[4], loopb[2], cond, w;
    if (sp->nparam < 1) return 0;
    p->nlocal = 2;
    sem_copy(p->lname[0], SEM_WORD, "r");
    sem_copy(p->lname[1], SEM_WORD, "i");
    body[0] = ir_decl(p, "r", ir_num(p, 0), sp->rty);
    body[1] = ir_decl(p, "i", ir_num(p, 1), sp->rty);
    loopb[0] = ir_assign(p, "r", ir_bin(p, SEM_OP_ADD, ir_var(p, "r"), ir_var(p, "i")));
    loopb[1] = ir_assign(p, "i", ir_bin(p, SEM_OP_ADD, ir_var(p, "i"), ir_num(p, 1)));
    cond = ir_cmp(p, SEM_OP_LE, ir_var(p, "i"), ir_var(p, sp->pname[0]));
    w = ir_while(p, cond, ir_seq2(p, loopb[0], loopb[1]));
    body[2] = w;
    body[3] = ir_ret(p, ir_var(p, "r"));
    p->body = ir_seqn(p, body, 4);
    return p->body >= 0;
}

static int syn_build_op(SynProg *p, SynSpec *sp) {
    int a, b, z, t, e, cond, body;
    u32 sop;
    syn_default_op_arity(sp);
    if (!sp->nparam) sp->nparam = sp->arity;
    syn_default_params(sp);
    syn_prog_init(p);
    p->lang = sp->lang;
    p->rty = sp->rty;
    p->nparam = sp->nparam;
    {
        u32 i;
        for (i = 0; i < sp->nparam; i++) {
            sem_copy(p->pname[i], SEM_WORD, sp->pname[i]);
            p->ptype[i] = sp->ptype[i] ? sp->ptype[i] : sp->rty;
        }
    }
    if (sp->fname[0]) sem_copy(p->fname, SEM_WORD, sp->fname);
    else if (syn_op_fname(sp->op)) sem_copy(p->fname, SEM_WORD, syn_op_fname(sp->op));
    else return 0;
    if (sp->lang == SYN_LANG_MASM && syn_masm_reserved(p->fname)) {
        const char *alias;
        if (sp->fname[0]) return 0;
        alias = syn_masm_alias(p->fname);
        if (!alias) return 0;
        sem_copy(p->fname, SEM_WORD, alias);
    }

    if (sp->op == OP_MIN) return syn_build_minmax(p, sp, 1);
    if (sp->op == OP_MAX) return syn_build_minmax(p, sp, 0);
    if (sp->op == OP_ABS) {
        if (sp->nparam < 1) return 0;
        a = ir_var(p, sp->pname[0]);
        cond = ir_cmp(p, SEM_OP_LT, a, ir_num(p, 0));
        t = ir_ret(p, ir_un(p, SEM_OP_SUB, ir_var(p, sp->pname[0])));
        e = ir_ret(p, ir_var(p, sp->pname[0]));
        p->body = ir_if(p, cond, t, e);
        return p->body >= 0;
    }
    if (sp->op == OP_NEG) {
        if (sp->nparam < 1) return 0;
        p->body = ir_ret(p, ir_un(p, SEM_OP_SUB, ir_var(p, sp->pname[0])));
        return p->body >= 0;
    }
    if (sp->op == OP_SQUARE) {
        if (sp->nparam < 1) return 0;
        p->body = ir_ret(p, ir_bin(p, SEM_OP_MUL, ir_var(p, sp->pname[0]), ir_var(p, sp->pname[0])));
        return p->body >= 0;
    }
    if (sp->op == OP_IDENT) {
        if (sp->nparam < 1) return 0;
        p->body = ir_ret(p, ir_var(p, sp->pname[0]));
        return p->body >= 0;
    }
    if (sp->op == OP_FACT) return syn_build_loop_fact(p, sp);
    if (sp->op == OP_SUMTO) return syn_build_loop_sumto(p, sp);
    if (sp->op == OP_ADD || sp->op == OP_SUB || sp->op == OP_MUL || sp->op == OP_DIV || sp->op == OP_MOD) {
        if (sp->nparam < 2) return 0;
        sop = SEM_OP_ADD;
        if (sp->op == OP_SUB) sop = SEM_OP_SUB;
        if (sp->op == OP_MUL) sop = SEM_OP_MUL;
        if (sp->op == OP_DIV) sop = SEM_OP_DIV;
        if (sp->op == OP_MOD) sop = SEM_OP_MOD;
        a = ir_var(p, sp->pname[0]);
        b = ir_var(p, sp->pname[1]);
        if (sp->op == OP_DIV || sp->op == OP_MOD) {
            z = ir_cmp(p, SEM_OP_EQ, ir_var(p, sp->pname[1]), ir_num(p, 0));
            t = ir_ret(p, ir_num(p, 0));
            e = ir_ret(p, ir_bin(p, sop, a, b));
            p->body = ir_if(p, z, t, e);
            return p->body >= 0;
        }
        p->body = ir_ret(p, ir_bin(p, sop, a, b));
        return p->body >= 0;
    }
    if (sp->op == OP_EQ || sp->op == OP_LT || sp->op == OP_GT || sp->op == OP_LE ||
        sp->op == OP_GE || sp->op == OP_NE) {
        if (sp->nparam < 2) return 0;
        sop = SEM_OP_EQ;
        if (sp->op == OP_LT) sop = SEM_OP_LT;
        if (sp->op == OP_GT) sop = SEM_OP_GT;
        if (sp->op == OP_LE) sop = SEM_OP_LE;
        if (sp->op == OP_GE) sop = SEM_OP_GE;
        if (sp->op == OP_NE) sop = SEM_OP_NE;
        body = ir_ret(p, ir_cmp(p, sop, ir_var(p, sp->pname[0]), ir_var(p, sp->pname[1])));
        p->body = body;
        return p->body >= 0;
    }
    return 0;
}

static int syn_parse_i64_at_raw(const char *s, u32 *i, i64 *out) {
    char buf[24]; u32 n = 0, j = *i;
    while (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') j++;
    if (s[j] == '-' && s[j + 1] >= '0' && s[j + 1] <= '9') buf[n++] = s[j++];
    if (s[j] < '0' || s[j] > '9') return 0;
    while (s[j] >= '0' && s[j] <= '9' && n + 1 < sizeof buf) buf[n++] = s[j++];
    buf[n] = 0;
    if (!sem_parse_i64(buf, out)) return 0;
    *i = j;
    return 1;
}
static int syn_arrow_at(const char *s, u32 i) {
    if (s[i] == '-' && s[i + 1] == '>') return 2;
    if (s[i] == '=' && s[i + 1] == '>') return 2;
    return 0;
}
static u32 syn_find_kw_raw(const char *s, const char *kw) {
    u32 i, n;
    for (i = 0; s[i]; i++) {
        if (i && syn_id(s[i - 1])) continue;
        n = 0;
        while (kw[n] && syn_low(s[i + n]) == kw[n]) n++;
        if (!kw[n] && !syn_id(s[i + n])) return i;
    }
    return 0xffffffffu;
}
static int syn_push_ex(SynEx *ex, u32 cap, u32 *n, u32 *arity, const i64 *nums, u32 nn) {
    u32 ar;
    if (nn == 2) ar = 1;
    else if (nn == 3) ar = 2;
    else if (nn == 4) ar = 3;
    else if (nn == 5) ar = 4;
    else return 0;
    if (*arity && *arity != ar) return 0;
    if (*n >= cap) return 0;
    *arity = ar;
    ex[*n].arity = ar;
    ex[*n].in[0] = nums[0];
    ex[*n].in[1] = ar > 1 ? nums[1] : 0;
    ex[*n].in[2] = ar > 2 ? nums[2] : 0;
    ex[*n].in[3] = ar > 3 ? nums[3] : 0;
    ex[*n].out = nums[ar];
    (*n)++;
    return 1;
}
static int syn_collect_examples(const char *s, u32 start, u32 stop, SynEx *ex, u32 cap, u32 *n, u32 *arity) {
    u32 i = start, nn, arrows = 0, k;
    i64 rec[5];
    *n = 0;
    for (k = start; s[k] && k < stop; k++) if (syn_arrow_at(s, k)) arrows++;
    if (!arrows) return 0;
    while (s[i] && i < stop && *n < cap) {
        i64 v; int adv;
        nn = 0;
        while (s[i] && i < stop) {
            adv = syn_arrow_at(s, i);
            if (adv) { i += (u32)adv; break; }
            if (s[i] == ';' || s[i] == '\n') { i++; continue; }
            if (syn_parse_i64_at_raw(s, &i, &v)) { if (nn < 4) rec[nn++] = v; continue; }
            i++;
        }
        if (!syn_parse_i64_at_raw(s, &i, &rec[nn])) return *n != 0;
        nn++;
        if (!syn_push_ex(ex, cap, n, arity, rec, nn)) return 0;
        while (s[i] && i < stop && (s[i] == ';' || s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++;
    }
    return *n != 0;
}

static int syn_check_ex(const SynProg *p, const SynEx *ex, u32 n) {
    u32 i; i64 got;
    for (i = 0; i < n; i++) {
        if (gv3_synth_eval(p, ex[i].in, ex[i].arity, &got) != SEM_OK) return 0;
        if (got != ex[i].out) return 0;
    }
    return 1;
}

static int syn_setup_ex_prog(SynProg *p, SynSpec *sp, u32 arity) {
    static const char *const dn[] = { "a", "b", "c", "d" };
    u32 i;
    syn_prog_init(p);
    p->lang = sp->lang == SYN_LANG_MASM ? SYN_LANG_C : sp->lang;
    p->rty = sp->rty;
    p->nparam = arity;
    for (i = 0; i < arity; i++) {
        sem_copy(p->pname[i], SEM_WORD, dn[i]);
        p->ptype[i] = sp->rty;
        sem_copy(sp->pname[i], SEM_WORD, dn[i]);
        sp->ptype[i] = sp->rty;
    }
    sp->nparam = arity;
    if (sp->fname[0]) sem_copy(p->fname, SEM_WORD, sp->fname);
    else sem_copy(p->fname, SEM_WORD, "fit");
    return 1;
}

typedef struct { u8 kind[SYN_POOL]; u8 var[SYN_POOL]; i64 num[SYN_POOL]; u32 n, arity; } SynPool;
static int pool_add_num(SynPool *p, i64 v) {
    u32 i;
    for (i = 0; i < p->n; i++) if (p->kind[i] == 0 && p->num[i] == v) return 1;
    if (p->n >= SYN_POOL) return 0;
    p->kind[p->n] = 0; p->var[p->n] = 0; p->num[p->n] = v; p->n++;
    return 1;
}
static void pool_build(SynPool *p, const SynEx *tr, u32 ntr, u32 arity) {
    u32 i;
    gv_zero(p, sizeof *p);
    p->arity = arity;
    p->kind[p->n] = 1; p->var[p->n] = 0; p->n++;
    if (arity > 1) { p->kind[p->n] = 1; p->var[p->n] = 1; p->n++; }
    if (arity > 2) { p->kind[p->n] = 1; p->var[p->n] = 2; p->n++; }
    pool_add_num(p, 0); pool_add_num(p, 1); pool_add_num(p, 2);
    for (i = 0; i < ntr && p->n < SYN_POOL; i++) {
        pool_add_num(p, tr[i].out);
        pool_add_num(p, tr[i].in[0]);
    }
}
static int pool_atom(SynProg *p, SynSpec *sp, const SynPool *pool, u32 i) {
    if (pool->kind[i] == 0) return ir_num(p, pool->num[i]);
    if (pool->var[i] >= sp->nparam) return -1;
    return ir_var(p, sp->pname[pool->var[i]]);
}
static int syn_try_prog(SynProg *p, const SynEx *tr, u32 ntr, const SynEx *ho, u32 nh, SynProg *best, u32 *best_cost, u32 cost) {
    if (cost >= *best_cost) return 1;
    if (!syn_check_ex(p, tr, ntr) || !syn_check_ex(p, ho, nh)) return 1;
    *best = *p;
    *best_cost = cost;
    return 1;
}

static int syn_fit_search(SynSpec *sp, const SynEx *tr, u32 ntr, const SynEx *ho, u32 nh, u32 arity, SynProg *out) {
    SynPool pool;
    SynProg cur, best;
    u32 best_cost = 99, i, j, k, op1, op2;
    int a, b, c, e;
    u32 ops[4];
    ops[0] = SEM_OP_ADD; ops[1] = SEM_OP_SUB; ops[2] = SEM_OP_MUL; ops[3] = SEM_OP_DIV;
    pool_build(&pool, tr, ntr, arity);
    syn_prog_init(&best);
    for (i = 0; i < pool.n; i++) {
        syn_setup_ex_prog(&cur, sp, arity);
        a = pool_atom(&cur, sp, &pool, i);
        cur.body = ir_ret(&cur, a);
        syn_try_prog(&cur, tr, ntr, ho, nh, &best, &best_cost, 0);
    }
    for (i = 0; i < pool.n; i++) for (j = 0; j < pool.n; j++) for (op1 = 0; op1 < 4; op1++) {
        syn_setup_ex_prog(&cur, sp, arity);
        a = pool_atom(&cur, sp, &pool, i);
        b = pool_atom(&cur, sp, &pool, j);
        e = ir_bin(&cur, ops[op1], a, b);
        cur.body = ir_ret(&cur, e);
        syn_try_prog(&cur, tr, ntr, ho, nh, &best, &best_cost, 1);
    }
    for (i = 0; i < pool.n; i++) for (j = 0; j < pool.n; j++) for (k = 0; k < pool.n; k++)
    for (op1 = 0; op1 < 4; op1++) for (op2 = 0; op2 < 4; op2++) {
        syn_setup_ex_prog(&cur, sp, arity);
        a = pool_atom(&cur, sp, &pool, i);
        b = pool_atom(&cur, sp, &pool, j);
        c = pool_atom(&cur, sp, &pool, k);
        e = ir_bin(&cur, ops[op2], ir_bin(&cur, ops[op1], a, b), c);
        cur.body = ir_ret(&cur, e);
        syn_try_prog(&cur, tr, ntr, ho, nh, &best, &best_cost, 2);
        syn_setup_ex_prog(&cur, sp, arity);
        a = pool_atom(&cur, sp, &pool, i);
        b = pool_atom(&cur, sp, &pool, j);
        c = pool_atom(&cur, sp, &pool, k);
        e = ir_bin(&cur, ops[op1], a, ir_bin(&cur, ops[op2], b, c));
        cur.body = ir_ret(&cur, e);
        syn_try_prog(&cur, tr, ntr, ho, nh, &best, &best_cost, 2);
    }
    if (best_cost > 2) return 0;
    *out = best;
    return 1;
}

static int syn_fit_control(SynSpec *sp, const SynEx *tr, u32 ntr, const SynEx *ho, u32 nh, u32 arity, SynProg *out) {
    SynProg cur;
    u32 save_op = sp->op, save_have = (u32)sp->have_op, save_ar = sp->arity, save_np = sp->nparam;
    u32 cand, nc;
    u32 binops[4];
    u32 unops[4];
    binops[0] = OP_MIN; binops[1] = OP_MAX; binops[2] = OP_MOD; binops[3] = OP_DIV;
    unops[0] = OP_ABS; unops[1] = OP_FACT; unops[2] = OP_SUMTO; unops[3] = OP_SQUARE;
    nc = arity > 1 ? 4 : 4;
    for (cand = 0; cand < nc; cand++) {
        sp->op = arity > 1 ? binops[cand] : unops[cand];
        sp->have_op = 1;
        sp->arity = arity;
        sp->nparam = arity;
        if (!syn_build_op(&cur, sp)) continue;
        if (syn_check_ex(&cur, tr, ntr) && syn_check_ex(&cur, ho, nh)) {
            *out = cur;
            sp->op = save_op; sp->have_op = (int)save_have; sp->arity = save_ar; sp->nparam = save_np;
            return 1;
        }
    }
    /* comparison predicates */
    if (arity > 1) {
        u32 cmps[6];
        cmps[0] = OP_LT; cmps[1] = OP_GT; cmps[2] = OP_EQ; cmps[3] = OP_NE; cmps[4] = OP_LE; cmps[5] = OP_GE;
        for (cand = 0; cand < 6; cand++) {
            sp->op = cmps[cand]; sp->have_op = 1; sp->arity = arity; sp->nparam = arity;
            if (!syn_build_op(&cur, sp)) continue;
            if (syn_check_ex(&cur, tr, ntr) && syn_check_ex(&cur, ho, nh)) {
                *out = cur;
                sp->op = save_op; sp->have_op = (int)save_have; sp->arity = save_ar; sp->nparam = save_np;
                return 1;
            }
        }
    }
    sp->op = save_op; sp->have_op = (int)save_have; sp->arity = save_ar; sp->nparam = save_np;
    return 0;
}

static int syn_emit_checked(const SynProg *p, char *out, u32 cap) {
    int rc;
    if (!out || cap < 16) return SEM_INVALID;
    rc = gv3_synth_emit(p, out, cap);
    if (rc != SEM_OK) out[0] = 0;
    return rc;
}
static int syn_emit_many_checked(const SynProg *p, u32 nfn, char *out, u32 cap) {
    int rc;
    if (!out || cap < 16) return SEM_INVALID;
    rc = gv3_synth_emit_many(p, nfn, out, cap);
    if (rc != SEM_OK) out[0] = 0;
    return rc;
}
static int syn_put(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}
static int syn_has_tok(const SynSpec *sp, const char *w) {
    return syn_find_word(sp, w) >= 0;
}
static int syn_textish(const SynSpec *sp) {
    return syn_has_tok(sp, "string") || syn_has_tok(sp, "strings") || syn_has_tok(sp, "text") ||
           syn_has_tok(sp, "chars") || syn_has_tok(sp, "characters") || syn_has_tok(sp, "letters") ||
           syn_has_tok(sp, "word") || syn_has_tok(sp, "words");
}
static int syn_explicit_seq(const SynSpec *sp) {
    return syn_has_tok(sp, "list") || syn_has_tok(sp, "lists") || syn_has_tok(sp, "array") ||
           syn_has_tok(sp, "arrays") || syn_has_tok(sp, "sequence") || syn_has_tok(sp, "sequences") ||
           syn_has_tok(sp, "collection") || syn_has_tok(sp, "collections") || syn_has_tok(sp, "items") ||
           syn_has_tok(sp, "elements");
}
static int syn_weak_seq(const SynSpec *sp) {
    if (sp->arity == 2) return 0;
    return syn_has_tok(sp, "values") || syn_has_tok(sp, "numbers") || syn_has_tok(sp, "integers");
}
static int syn_seq_coll(const SynSpec *sp) {
    return syn_explicit_seq(sp) || syn_weak_seq(sp);
}
enum { SEQ_NONE = 0, SEQ_REV, SEQ_MIN, SEQ_MAX, SEQ_FILTER, SEQ_COUNT };
enum { PRED_NONE = 0, PRED_EVEN, PRED_ODD, PRED_POS, PRED_NEG, PRED_NZ };
static u32 syn_pred_kind(const SynSpec *sp) {
    if (syn_has_tok(sp, "even")) return PRED_EVEN;
    if (syn_has_tok(sp, "odd")) return PRED_ODD;
    if (syn_has_tok(sp, "positive")) return PRED_POS;
    if (syn_has_tok(sp, "negative")) return PRED_NEG;
    if (syn_has_tok(sp, "nonzero")) return PRED_NZ;
    return PRED_NONE;
}
static u32 syn_seq_kind(const SynSpec *sp) {
    u32 pred;
    if (sp->lang == SYN_LANG_MASM) return SEQ_NONE;
    if ((syn_has_tok(sp, "reverse") || syn_has_tok(sp, "reversed") || syn_has_tok(sp, "reversing")) &&
        syn_textish(sp))
        return SEQ_REV;
    if ((sp->op == OP_MAX || syn_has_tok(sp, "largest") || syn_has_tok(sp, "greatest")) && syn_seq_coll(sp))
        return SEQ_MAX;
    if ((sp->op == OP_MIN || syn_has_tok(sp, "smallest")) && syn_seq_coll(sp))
        return SEQ_MIN;
    pred = syn_pred_kind(sp);
    if ((syn_has_tok(sp, "filter") || syn_has_tok(sp, "filters") || syn_has_tok(sp, "filtering") ||
         syn_has_tok(sp, "keep") || syn_has_tok(sp, "keeping") || syn_has_tok(sp, "retain")) &&
        syn_seq_coll(sp) && pred)
        return SEQ_FILTER;
    if ((syn_has_tok(sp, "count") || syn_has_tok(sp, "counts") || syn_has_tok(sp, "counting")) &&
        (syn_seq_coll(sp) || syn_has_tok(sp, "numbers") || syn_has_tok(sp, "integers") ||
         syn_has_tok(sp, "values")) &&
        pred)
        return SEQ_COUNT;
    return SEQ_NONE;
}
static const char *syn_pred_c(u32 pred) {
    if (pred == PRED_EVEN) return "((xs[i] % 2) == 0)";
    if (pred == PRED_ODD) return "((xs[i] % 2) != 0)";
    if (pred == PRED_POS) return "(xs[i] > 0)";
    if (pred == PRED_NEG) return "(xs[i] < 0)";
    if (pred == PRED_NZ) return "(xs[i] != 0)";
    return 0;
}
static int syn_emit_seq(const SynSpec *sp, u32 kind, char *out, u32 cap) {
    u32 n = 0, pred;
    const char *fn, *pc;
    char fname[SEM_WORD];
    if (!out || cap < 32) return SEM_INVALID;
    out[0] = 0;
    if (sp->fname[0]) sem_copy(fname, SEM_WORD, sp->fname);
    else if (kind == SEQ_REV) sem_copy(fname, SEM_WORD, "reverse_text");
    else if (kind == SEQ_MAX) sem_copy(fname, SEM_WORD, "max_values");
    else if (kind == SEQ_MIN) sem_copy(fname, SEM_WORD, "min_values");
    else if (kind == SEQ_FILTER) sem_copy(fname, SEM_WORD, "filter_values");
    else if (kind == SEQ_COUNT) sem_copy(fname, SEM_WORD, "count_values");
    else return SEM_UNKNOWN;
    fn = fname;
    if (kind == SEQ_REV) {
        if (!syn_put(out, cap, &n, "void ") || !syn_put(out, cap, &n, fn) ||
            !syn_put(out, cap, &n, "(char *s){int n,i;char t;if(!s)return;n=0;while(s[n])n++;") ||
            !syn_put(out, cap, &n, "i=0;while(i<n/2){t=s[i];s[i]=s[n-1-i];s[n-1-i]=t;i++;}}"))
            return SEM_CAPACITY;
        return SEM_OK;
    }
    if (kind == SEQ_MAX || kind == SEQ_MIN) {
        if (!syn_put(out, cap, &n, "int ") || !syn_put(out, cap, &n, fn) ||
            !syn_put(out, cap, &n, "(const int *xs, int n){int m,i;if(!xs||n<=0)return 0;m=xs[0];i=1;") ||
            !syn_put(out, cap, &n, "while(i<n){if(") ||
            !syn_put(out, cap, &n, kind == SEQ_MAX ? "xs[i]>m" : "xs[i]<m") ||
            !syn_put(out, cap, &n, ")m=xs[i];i++;}return m;}"))
            return SEM_CAPACITY;
        return SEM_OK;
    }
    pred = syn_pred_kind(sp);
    pc = syn_pred_c(pred);
    if (!pc) return SEM_UNKNOWN;
    if (kind == SEQ_COUNT) {
        if (!syn_put(out, cap, &n, "int ") || !syn_put(out, cap, &n, fn) ||
            !syn_put(out, cap, &n, "(const int *xs, int n){int i,k;if(!xs||n<=0)return 0;k=0;i=0;") ||
            !syn_put(out, cap, &n, "while(i<n){if(") || !syn_put(out, cap, &n, pc) ||
            !syn_put(out, cap, &n, ")k++;i++;}return k;}"))
            return SEM_CAPACITY;
        return SEM_OK;
    }
    if (kind == SEQ_FILTER) {
        if (!syn_put(out, cap, &n, "int ") || !syn_put(out, cap, &n, fn) ||
            !syn_put(out, cap, &n, "(const int *xs, int n, int *out){int i,k;if(!xs||!out||n<=0)return 0;") ||
            !syn_put(out, cap, &n, "k=0;i=0;while(i<n){if(") || !syn_put(out, cap, &n, pc) ||
            !syn_put(out, cap, &n, "){out[k]=xs[i];k++;}i++;}return k;}"))
            return SEM_CAPACITY;
        return SEM_OK;
    }
    return SEM_UNKNOWN;
}
static int syn_operand_name(const char *w) {
    u32 ty;
    if (!w || !w[0] || !syn_id0(w[0])) return 0;
    if (syn_op_word(w) || syn_type_word(w, &ty) || syn_seq_noun(w)) return 0;
    if (syn_banned(w)) return 0;
    if (sem_ieq(w, "c") || sem_ieq(w, "cpp") || sem_ieq(w, "masm") || sem_ieq(w, "asm")) return 0;
    if (syn_stop(w) && !sem_ieq(w, "a")) return 0;
    return 1;
}
static void syn_bind_sub_from(SynSpec *sp) {
    u32 i;
    if (!sp || sp->saw_sig || sp->op != OP_SUB) return;
    for (i = 1; i + 1 < sp->ntok; i++) {
        if (!syn_ieq_tok(sp, i, "from")) continue;
        if (!syn_operand_name(sp->tok[i - 1].text) || !syn_operand_name(sp->tok[i + 1].text)) continue;
        sem_copy(sp->pname[0], SEM_WORD, sp->tok[i + 1].text);
        sem_copy(sp->pname[1], SEM_WORD, sp->tok[i - 1].text);
        sp->ptype[0] = sp->rty;
        sp->ptype[1] = sp->rty;
        sp->nparam = 2;
        sp->arity = 2;
        syn_mark(sp, i - 1);
        syn_mark(sp, i);
        syn_mark(sp, i + 1);
        return;
    }
}
static int syn_article_noun(const char *w) {
    return sem_ieq(w, "function") || sem_ieq(w, "procedure") || sem_ieq(w, "method") ||
           sem_ieq(w, "fn") || sem_ieq(w, "program") || sem_ieq(w, "code") ||
           sem_ieq(w, "helper") || sem_ieq(w, "module") || sem_ieq(w, "library") ||
           sem_ieq(w, "unit");
}

static void syn_bind_loose_params(SynSpec *sp) {
    u32 i, n = 0;
    if (!sp || sp->saw_sig || sp->nparam || !sp->have_op) return;
    for (i = 0; i < sp->ntok; i++) {
        if (sp->tok[i].is_num || sp->used[i]) continue;
        if ((sem_ieq(sp->tok[i].text, "a") || sem_ieq(sp->tok[i].text, "an")) &&
            i + 1 < sp->ntok && syn_article_noun(sp->tok[i + 1].text)) {
            syn_mark(sp, i);
            continue;
        }
        if (!syn_operand_name(sp->tok[i].text)) continue;
        if (n >= SYN_PARAM_MAX) return;
        sem_copy(sp->pname[n], SEM_WORD, sp->tok[i].text);
        sp->ptype[n] = sp->rty;
        syn_mark(sp, i);
        n++;
    }
    if (n) {
        sp->nparam = n;
        sp->arity = n;
    }
}

static int syn_build_many(SynSpec *sp, SynProg *fns) {
    SynSpec one;
    u32 i, k;
    if (sp->nops < 2 || sp->nops > SYN_FN_MAX) return 0;
    if (sp->fname[0] || sp->saw_sig) return 0;
    for (i = 0; i < sp->nops; i++) {
        one = *sp;
        one.op = sp->ops[i];
        one.have_op = 1;
        one.nops = 1;
        one.fname[0] = 0;
        one.arity = 0;
        one.nparam = 0;
        for (k = 0; k < SYN_PARAM_MAX; k++) { one.pname[k][0] = 0; one.ptype[k] = 0; }
        if (!syn_build_op(&fns[i], &one)) return 0;
        for (k = 0; k < i; k++) if (sem_ieq(fns[k].fname, fns[i].fname)) return 0;
    }
    return 1;
}

int gv3_synthesize(const char *spec, char *out, u32 cap) {
    SynSpec sp;
    SynProg prog;
    SynEx train[SYN_EX_MAX], hold[SYN_EX_MAX];
    u32 ntr = 0, nh = 0, arity = 0, i;
    u32 ex_at, ho_at, start;
    if (!spec || !out || cap < 32) return SEM_INVALID;
    out[0] = 0;
    gv_zero(&sp, sizeof sp);
    sp.spec = spec;
    if (!syn_tokenize(&sp, spec) || !sp.ntok) return SEM_INVALID;
    syn_parse_lang(&sp);
    syn_parse_types(&sp);
    syn_parse_name(&sp);
    if (!syn_parse_sig_params(&sp)) return SEM_INVALID;
    if (!syn_parse_ops(&sp)) return SEM_CONFLICT;
    if (syn_unsupported_lang(&sp)) return SEM_UNKNOWN;
    {
        u32 seq = syn_seq_kind(&sp);
        if (seq) return syn_emit_seq(&sp, seq, out, cap);
    }
    syn_bind_sub_from(&sp);
    syn_bind_loose_params(&sp);

    for (i = 0; i < sp.ntok; i++)
        if (syn_banned(sp.tok[i].text) && !syn_seq_noun(sp.tok[i].text)) return SEM_UNKNOWN;

    ex_at = syn_find_kw_raw(spec, "examples");
    if (ex_at == 0xffffffffu) ex_at = syn_find_kw_raw(spec, "example");
    if (ex_at == 0xffffffffu) ex_at = syn_find_kw_raw(spec, "train");
    ho_at = syn_find_kw_raw(spec, "holdout");
    if (ho_at == 0xffffffffu) ho_at = syn_find_kw_raw(spec, "check");
    if (ho_at == 0xffffffffu) ho_at = syn_find_kw_raw(spec, "verify");
    if (ex_at != 0xffffffffu) {
        start = ex_at;
        while (spec[start] && syn_id(spec[start])) start++;
        if (!syn_collect_examples(spec, start, ho_at, train, SYN_EX_MAX, &ntr, &arity)) ntr = 0;
        for (i = 0; i < sp.ntok; i++) if (sp.tok[i].is_num) sp.used[i] = 1;
        if (syn_find_word(&sp, "examples") >= 0) syn_mark(&sp, (u32)syn_find_word(&sp, "examples"));
        if (syn_find_word(&sp, "example") >= 0) syn_mark(&sp, (u32)syn_find_word(&sp, "example"));
        if (syn_find_word(&sp, "train") >= 0) syn_mark(&sp, (u32)syn_find_word(&sp, "train"));
    }
    if (ho_at != 0xffffffffu) {
        u32 ar2 = arity;
        start = ho_at;
        while (spec[start] && syn_id(spec[start])) start++;
        syn_collect_examples(spec, start, 0xffffffffu, hold, SYN_EX_MAX, &nh, &ar2);
        if (!arity) arity = ar2;
        if (syn_find_word(&sp, "holdout") >= 0) syn_mark(&sp, (u32)syn_find_word(&sp, "holdout"));
        if (syn_find_word(&sp, "check") >= 0) syn_mark(&sp, (u32)syn_find_word(&sp, "check"));
        if (syn_find_word(&sp, "verify") >= 0) syn_mark(&sp, (u32)syn_find_word(&sp, "verify"));
        for (i = 0; i < sp.ntok; i++) if (sp.tok[i].is_num) sp.used[i] = 1;
    }

    if (sp.have_op) {
        if (!syn_scan_banned_unknown(&sp)) return SEM_UNKNOWN;
        if (sp.nops > 1) {
            SynProg fns[SYN_FN_MAX];
            if (ntr || nh) return SEM_UNKNOWN;
            if (!syn_build_many(&sp, fns)) return SEM_UNKNOWN;
            return syn_emit_many_checked(fns, sp.nops, out, cap);
        }
        if (!syn_build_op(&prog, &sp)) return SEM_UNKNOWN;
        if (ntr && !syn_check_ex(&prog, train, ntr)) return SEM_CONFLICT;
        if (nh && !syn_check_ex(&prog, hold, nh)) return SEM_CONFLICT;
        return syn_emit_checked(&prog, out, cap);
    }

    if (ntr) {
        if (ntr < 2) return SEM_UNKNOWN;
        if (!nh) return SEM_INVALID;
        if (!arity) arity = 2;
        if (!sp.fname[0]) sem_copy(sp.fname, SEM_WORD, "fit");
        if (syn_fit_search(&sp, train, ntr, hold, nh, arity, &prog))
            return syn_emit_checked(&prog, out, cap);
        if (syn_fit_control(&sp, train, ntr, hold, nh, arity, &prog))
            return syn_emit_checked(&prog, out, cap);
        return SEM_CONFLICT;
    }

    (void)syn_scan_banned_unknown(&sp);
    return SEM_UNKNOWN;
}
