/* Language-definition schema helpers and built-in fillers. Kernel32 only. */
#include "gv3_lang_schema.h"

u32 gv3_ul_len(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

int gv3_ul_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static char ul_low(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

int gv3_ul_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (ul_low(*a) != ul_low(*b)) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

void gv3_ul_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1 < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

void gv3_ul_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    if (!p) return;
    while (n--) *p++ = 0;
}

int gv3_ul_starts(const char *s, const char *p) {
    if (!s || !p) return 0;
    while (*p) {
        if (*s != *p) return 0;
        s++;
        p++;
    }
    return 1;
}

int gv3_ul_isid0(int c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

int gv3_ul_isid(int c) {
    return gv3_ul_isid0(c) || gv3_ul_digit(c);
}

int gv3_ul_space(int c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

int gv3_ul_digit(int c) {
    return c >= '0' && c <= '9';
}

int gv3_ul_parse_i64(const char *s, i64 *out) {
    u32 i = 0;
    int neg = 0;
    u64 v = 0;
    if (!s || !out) return 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1;
    } else if (s[0] == '+') {
        i = 1;
    }
    if (!gv3_ul_digit(s[i])) return 0;
    while (gv3_ul_digit(s[i])) {
        u32 d = (u32)(s[i] - '0');
        if (v > 922337203685477580ULL) return 0;
        v = v * 10 + d;
        i++;
    }
    if (s[i]) return 0;
    if (neg) {
        if (v > 9223372036854775808ULL) return 0;
        *out = (v == 9223372036854775808ULL) ? (-9223372036854775807LL - 1) : -(i64)v;
    } else {
        if (v > 9223372036854775807ULL) return 0;
        *out = (i64)v;
    }
    return 1;
}

void gv3_ul_i64(i64 v, char *out, u32 cap) {
    char t[24];
    u32 i = 24, n = 0;
    u64 x;
    if (!out || cap < 2) return;
    if (v < 0) {
        out[n++] = '-';
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ULL : (u64)(-v);
    } else {
        x = (u64)v;
    }
    if (!x) {
        if (n + 1 < cap) {
            out[n++] = '0';
            out[n] = 0;
        } else {
            out[0] = 0;
        }
        return;
    }
    while (x && i) {
        t[--i] = (char)('0' + (x % 10));
        x /= 10;
    }
    while (i < 24 && n + 1 < cap) out[n++] = t[i++];
    out[n] = 0;
}

int gv3_ul_contains(const char *s, const char *p) {
    u32 i, j;
    if (!s || !p || !p[0]) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j] && s[i + j] == p[j]; j++) {
        }
        if (!p[j]) return 1;
    }
    return 0;
}

static u32 ul_all_ty(void) {
    return (1u << AIXD_TY_I64) | (1u << AIXD_TY_U32) | (1u << AIXD_TY_F64) |
           (1u << AIXD_TY_BOOL) | (1u << AIXD_TY_ARRAY) | (1u << AIXD_TY_VOID) |
           (1u << AIXD_TY_NONE);
}

static u32 ul_int_ty(void) {
    return (1u << AIXD_TY_I64) | (1u << AIXD_TY_U32) | (1u << AIXD_TY_BOOL) |
           (1u << AIXD_TY_ARRAY) | (1u << AIXD_TY_VOID) | (1u << AIXD_TY_NONE);
}

static u32 ul_core_kind(void) {
    u32 m = 0;
    m |= 1u << AIXD_MODULE;
    m |= 1u << AIXD_FN;
    m |= 1u << AIXD_PARAM;
    m |= 1u << AIXD_LOCAL;
    m |= 1u << AIXD_CONST;
    m |= 1u << AIXD_VAR;
    m |= 1u << AIXD_UNARY;
    m |= 1u << AIXD_BINARY;
    m |= 1u << AIXD_CALL;
    m |= 1u << AIXD_DECL;
    m |= 1u << AIXD_ASSIGN;
    m |= 1u << AIXD_IF;
    m |= 1u << AIXD_WHILE;
    m |= 1u << AIXD_RETURN;
    m |= 1u << AIXD_SEQ;
    m |= 1u << AIXD_ARRAY;
    m |= 1u << AIXD_INDEX;
    m |= 1u << AIXD_LEN;
    m |= 1u << AIXD_STORE;
    return m;
}

static u32 ul_core_op(void) {
    u32 m = 0, i;
    for (i = AIXD_OP_ADD; i <= AIXD_OP_NEG; i++) m |= 1u << i;
    return m;
}

int gv3_lang_schema_init(UlLangDef *d, const char *name) {
    if (!d || !name || !name[0]) return SEM_INVALID;
    gv3_ul_zero(d, (u32)sizeof *d);
    gv3_ul_copy(d->name, UL_NAME, name);
    gv3_ul_copy(d->kw_if, UL_TOK, "if");
    gv3_ul_copy(d->kw_else, UL_TOK, "else");
    gv3_ul_copy(d->kw_while, UL_TOK, "while");
    gv3_ul_copy(d->kw_return, UL_TOK, "return");
    gv3_ul_copy(d->kw_true, UL_TOK, "true");
    gv3_ul_copy(d->kw_false, UL_TOK, "false");
    gv3_ul_copy(d->op[AIXD_OP_ADD], UL_TOK, "+");
    gv3_ul_copy(d->op[AIXD_OP_SUB], UL_TOK, "-");
    gv3_ul_copy(d->op[AIXD_OP_MUL], UL_TOK, "*");
    gv3_ul_copy(d->op[AIXD_OP_DIV], UL_TOK, "/");
    gv3_ul_copy(d->op[AIXD_OP_MOD], UL_TOK, "%");
    gv3_ul_copy(d->op[AIXD_OP_EQ], UL_TOK, "==");
    gv3_ul_copy(d->op[AIXD_OP_NE], UL_TOK, "!=");
    gv3_ul_copy(d->op[AIXD_OP_LT], UL_TOK, "<");
    gv3_ul_copy(d->op[AIXD_OP_LE], UL_TOK, "<=");
    gv3_ul_copy(d->op[AIXD_OP_GT], UL_TOK, ">");
    gv3_ul_copy(d->op[AIXD_OP_GE], UL_TOK, ">=");
    gv3_ul_copy(d->op[AIXD_OP_AND], UL_TOK, "&&");
    gv3_ul_copy(d->op[AIXD_OP_OR], UL_TOK, "||");
    gv3_ul_copy(d->op[AIXD_OP_NOT], UL_TOK, "!");
    gv3_ul_copy(d->op[AIXD_OP_NEG], UL_TOK, "-");
    gv3_ul_copy(d->op_div_f64, UL_TOK, "/");
    d->allow_ty = ul_all_ty();
    d->allow_kind = ul_core_kind();
    d->allow_op = ul_core_op();
    d->index_base = 0;
    return SEM_OK;
}

int gv3_lang_schema_alias(UlLangDef *d, const char *alias) {
    if (!d || !alias || !alias[0]) return SEM_INVALID;
    if (d->nalias >= UL_ALIAS) return SEM_CAPACITY;
    gv3_ul_copy(d->alias[d->nalias], UL_NAME, alias);
    d->nalias++;
    return SEM_OK;
}

int gv3_lang_schema_copy(UlLangDef *dst, const UlLangDef *src) {
    u32 i;
    if (!dst || !src) return SEM_INVALID;
    gv3_ul_zero(dst, (u32)sizeof *dst);
    gv3_ul_copy(dst->name, UL_NAME, src->name);
    dst->nalias = src->nalias;
    for (i = 0; i < src->nalias && i < UL_ALIAS; i++)
        gv3_ul_copy(dst->alias[i], UL_NAME, src->alias[i]);
    gv3_ul_copy(dst->ty_i64, UL_TOK, src->ty_i64);
    gv3_ul_copy(dst->ty_u32, UL_TOK, src->ty_u32);
    gv3_ul_copy(dst->ty_f64, UL_TOK, src->ty_f64);
    gv3_ul_copy(dst->ty_bool, UL_TOK, src->ty_bool);
    gv3_ul_copy(dst->ty_void, UL_TOK, src->ty_void);
    gv3_ul_copy(dst->ty_array, UL_TOK, src->ty_array);
    for (i = 0; i < UL_OP_N; i++) gv3_ul_copy(dst->op[i], UL_TOK, src->op[i]);
    gv3_ul_copy(dst->op_div_f64, UL_TOK, src->op_div_f64);
    gv3_ul_copy(dst->kw_fn, UL_TOK, src->kw_fn);
    gv3_ul_copy(dst->kw_if, UL_TOK, src->kw_if);
    gv3_ul_copy(dst->kw_else, UL_TOK, src->kw_else);
    gv3_ul_copy(dst->kw_while, UL_TOK, src->kw_while);
    gv3_ul_copy(dst->kw_do, UL_TOK, src->kw_do);
    gv3_ul_copy(dst->kw_then, UL_TOK, src->kw_then);
    gv3_ul_copy(dst->kw_return, UL_TOK, src->kw_return);
    gv3_ul_copy(dst->kw_decl, UL_TOK, src->kw_decl);
    gv3_ul_copy(dst->kw_true, UL_TOK, src->kw_true);
    gv3_ul_copy(dst->kw_false, UL_TOK, src->kw_false);
    gv3_ul_copy(dst->kw_param, UL_TOK, src->kw_param);
    gv3_ul_copy(dst->kw_and_word, UL_TOK, src->kw_and_word);
    gv3_ul_copy(dst->kw_or_word, UL_TOK, src->kw_or_word);
    gv3_ul_copy(dst->kw_not_word, UL_TOK, src->kw_not_word);
    gv3_ul_copy(dst->ident_prefix, UL_TOK, src->ident_prefix);
    gv3_ul_copy(dst->stmt_end, UL_TOK, src->stmt_end);
    gv3_ul_copy(dst->len_field, UL_TOK, src->len_field);
    gv3_ul_copy(dst->comment, UL_TOK, src->comment);
    gv3_ul_copy(dst->file_ext, UL_TOK, src->file_ext);
    gv3_ul_copy(dst->toolchain, UL_TOK, src->toolchain);
    gv3_ul_copy(dst->module_head, UL_PROD, src->module_head);
    dst->block = src->block;
    dst->param_form = src->param_form;
    dst->ret_form = src->ret_form;
    dst->arr_form = src->arr_form;
    dst->len_form = src->len_form;
    dst->fn_form = src->fn_form;
    dst->index_base = src->index_base;
    dst->cond_paren = src->cond_paren;
    dst->typed_decl = src->typed_decl;
    dst->dynamic_ty = src->dynamic_ty;
    dst->bool_as_int = src->bool_as_int;
    dst->stmt_semi = src->stmt_semi;
    dst->allow_ty = src->allow_ty;
    dst->allow_kind = src->allow_kind;
    dst->allow_op = src->allow_op;
    return SEM_OK;
}

int gv3_lang_schema_allows_ty(const UlLangDef *d, u32 ty) {
    if (!d) return 0;
    if (ty > 31) return 0;
    return (d->allow_ty & (1u << ty)) != 0;
}

int gv3_lang_schema_allows_kind(const UlLangDef *d, u32 kind) {
    if (!d) return 0;
    if (kind > 31) return 0;
    return (d->allow_kind & (1u << kind)) != 0;
}

int gv3_lang_schema_allows_op(const UlLangDef *d, u32 op) {
    if (!d) return 0;
    if (op == AIXD_OP_NONE) return 1;
    if (op > 31) return 0;
    return (d->allow_op & (1u << op)) != 0;
}

const char *gv3_lang_schema_ty(const UlLangDef *d, u32 ty) {
    if (!d) return 0;
    if (ty == AIXD_TY_I64 || ty == AIXD_TY_NONE) return d->ty_i64;
    if (ty == AIXD_TY_U32) return d->ty_u32[0] ? d->ty_u32 : d->ty_i64;
    if (ty == AIXD_TY_F64) return d->ty_f64;
    if (ty == AIXD_TY_BOOL) return d->ty_bool[0] ? d->ty_bool : d->ty_i64;
    if (ty == AIXD_TY_VOID) return d->ty_void;
    if (ty == AIXD_TY_ARRAY) return d->ty_array[0] ? d->ty_array : d->ty_i64;
    return 0;
}

const char *gv3_lang_schema_op(const UlLangDef *d, u32 op) {
    if (!d || op >= UL_OP_N) return 0;
    return d->op[op];
}

int gv3_lang_schema_name_match(const UlLangDef *d, const char *name) {
    u32 i;
    if (!d || !name) return 0;
    if (gv3_ul_ieq(d->name, name)) return 1;
    for (i = 0; i < d->nalias; i++)
        if (gv3_ul_ieq(d->alias[i], name)) return 1;
    return 0;
}

int gv3_lang_schema_validate(const UlLangDef *d) {
    u32 i, need_ty;
    if (!d || !d->name[0] || !d->kw_fn[0] || !d->kw_return[0]) return SEM_INVALID;
    if (!d->op[AIXD_OP_ADD][0] || !d->op[AIXD_OP_SUB][0] || !d->op[AIXD_OP_MUL][0])
        return SEM_INVALID;
    if (d->block != UL_BLOCK_BRACE && d->block != UL_BLOCK_END) return SEM_UNKNOWN;
    if (d->fn_form > UL_FN_PS) return SEM_UNKNOWN;
    if (d->index_base > 1) return SEM_UNKNOWN;
    need_ty = !d->dynamic_ty;
    if (need_ty && !d->ty_i64[0]) return SEM_UNKNOWN;
    if (d->len_form == UL_LEN_FIELD && !d->len_field[0]) return SEM_UNKNOWN;
    if (d->fn_form == UL_FN_PS && !d->kw_param[0]) return SEM_UNKNOWN;
    if (d->block == UL_BLOCK_END && d->fn_form == UL_FN_END && !d->kw_then[0] && !d->kw_do[0]) {
        /* Lua uses then/do; a definition may omit them only if brace blocks. */
    }
    for (i = AIXD_OP_ADD; i <= AIXD_OP_NEG; i++) {
        if (gv3_lang_schema_allows_op(d, i) && !d->op[i][0]) return SEM_UNKNOWN;
    }
    return SEM_OK;
}

int gv3_lang_schema_fill_go(UlLangDef *d) {
    int rc;
    rc = gv3_lang_schema_init(d, "go");
    if (rc != SEM_OK) return rc;
    if (gv3_lang_schema_alias(d, "golang") != SEM_OK) return SEM_CAPACITY;
    gv3_ul_copy(d->ty_i64, UL_TOK, "int64");
    gv3_ul_copy(d->ty_u32, UL_TOK, "uint32");
    gv3_ul_copy(d->ty_f64, UL_TOK, "float64");
    gv3_ul_copy(d->ty_bool, UL_TOK, "bool");
    gv3_ul_copy(d->ty_void, UL_TOK, "");
    gv3_ul_copy(d->ty_array, UL_TOK, "[]int64");
    gv3_ul_copy(d->kw_fn, UL_TOK, "func");
    gv3_ul_copy(d->kw_while, UL_TOK, "for");
    gv3_ul_copy(d->kw_decl, UL_TOK, "var");
    gv3_ul_copy(d->comment, UL_TOK, "//");
    gv3_ul_copy(d->file_ext, UL_TOK, "go");
    gv3_ul_copy(d->toolchain, UL_TOK, "go");
    gv3_ul_copy(d->module_head, UL_PROD, "package main\n\n");
    d->block = UL_BLOCK_BRACE;
    d->param_form = UL_PARAM_NAME_TYPE;
    d->ret_form = UL_RET_AFTER;
    d->arr_form = UL_ARR_SLICE;
    d->len_form = UL_LEN_CALL;
    d->fn_form = UL_FN_CSTYLE;
    d->index_base = 0;
    d->cond_paren = 0;
    d->typed_decl = 1;
    d->dynamic_ty = 0;
    d->stmt_semi = 0;
    d->allow_ty = ul_all_ty();
    return SEM_OK;
}

int gv3_lang_schema_fill_lua(UlLangDef *d) {
    int rc;
    rc = gv3_lang_schema_init(d, "lua");
    if (rc != SEM_OK) return rc;
    gv3_ul_copy(d->ty_i64, UL_TOK, "number");
    gv3_ul_copy(d->ty_u32, UL_TOK, "number");
    gv3_ul_copy(d->ty_f64, UL_TOK, "number");
    gv3_ul_copy(d->ty_bool, UL_TOK, "boolean");
    gv3_ul_copy(d->ty_array, UL_TOK, "table");
    gv3_ul_copy(d->op[AIXD_OP_DIV], UL_TOK, "//");
    gv3_ul_copy(d->op[AIXD_OP_EQ], UL_TOK, "==");
    gv3_ul_copy(d->op[AIXD_OP_NE], UL_TOK, "~=");
    gv3_ul_copy(d->op[AIXD_OP_AND], UL_TOK, "and");
    gv3_ul_copy(d->op[AIXD_OP_OR], UL_TOK, "or");
    gv3_ul_copy(d->op[AIXD_OP_NOT], UL_TOK, "not");
    gv3_ul_copy(d->kw_fn, UL_TOK, "function");
    gv3_ul_copy(d->kw_then, UL_TOK, "then");
    gv3_ul_copy(d->kw_do, UL_TOK, "do");
    gv3_ul_copy(d->kw_decl, UL_TOK, "local");
    gv3_ul_copy(d->comment, UL_TOK, "--");
    gv3_ul_copy(d->file_ext, UL_TOK, "lua");
    gv3_ul_copy(d->toolchain, UL_TOK, "lua");
    d->block = UL_BLOCK_END;
    d->param_form = UL_PARAM_NAME;
    d->ret_form = UL_RET_NONE;
    d->arr_form = UL_ARR_PLAIN;
    d->len_form = UL_LEN_HASH;
    d->fn_form = UL_FN_END;
    d->index_base = 1;
    d->cond_paren = 0;
    d->typed_decl = 0;
    d->dynamic_ty = 1;
    d->stmt_semi = 0;
    d->allow_ty = ul_all_ty();
    return SEM_OK;
}

int gv3_lang_schema_fill_powershell(UlLangDef *d) {
    int rc;
    rc = gv3_lang_schema_init(d, "powershell");
    if (rc != SEM_OK) return rc;
    if (gv3_lang_schema_alias(d, "ps1") != SEM_OK) return SEM_CAPACITY;
    if (gv3_lang_schema_alias(d, "ps") != SEM_OK) return SEM_CAPACITY;
    gv3_ul_copy(d->ty_i64, UL_TOK, "long");
    gv3_ul_copy(d->ty_u32, UL_TOK, "uint32");
    gv3_ul_copy(d->ty_f64, UL_TOK, "double");
    gv3_ul_copy(d->ty_bool, UL_TOK, "bool");
    gv3_ul_copy(d->ty_array, UL_TOK, "object");
    gv3_ul_copy(d->op[AIXD_OP_EQ], UL_TOK, "-eq");
    gv3_ul_copy(d->op[AIXD_OP_NE], UL_TOK, "-ne");
    gv3_ul_copy(d->op[AIXD_OP_LT], UL_TOK, "-lt");
    gv3_ul_copy(d->op[AIXD_OP_LE], UL_TOK, "-le");
    gv3_ul_copy(d->op[AIXD_OP_GT], UL_TOK, "-gt");
    gv3_ul_copy(d->op[AIXD_OP_GE], UL_TOK, "-ge");
    gv3_ul_copy(d->op[AIXD_OP_AND], UL_TOK, "-and");
    gv3_ul_copy(d->op[AIXD_OP_OR], UL_TOK, "-or");
    gv3_ul_copy(d->op[AIXD_OP_NOT], UL_TOK, "-not");
    gv3_ul_copy(d->kw_fn, UL_TOK, "function");
    gv3_ul_copy(d->kw_param, UL_TOK, "param");
    gv3_ul_copy(d->ident_prefix, UL_TOK, "$");
    gv3_ul_copy(d->len_field, UL_TOK, "Count");
    gv3_ul_copy(d->comment, UL_TOK, "#");
    gv3_ul_copy(d->file_ext, UL_TOK, "ps1");
    gv3_ul_copy(d->toolchain, UL_TOK, "powershell");
    d->block = UL_BLOCK_BRACE;
    d->param_form = UL_PARAM_NAME;
    d->ret_form = UL_RET_NONE;
    d->arr_form = UL_ARR_PLAIN;
    d->len_form = UL_LEN_FIELD;
    d->fn_form = UL_FN_PS;
    d->index_base = 0;
    d->cond_paren = 1;
    d->typed_decl = 0;
    d->dynamic_ty = 1;
    d->stmt_semi = 0;
    d->allow_ty = ul_int_ty() | (1u << AIXD_TY_F64);
    return SEM_OK;
}

int gv3_lang_schema_fill_ruby(UlLangDef *d) {
    int rc;
    rc = gv3_lang_schema_init(d, "ruby");
    if (rc != SEM_OK) return rc;
    if (gv3_lang_schema_alias(d, "rb") != SEM_OK) return SEM_CAPACITY;
    gv3_ul_copy(d->ty_i64, UL_TOK, "Integer");
    gv3_ul_copy(d->ty_u32, UL_TOK, "Integer");
    gv3_ul_copy(d->ty_f64, UL_TOK, "Float");
    gv3_ul_copy(d->ty_bool, UL_TOK, "Boolean");
    gv3_ul_copy(d->ty_array, UL_TOK, "Array");
    gv3_ul_copy(d->op[AIXD_OP_DIV], UL_TOK, "/");
    gv3_ul_copy(d->op[AIXD_OP_AND], UL_TOK, "&&");
    gv3_ul_copy(d->op[AIXD_OP_OR], UL_TOK, "||");
    gv3_ul_copy(d->op[AIXD_OP_NOT], UL_TOK, "!");
    gv3_ul_copy(d->kw_fn, UL_TOK, "def");
    gv3_ul_copy(d->kw_then, UL_TOK, "");
    gv3_ul_copy(d->kw_do, UL_TOK, "");
    gv3_ul_copy(d->kw_decl, UL_TOK, "");
    gv3_ul_copy(d->len_field, UL_TOK, "length");
    gv3_ul_copy(d->comment, UL_TOK, "#");
    gv3_ul_copy(d->file_ext, UL_TOK, "rb");
    gv3_ul_copy(d->toolchain, UL_TOK, "ruby");
    d->block = UL_BLOCK_END;
    d->param_form = UL_PARAM_NAME;
    d->ret_form = UL_RET_NONE;
    d->arr_form = UL_ARR_PLAIN;
    d->len_form = UL_LEN_FIELD;
    d->fn_form = UL_FN_END;
    d->index_base = 0;
    d->cond_paren = 0;
    d->typed_decl = 0;
    d->dynamic_ty = 1;
    d->stmt_semi = 0;
    d->allow_ty = ul_all_ty();
    return SEM_OK;
}

int gv3_lang_schema_fill_php(UlLangDef *d) {
    int rc;
    rc = gv3_lang_schema_init(d, "php");
    if (rc != SEM_OK) return rc;
    gv3_ul_copy(d->ty_i64, UL_TOK, "int");
    gv3_ul_copy(d->ty_u32, UL_TOK, "int");
    gv3_ul_copy(d->ty_f64, UL_TOK, "float");
    gv3_ul_copy(d->ty_bool, UL_TOK, "bool");
    gv3_ul_copy(d->ty_array, UL_TOK, "array");
    gv3_ul_copy(d->op[AIXD_OP_AND], UL_TOK, "&&");
    gv3_ul_copy(d->op[AIXD_OP_OR], UL_TOK, "||");
    gv3_ul_copy(d->op[AIXD_OP_NOT], UL_TOK, "!");
    gv3_ul_copy(d->kw_fn, UL_TOK, "function");
    gv3_ul_copy(d->kw_decl, UL_TOK, "");
    gv3_ul_copy(d->ident_prefix, UL_TOK, "$");
    gv3_ul_copy(d->comment, UL_TOK, "//");
    gv3_ul_copy(d->file_ext, UL_TOK, "php");
    gv3_ul_copy(d->toolchain, UL_TOK, "php");
    gv3_ul_copy(d->module_head, UL_PROD, "<?php\n");
    d->block = UL_BLOCK_BRACE;
    d->param_form = UL_PARAM_NAME;
    d->ret_form = UL_RET_NONE;
    d->arr_form = UL_ARR_PLAIN;
    d->len_form = UL_LEN_CALL;
    d->fn_form = UL_FN_CSTYLE;
    d->index_base = 0;
    d->cond_paren = 1;
    d->typed_decl = 0;
    d->dynamic_ty = 1;
    d->stmt_semi = 1;
    d->allow_ty = ul_all_ty();
    return SEM_OK;
}

int gv3_lang_schema_fill_ulc(UlLangDef *d) {
    int rc;
    rc = gv3_lang_schema_init(d, "ulc");
    if (rc != SEM_OK) return rc;
    if (gv3_lang_schema_alias(d, "cstyle") != SEM_OK) return SEM_CAPACITY;
    gv3_ul_copy(d->ty_i64, UL_TOK, "i64");
    gv3_ul_copy(d->ty_u32, UL_TOK, "u32");
    gv3_ul_copy(d->ty_f64, UL_TOK, "f64");
    gv3_ul_copy(d->ty_bool, UL_TOK, "bool");
    gv3_ul_copy(d->ty_void, UL_TOK, "void");
    gv3_ul_copy(d->ty_array, UL_TOK, "i64[]");
    gv3_ul_copy(d->kw_fn, UL_TOK, "fn");
    gv3_ul_copy(d->kw_decl, UL_TOK, "let");
    gv3_ul_copy(d->comment, UL_TOK, "//");
    gv3_ul_copy(d->file_ext, UL_TOK, "ulc");
    gv3_ul_copy(d->toolchain, UL_TOK, "");
    d->block = UL_BLOCK_BRACE;
    d->param_form = UL_PARAM_TYPE_NAME;
    d->ret_form = UL_RET_BEFORE;
    d->arr_form = UL_ARR_SUFFIX;
    d->len_form = UL_LEN_CALL;
    d->fn_form = UL_FN_CSTYLE;
    d->index_base = 0;
    d->cond_paren = 1;
    d->typed_decl = 1;
    d->dynamic_ty = 0;
    d->stmt_semi = 1;
    d->allow_ty = ul_all_ty();
    return SEM_OK;
}
