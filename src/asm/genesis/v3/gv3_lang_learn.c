/* Parse a language definition text and register it. Kernel32 only. */
#include "gv3_lang_learn.h"
#include "gv3_lang_registry.h"

static int ul_line(const char *s, u32 *i, char *key, u32 kcap, char *val, u32 vcap) {
    u32 n = 0;
    if (!s || !i || !key || !val) return 0;
    while (s[*i] == '\r' || s[*i] == '\n') (*i)++;
    if (!s[*i]) return 0;
    while (s[*i] == ' ' || s[*i] == '\t') (*i)++;
    if (s[*i] == '#' || (s[*i] == '/' && s[*i + 1] == '/')) {
        while (s[*i] && s[*i] != '\n') (*i)++;
        return ul_line(s, i, key, kcap, val, vcap);
    }
    n = 0;
    while (s[*i] && s[*i] != '=' && s[*i] != '\n' && n + 1 < kcap) key[n++] = s[(*i)++];
    key[n] = 0;
    while (n && (key[n - 1] == ' ' || key[n - 1] == '\t')) key[--n] = 0;
    if (s[*i] != '=') return -1;
    (*i)++;
    while (s[*i] == ' ' || s[*i] == '\t') (*i)++;
    n = 0;
    while (s[*i] && s[*i] != '\n' && s[*i] != '\r' && n + 1 < vcap) val[n++] = s[(*i)++];
    val[n] = 0;
    while (n && (val[n - 1] == ' ' || val[n - 1] == '\t')) val[--n] = 0;
    return 1;
}

static u32 ul_u32(const char *s) {
    u32 v = 0;
    if (!s) return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (u32)(*s - '0');
        s++;
    }
    return v;
}

static int ul_set(UlLangDef *d, const char *key, const char *val) {
    if (gv3_ul_eq(key, "name")) gv3_ul_copy(d->name, UL_NAME, val);
    else if (gv3_ul_eq(key, "alias")) return gv3_lang_schema_alias(d, val);
    else if (gv3_ul_eq(key, "ty.i64")) gv3_ul_copy(d->ty_i64, UL_TOK, val);
    else if (gv3_ul_eq(key, "ty.u32")) gv3_ul_copy(d->ty_u32, UL_TOK, val);
    else if (gv3_ul_eq(key, "ty.f64")) gv3_ul_copy(d->ty_f64, UL_TOK, val);
    else if (gv3_ul_eq(key, "ty.bool")) gv3_ul_copy(d->ty_bool, UL_TOK, val);
    else if (gv3_ul_eq(key, "ty.array")) gv3_ul_copy(d->ty_array, UL_TOK, val);
    else if (gv3_ul_eq(key, "op.add")) gv3_ul_copy(d->op[AIXD_OP_ADD], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.sub")) gv3_ul_copy(d->op[AIXD_OP_SUB], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.mul")) gv3_ul_copy(d->op[AIXD_OP_MUL], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.div")) gv3_ul_copy(d->op[AIXD_OP_DIV], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.mod")) gv3_ul_copy(d->op[AIXD_OP_MOD], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.eq")) gv3_ul_copy(d->op[AIXD_OP_EQ], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.ne")) gv3_ul_copy(d->op[AIXD_OP_NE], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.lt")) gv3_ul_copy(d->op[AIXD_OP_LT], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.le")) gv3_ul_copy(d->op[AIXD_OP_LE], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.gt")) gv3_ul_copy(d->op[AIXD_OP_GT], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.ge")) gv3_ul_copy(d->op[AIXD_OP_GE], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.and")) gv3_ul_copy(d->op[AIXD_OP_AND], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.or")) gv3_ul_copy(d->op[AIXD_OP_OR], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.not")) gv3_ul_copy(d->op[AIXD_OP_NOT], UL_TOK, val);
    else if (gv3_ul_eq(key, "op.neg")) gv3_ul_copy(d->op[AIXD_OP_NEG], UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.fn")) gv3_ul_copy(d->kw_fn, UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.if")) gv3_ul_copy(d->kw_if, UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.else")) gv3_ul_copy(d->kw_else, UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.while")) gv3_ul_copy(d->kw_while, UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.do")) gv3_ul_copy(d->kw_do, UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.then")) gv3_ul_copy(d->kw_then, UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.return")) gv3_ul_copy(d->kw_return, UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.decl")) gv3_ul_copy(d->kw_decl, UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.true")) gv3_ul_copy(d->kw_true, UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.false")) gv3_ul_copy(d->kw_false, UL_TOK, val);
    else if (gv3_ul_eq(key, "kw.param")) gv3_ul_copy(d->kw_param, UL_TOK, val);
    else if (gv3_ul_eq(key, "ident_prefix")) gv3_ul_copy(d->ident_prefix, UL_TOK, val);
    else if (gv3_ul_eq(key, "len_field")) gv3_ul_copy(d->len_field, UL_TOK, val);
    else if (gv3_ul_eq(key, "comment")) gv3_ul_copy(d->comment, UL_TOK, val);
    else if (gv3_ul_eq(key, "file_ext")) gv3_ul_copy(d->file_ext, UL_TOK, val);
    else if (gv3_ul_eq(key, "toolchain")) gv3_ul_copy(d->toolchain, UL_TOK, val);
    else if (gv3_ul_eq(key, "module_head")) gv3_ul_copy(d->module_head, UL_PROD, val);
    else if (gv3_ul_eq(key, "block")) d->block = gv3_ul_eq(val, "end") ? UL_BLOCK_END : UL_BLOCK_BRACE;
    else if (gv3_ul_eq(key, "fn_form")) {
        if (gv3_ul_eq(val, "end")) d->fn_form = UL_FN_END;
        else if (gv3_ul_eq(val, "ps")) d->fn_form = UL_FN_PS;
        else d->fn_form = UL_FN_CSTYLE;
    } else if (gv3_ul_eq(key, "param_form")) d->param_form = ul_u32(val);
    else if (gv3_ul_eq(key, "ret_form")) d->ret_form = ul_u32(val);
    else if (gv3_ul_eq(key, "arr_form")) d->arr_form = ul_u32(val);
    else if (gv3_ul_eq(key, "len_form")) d->len_form = ul_u32(val);
    else if (gv3_ul_eq(key, "index_base")) d->index_base = ul_u32(val);
    else if (gv3_ul_eq(key, "cond_paren")) d->cond_paren = ul_u32(val);
    else if (gv3_ul_eq(key, "typed_decl")) d->typed_decl = ul_u32(val);
    else if (gv3_ul_eq(key, "dynamic_ty")) d->dynamic_ty = ul_u32(val);
    else if (gv3_ul_eq(key, "stmt_semi")) d->stmt_semi = ul_u32(val);
    else if (gv3_ul_eq(key, "bool_as_int")) d->bool_as_int = ul_u32(val);
    else return SEM_UNKNOWN;
    return SEM_OK;
}

typedef struct {
    u32 block;
    u32 fn;
    u32 index_base;
    u32 ident_prefix;
    u32 stmt_semi;
    u32 while_kw;
    u32 dynamic_ty;
} UlSeen;

static int ul_parse_spec(const char *text, UlLangDef *out, UlSeen *seen) {
    char key[UL_TOK], val[UL_PROD];
    u32 i = 0;
    int rc, line;
    if (!text || !out) return SEM_INVALID;
    if (seen) gv3_ul_zero(seen, (u32)sizeof *seen);
    rc = gv3_lang_schema_init(out, "pending");
    if (rc != SEM_OK) return rc;
    for (;;) {
        line = ul_line(text, &i, key, sizeof key, val, sizeof val);
        if (line == 0) break;
        if (line < 0) return SEM_INVALID;
        rc = ul_set(out, key, val);
        if (rc != SEM_OK) return rc;
        if (seen) {
            if (gv3_ul_eq(key, "block")) seen->block = 1;
            else if (gv3_ul_eq(key, "kw.fn")) seen->fn = 1;
            else if (gv3_ul_eq(key, "index_base")) seen->index_base = 1;
            else if (gv3_ul_eq(key, "ident_prefix")) seen->ident_prefix = 1;
            else if (gv3_ul_eq(key, "stmt_semi")) seen->stmt_semi = 1;
            else if (gv3_ul_eq(key, "kw.while")) seen->while_kw = 1;
            else if (gv3_ul_eq(key, "dynamic_ty")) seen->dynamic_ty = 1;
        }
    }
    if (gv3_ul_eq(out->name, "pending") || !out->name[0]) return SEM_INVALID;
    return SEM_OK;
}

int gv3_lang_learn_text(const char *text, UlLangDef *out) {
    int rc = ul_parse_spec(text, out, 0);
    if (rc != SEM_OK) return rc;
    return gv3_lang_schema_validate(out);
}

static int ul_word_at(const char *s, u32 i, const char *w) {
    u32 n, k;
    if (!s || !w) return 0;
    n = gv3_ul_len(w);
    if (!n) return 0;
    if (i && gv3_ul_isid(s[i - 1])) return 0;
    for (k = 0; k < n; k++)
        if (s[i + k] != w[k]) return 0;
    if (gv3_ul_isid(s[i + n])) return 0;
    return 1;
}

static int ul_has_word(const char *s, const char *w) {
    u32 i;
    if (!s || !w || !w[0]) return 0;
    for (i = 0; s[i]; i++)
        if (ul_word_at(s, i, w)) return 1;
    return 0;
}

static int ul_infer_fn(UlLangDef *d, const char *snippet) {
    static const char *cands[] = { "function", "func", "def", "fn", "proc", "sub", 0 };
    u32 i, hits = 0, last = 0;
    if (d->kw_fn[0]) return SEM_OK;
    if (!snippet || !snippet[0]) return SEM_UNKNOWN;
    for (i = 0; cands[i]; i++) {
        if (ul_has_word(snippet, cands[i])) {
            hits++;
            last = i;
        }
    }
    if (hits != 1) return SEM_UNKNOWN;
    gv3_ul_copy(d->kw_fn, UL_TOK, cands[last]);
    return SEM_OK;
}

int gv3_lang_learn_complete(UlLangDef *d, const char *snippet) {
    int rc, brace = 0, endw = 0;
    if (!d) return SEM_INVALID;
    if (snippet && snippet[0]) {
        if (gv3_ul_contains(snippet, "{") && gv3_ul_contains(snippet, "}")) brace = 1;
        if (gv3_ul_contains(snippet, " end") || gv3_ul_starts(snippet, "end") ||
            gv3_ul_contains(snippet, "\nend"))
            endw = 1;
        if (brace && endw) return SEM_UNKNOWN;
    }
    rc = ul_infer_fn(d, snippet);
    if (rc != SEM_OK) return rc;
    if (snippet && snippet[0] && !brace && !endw && !d->kw_fn[0]) return SEM_UNKNOWN;
    if (snippet && snippet[0]) {
        if (!brace && !endw) {
            /* keep specified or default block only when the snippet is silent */
        } else if (brace) {
            d->block = UL_BLOCK_BRACE;
            if (d->fn_form == UL_FN_END) d->fn_form = UL_FN_CSTYLE;
        } else if (endw) {
            d->block = UL_BLOCK_END;
            d->fn_form = UL_FN_END;
        }
        if (!d->ident_prefix[0] && gv3_ul_contains(snippet, "$"))
            gv3_ul_copy(d->ident_prefix, UL_TOK, "$");
        if (gv3_ul_contains(snippet, ")+1)") || gv3_ul_contains(snippet, ")+ 1)"))
            d->index_base = 1;
        if (!d->kw_while[0]) {
            if (ul_has_word(snippet, "while")) gv3_ul_copy(d->kw_while, UL_TOK, "while");
            else if (ul_has_word(snippet, "for")) gv3_ul_copy(d->kw_while, UL_TOK, "for");
        } else if (ul_has_word(snippet, "for") && !ul_has_word(snippet, "while") &&
                   gv3_ul_eq(d->kw_while, "while")) {
            d->kw_while[0] = 0;
            gv3_ul_copy(d->kw_while, UL_TOK, "for");
        }
        if (gv3_ul_contains(snippet, ";")) d->stmt_semi = 1;
        if (gv3_ul_contains(snippet, "<?php") && !d->module_head[0])
            gv3_ul_copy(d->module_head, UL_PROD, "<?php\n");
        if (!d->comment[0]) {
            if (gv3_ul_contains(snippet, "//")) gv3_ul_copy(d->comment, UL_TOK, "//");
            else if (gv3_ul_contains(snippet, "#") && !gv3_ul_contains(snippet, "<?php"))
                gv3_ul_copy(d->comment, UL_TOK, "#");
        }
        if (!d->dynamic_ty && !d->ty_i64[0]) d->dynamic_ty = 1;
    }
    if (!d->kw_fn[0] || !d->kw_return[0]) return SEM_UNKNOWN;
    return gv3_lang_schema_validate(d);
}

int gv3_lang_learn_incomplete(const char *text, const char *snippet, UlLangDef *out) {
    UlSeen seen;
    int rc;
    if (!text || !out) return SEM_INVALID;
    rc = ul_parse_spec(text, out, &seen);
    if (rc != SEM_OK) return rc;
    if (!seen.block && snippet && snippet[0]) {
        rc = gv3_lang_learn_observe(out, snippet);
        if (rc != SEM_OK && rc != SEM_UNKNOWN) return rc;
        if (rc == SEM_UNKNOWN) {
            /* observe abstained; complete() will fail closed if still ambiguous */
        }
    } else if (seen.block && snippet && snippet[0]) {
        int brace = gv3_ul_contains(snippet, "{") && gv3_ul_contains(snippet, "}");
        int endw = gv3_ul_contains(snippet, " end") || gv3_ul_starts(snippet, "end") ||
                   gv3_ul_contains(snippet, "\nend");
        if (brace && endw) return SEM_UNKNOWN;
        if (out->block == UL_BLOCK_BRACE && endw && !brace) return SEM_CONFLICT;
        if (out->block == UL_BLOCK_END && brace && !endw) return SEM_CONFLICT;
    }
    if (seen.fn && snippet && snippet[0] && out->kw_fn[0] && !ul_has_word(snippet, out->kw_fn)) {
        /* specified keyword absent from snippet is allowed; generation uses the spec */
    }
    if (!seen.index_base && snippet && (gv3_ul_contains(snippet, ")+1)") ||
                                       gv3_ul_contains(snippet, ")+ 1)")))
        out->index_base = 1;
    if (!seen.ident_prefix && snippet && gv3_ul_contains(snippet, "$"))
        gv3_ul_copy(out->ident_prefix, UL_TOK, "$");
    if (!seen.stmt_semi && snippet && gv3_ul_contains(snippet, ";"))
        out->stmt_semi = 1;
    if (!seen.while_kw && snippet) {
        if (ul_has_word(snippet, "for") && !ul_has_word(snippet, "while"))
            gv3_ul_copy(out->kw_while, UL_TOK, "for");
    }
    if (!seen.dynamic_ty && !out->ty_i64[0]) out->dynamic_ty = 1;
    rc = gv3_lang_learn_complete(out, snippet);
    return rc;
}

int gv3_lang_learn_register_incomplete(const char *text, const char *snippet) {
    UlLangDef d;
    int rc = gv3_lang_learn_incomplete(text, snippet, &d);
    if (rc != SEM_OK) return rc;
    return gv3_lang_registry_add(&d);
}

int gv3_lang_learn_register(const char *text) {
    UlLangDef d;
    int rc = gv3_lang_learn_text(text, &d);
    if (rc != SEM_OK) return rc;
    return gv3_lang_registry_add(&d);
}

int gv3_lang_learn_observe(UlLangDef *d, const char *snippet) {
    int brace = 0, endw = 0;
    if (!d || !snippet) return SEM_INVALID;
    if (gv3_ul_contains(snippet, "{") && gv3_ul_contains(snippet, "}")) brace = 1;
    if (gv3_ul_contains(snippet, " end") || gv3_ul_starts(snippet, "end") ||
        gv3_ul_contains(snippet, "\nend"))
        endw = 1;
    if (brace && endw) return SEM_UNKNOWN;
    if (!brace && !endw) return SEM_UNKNOWN;
    d->block = endw ? UL_BLOCK_END : UL_BLOCK_BRACE;
    if (endw) d->fn_form = UL_FN_END;
    return SEM_OK;
}
