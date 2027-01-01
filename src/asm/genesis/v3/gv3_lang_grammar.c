/* Definition-driven tokenizer. Kernel32 only. */
#include "gv3_lang_grammar.h"

static int ul_kw_eq(const char *a, const char *b) {
    return a && b && b[0] && gv3_ul_eq(a, b);
}

int gv3_lang_grammar_is_kw(const UlLangDef *d, const char *s) {
    if (!d || !s) return 0;
    if (ul_kw_eq(s, d->kw_fn) || ul_kw_eq(s, d->kw_if) || ul_kw_eq(s, d->kw_else) ||
        ul_kw_eq(s, d->kw_while) || ul_kw_eq(s, d->kw_do) || ul_kw_eq(s, d->kw_then) ||
        ul_kw_eq(s, d->kw_return) || ul_kw_eq(s, d->kw_decl) || ul_kw_eq(s, d->kw_true) ||
        ul_kw_eq(s, d->kw_false) || ul_kw_eq(s, d->kw_param) || ul_kw_eq(s, d->kw_and_word) ||
        ul_kw_eq(s, d->kw_or_word) || ul_kw_eq(s, d->kw_not_word))
        return 1;
    if (gv3_ul_eq(s, "end") || gv3_ul_eq(s, "package") || gv3_ul_eq(s, "main")) return 1;
    if (gv3_ul_eq(s, d->op[AIXD_OP_AND]) || gv3_ul_eq(s, d->op[AIXD_OP_OR]) ||
        gv3_ul_eq(s, d->op[AIXD_OP_NOT])) {
        if (gv3_ul_isid0(s[0])) return 1;
    }
    if (d->op[AIXD_OP_EQ][0] == '-' && gv3_ul_eq(s, d->op[AIXD_OP_EQ])) return 1;
    return 0;
}

int gv3_lang_grammar_op_id(const UlLangDef *d, const char *s, u32 *op) {
    u32 i;
    if (!d || !s || !op) return 0;
    for (i = AIXD_OP_ADD; i <= AIXD_OP_NEG; i++) {
        if (d->op[i][0] && gv3_ul_eq(d->op[i], s)) {
            *op = i;
            return 1;
        }
    }
    if (d->op_div_f64[0] && gv3_ul_eq(d->op_div_f64, s)) {
        *op = AIXD_OP_DIV;
        return 1;
    }
    return 0;
}

static void ul_skip(UlLex *lx) {
    const UlLangDef *d;
    if (!lx || !lx->src) return;
    d = lx->def;
    for (;;) {
        while (lx->src[lx->i] && gv3_ul_space(lx->src[lx->i])) lx->i++;
        if (d && d->comment[0] && gv3_ul_starts(lx->src + lx->i, d->comment)) {
            while (lx->src[lx->i] && lx->src[lx->i] != '\n') lx->i++;
            continue;
        }
        break;
    }
}

static int ul_push(UlLex *lx, u32 kind, const char *text, i64 num) {
    UlTok *t;
    if (!lx || lx->n >= UL_TOK_MAX) {
        if (lx) lx->err = SEM_CAPACITY;
        return 0;
    }
    t = &lx->tok[lx->n++];
    gv3_ul_zero(t, (u32)sizeof *t);
    t->kind = kind;
    t->num = num;
    gv3_ul_copy(t->text, UL_TOK, text);
    return 1;
}

static u32 ul_longest_op(const UlLangDef *d, const char *s, char *out) {
    u32 i, best = 0, n;
    const char *cand;
    if (!d || !s || !out) return 0;
    out[0] = 0;
    for (i = 0; i < UL_OP_N; i++) {
        cand = d->op[i];
        if (!cand[0]) continue;
        n = gv3_ul_len(cand);
        if (n > best && gv3_ul_starts(s, cand)) {
            best = n;
            gv3_ul_copy(out, UL_TOK, cand);
        }
    }
    cand = d->op_div_f64;
    if (cand[0]) {
        n = gv3_ul_len(cand);
        if (n > best && gv3_ul_starts(s, cand)) {
            best = n;
            gv3_ul_copy(out, UL_TOK, cand);
        }
    }
    return best;
}

int gv3_lang_grammar_lex(const UlLangDef *d, const char *src, UlLex *lx) {
    char buf[UL_TOK];
    u32 n, opn;
    i64 v;
    if (!d || !src || !lx) return SEM_INVALID;
    if (gv3_ul_len(src) > UL_SRC_SCAN) return SEM_CAPACITY;
    gv3_ul_zero(lx, (u32)sizeof *lx);
    lx->def = d;
    lx->src = src;
    if (d->module_head[0] && gv3_ul_starts(src, d->module_head))
        lx->i = gv3_ul_len(d->module_head);
    else if (gv3_ul_starts(src, "<?php")) {
        lx->i = 5;
        while (src[lx->i] && src[lx->i] != '\n') lx->i++;
    }
    while (src[lx->i]) {
        ul_skip(lx);
        if (!src[lx->i]) break;
        if (d->ident_prefix[0] && gv3_ul_starts(src + lx->i, d->ident_prefix))
            lx->i += gv3_ul_len(d->ident_prefix);
        if (gv3_ul_isid0(src[lx->i])) {
            n = 0;
            while (gv3_ul_isid(src[lx->i]) && n + 1 < UL_TOK) buf[n++] = src[lx->i++];
            buf[n] = 0;
            if (gv3_lang_grammar_is_kw(d, buf) || gv3_ul_eq(buf, "end"))
                ul_push(lx, UL_TK_KW, buf, 0);
            else
                ul_push(lx, UL_TK_ID, buf, 0);
            if (lx->err) return lx->err;
            continue;
        }
        if (gv3_ul_digit(src[lx->i])) {
            n = 0;
            while (gv3_ul_digit(src[lx->i]) && n + 1 < UL_TOK) buf[n++] = src[lx->i++];
            buf[n] = 0;
            if (!gv3_ul_parse_i64(buf, &v)) return SEM_INVALID;
            ul_push(lx, UL_TK_NUM, buf, v);
            if (lx->err) return lx->err;
            continue;
        }
        opn = ul_longest_op(d, src + lx->i, buf);
        if (opn) {
            lx->i += opn;
            ul_push(lx, UL_TK_OP, buf, 0);
            if (lx->err) return lx->err;
            continue;
        }
        buf[0] = src[lx->i++];
        buf[1] = 0;
        if (buf[0] == '(' || buf[0] == ')' || buf[0] == '[' || buf[0] == ']' ||
            buf[0] == '{' || buf[0] == '}' || buf[0] == ',' || buf[0] == ';' ||
            buf[0] == '.' || buf[0] == ':' || buf[0] == '#' || buf[0] == '=') {
            ul_push(lx, UL_TK_PUNCT, buf, 0);
            if (lx->err) return lx->err;
            continue;
        }
        return SEM_UNKNOWN;
    }
    ul_push(lx, UL_TK_EOF, "", 0);
    lx->p = 0;
    return lx->err ? lx->err : SEM_OK;
}

int gv3_lang_grammar_peek(UlLex *lx, UlTok *out) {
    if (!lx || !out) return SEM_INVALID;
    if (lx->p >= lx->n) return SEM_INVALID;
    *out = lx->tok[lx->p];
    return SEM_OK;
}

int gv3_lang_grammar_take(UlLex *lx, UlTok *out) {
    int rc = gv3_lang_grammar_peek(lx, out);
    if (rc != SEM_OK) return rc;
    if (lx->tok[lx->p].kind != UL_TK_EOF) lx->p++;
    return SEM_OK;
}

int gv3_lang_grammar_accept(UlLex *lx, const char *text) {
    UlTok t;
    if (gv3_lang_grammar_peek(lx, &t) != SEM_OK) return 0;
    if (!gv3_ul_eq(t.text, text)) return 0;
    lx->p++;
    return 1;
}

int gv3_lang_grammar_expect(UlLex *lx, const char *text) {
    if (!gv3_lang_grammar_accept(lx, text)) return SEM_UNKNOWN;
    return SEM_OK;
}
