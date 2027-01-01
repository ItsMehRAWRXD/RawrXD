/* Definition-driven lowering from source into shared AIXD IR. Kernel32 only. */
#include "gv3_lang_lower.h"
#include "gv3_lang_grammar.h"

typedef struct {
    const UlLangDef *d;
    UlLex lx;
    AixdIr *ir;
    int err;
    u32 depth;
    char decl[AIXD_BIND_MAX][UL_NAME];
    u32 dty[AIXD_BIND_MAX];
    u32 ndecl;
} UlParse;

static int pdeclared(UlParse *p, const char *name) {
    u32 i;
    for (i = 0; i < p->ndecl; i++)
        if (gv3_ul_eq(p->decl[i], name)) return 1;
    return 0;
}

static int pmark_ty(UlParse *p, const char *name, u32 ty) {
    u32 i;
    for (i = 0; i < p->ndecl; i++) {
        if (gv3_ul_eq(p->decl[i], name)) {
            if (ty == AIXD_TY_ARRAY) p->dty[i] = ty;
            return 1;
        }
    }
    if (p->ndecl >= AIXD_BIND_MAX) return 0;
    gv3_ul_copy(p->decl[p->ndecl], UL_NAME, name);
    p->dty[p->ndecl] = ty ? ty : AIXD_TY_I64;
    p->ndecl++;
    return 1;
}

static int pmark(UlParse *p, const char *name) {
    return pmark_ty(p, name, AIXD_TY_I64);
}

static u32 plook_ty(UlParse *p, const char *name) {
    u32 i;
    for (i = 0; i < p->ndecl; i++)
        if (gv3_ul_eq(p->decl[i], name)) return p->dty[i];
    return AIXD_TY_I64;
}

static int pfail(UlParse *p, int rc) {
    if (p && !p->err) p->err = rc;
    return -1;
}

static int pexpr(UlParse *p);
static int pstmt(UlParse *p);

static int ppeek_text(UlParse *p, const char *s) {
    UlTok t;
    if (gv3_lang_grammar_peek(&p->lx, &t) != SEM_OK) return 0;
    return gv3_ul_eq(t.text, s);
}

static int pident(UlParse *p, char *name, u32 cap) {
    UlTok t;
    if (gv3_lang_grammar_take(&p->lx, &t) != SEM_OK) return 0;
    if (t.kind != UL_TK_ID) return 0;
    gv3_ul_copy(name, cap, t.text);
    return 1;
}

static int pskip_type(UlParse *p) {
    UlTok t;
    if (p->d->dynamic_ty) return 1;
    if (gv3_lang_grammar_peek(&p->lx, &t) != SEM_OK) return 0;
    if (t.kind != UL_TK_ID) return 1;
    if (gv3_ul_eq(t.text, p->d->ty_i64) || gv3_ul_eq(t.text, p->d->ty_u32) ||
        gv3_ul_eq(t.text, p->d->ty_f64) || gv3_ul_eq(t.text, p->d->ty_bool) ||
        gv3_ul_eq(t.text, p->d->ty_array) || gv3_ul_eq(t.text, "table") ||
        gv3_ul_eq(t.text, "object") || gv3_ul_eq(t.text, "long") ||
        gv3_ul_eq(t.text, "number")) {
        p->lx.p++;
        return 1;
    }
    return 1;
}

static int parray_brackets(UlParse *p) {
    if (!ppeek_text(p, "[")) return 0;
    p->lx.p++;
    return gv3_lang_grammar_accept(&p->lx, "]");
}

static int parray_type(UlParse *p, u32 *is_arr) {
    *is_arr = 0;
    if (p->d->arr_form == UL_ARR_SLICE && ppeek_text(p, "[")) {
        if (!parray_brackets(p)) return 0;
        *is_arr = 1;
        pskip_type(p);
        return 1;
    }
    if (p->d->arr_form == UL_ARR_SUFFIX && ppeek_text(p, "[")) {
        if (!parray_brackets(p)) return 0;
        *is_arr = 1;
        return 1;
    }
    return 1;
}

static int pprimary(UlParse *p) {
    UlTok t;
    int a, b, id;
    char name[UL_NAME];
    u32 op;
    if (p->depth++ > AIXD_DEPTH_MAX) return pfail(p, SEM_CAPACITY);
    if (gv3_lang_grammar_peek(&p->lx, &t) != SEM_OK) {
        p->depth--;
        return pfail(p, SEM_INVALID);
    }
    if (t.kind == UL_TK_NUM) {
        p->lx.p++;
        id = gv3_aixd_const_i64(p->ir, t.num, AIXD_TY_I64);
        p->depth--;
        return id < 0 ? pfail(p, SEM_CAPACITY) : id;
    }
    if (t.kind == UL_TK_KW && gv3_ul_eq(t.text, p->d->kw_true)) {
        p->lx.p++;
        id = gv3_aixd_const_bool(p->ir, 1);
        p->depth--;
        return id < 0 ? pfail(p, SEM_CAPACITY) : id;
    }
    if (t.kind == UL_TK_KW && gv3_ul_eq(t.text, p->d->kw_false)) {
        p->lx.p++;
        id = gv3_aixd_const_bool(p->ir, 0);
        p->depth--;
        return id < 0 ? pfail(p, SEM_CAPACITY) : id;
    }
    if (p->d->len_form == UL_LEN_HASH && ppeek_text(p, "#")) {
        p->lx.p++;
        a = pprimary(p);
        id = a < 0 ? -1 : gv3_aixd_len(p->ir, a);
        p->depth--;
        return id < 0 ? pfail(p, p->err ? p->err : SEM_CAPACITY) : id;
    }
    if (gv3_ul_eq(t.text, "len") && t.kind == UL_TK_ID) {
        p->lx.p++;
        if (!gv3_lang_grammar_accept(&p->lx, "(")) {
            p->depth--;
            return pfail(p, SEM_UNKNOWN);
        }
        a = pexpr(p);
        if (!gv3_lang_grammar_accept(&p->lx, ")")) {
            p->depth--;
            return pfail(p, SEM_UNKNOWN);
        }
        id = a < 0 ? -1 : gv3_aixd_len(p->ir, a);
        p->depth--;
        return id < 0 ? pfail(p, p->err ? p->err : SEM_CAPACITY) : id;
    }
    if (gv3_lang_grammar_accept(&p->lx, "(")) {
        a = pexpr(p);
        if (!gv3_lang_grammar_accept(&p->lx, ")")) {
            p->depth--;
            return pfail(p, SEM_UNKNOWN);
        }
        /* Lua 1-based index adjustment emits ((idx)+1). Invert when required. */
        p->depth--;
        return a;
    }
    if (t.kind == UL_TK_OP && (gv3_ul_eq(t.text, p->d->op[AIXD_OP_NOT]) ||
                               gv3_ul_eq(t.text, p->d->op[AIXD_OP_NEG]) ||
                               gv3_ul_eq(t.text, "-"))) {
        p->lx.p++;
        op = gv3_ul_eq(t.text, p->d->op[AIXD_OP_NOT]) ? AIXD_OP_NOT : AIXD_OP_NEG;
        a = pprimary(p);
        id = a < 0 ? -1 : gv3_aixd_unary(p->ir, op, a, op == AIXD_OP_NOT ? AIXD_TY_BOOL : AIXD_TY_I64);
        p->depth--;
        return id < 0 ? pfail(p, p->err ? p->err : SEM_CAPACITY) : id;
    }
    if (t.kind == UL_TK_KW && p->d->op[AIXD_OP_NOT][0] && gv3_ul_eq(t.text, p->d->op[AIXD_OP_NOT])) {
        p->lx.p++;
        a = pprimary(p);
        id = a < 0 ? -1 : gv3_aixd_unary(p->ir, AIXD_OP_NOT, a, AIXD_TY_BOOL);
        p->depth--;
        return id < 0 ? pfail(p, p->err ? p->err : SEM_CAPACITY) : id;
    }
    if (t.kind == UL_TK_ID) {
        p->lx.p++;
        gv3_ul_copy(name, UL_NAME, t.text);
        if (gv3_lang_grammar_accept(&p->lx, "(")) {
            int first = -1, last = -1, arg;
            if (!ppeek_text(p, ")")) {
                for (;;) {
                    arg = pexpr(p);
                    if (arg < 0) {
                        p->depth--;
                        return -1;
                    }
                    if (first < 0) first = arg;
                    if (last >= 0 && gv3_aixd_set_c(p->ir, last, arg) != SEM_OK) {
                        p->depth--;
                        return pfail(p, SEM_INVALID);
                    }
                    last = arg;
                    if (gv3_lang_grammar_accept(&p->lx, ",")) continue;
                    break;
                }
            }
            if (!gv3_lang_grammar_accept(&p->lx, ")")) {
                p->depth--;
                return pfail(p, SEM_UNKNOWN);
            }
            id = gv3_aixd_call(p->ir, name, first, AIXD_TY_I64);
            p->depth--;
            return id < 0 ? pfail(p, SEM_CAPACITY) : id;
        }
        id = gv3_aixd_var(p->ir, name, plook_ty(p, name));
        if (id < 0) {
            p->depth--;
            return pfail(p, SEM_CAPACITY);
        }
        if (gv3_lang_grammar_accept(&p->lx, "[")) {
            b = pexpr(p);
            if (!gv3_lang_grammar_accept(&p->lx, "]")) {
                p->depth--;
                return pfail(p, SEM_UNKNOWN);
            }
            if (p->d->index_base == 1) {
                int one = gv3_aixd_const_i64(p->ir, 1, AIXD_TY_I64);
                if (one < 0 || b < 0) {
                    p->depth--;
                    return pfail(p, SEM_CAPACITY);
                }
                b = gv3_aixd_binary(p->ir, AIXD_OP_SUB, b, one, AIXD_TY_I64);
            }
            id = gv3_aixd_index(p->ir, id, b, AIXD_TY_I64);
        } else if (p->d->len_form == UL_LEN_FIELD && gv3_lang_grammar_accept(&p->lx, ".")) {
            if (!pident(p, name, UL_NAME) || !gv3_ul_eq(name, p->d->len_field)) {
                p->depth--;
                return pfail(p, SEM_UNKNOWN);
            }
            id = gv3_aixd_len(p->ir, id);
        }
        p->depth--;
        return id < 0 ? pfail(p, SEM_CAPACITY) : id;
    }
    p->depth--;
    return pfail(p, SEM_UNKNOWN);
}

static int pbinop(UlParse *p, int left, int (*rhs)(UlParse *), u32 min_op, u32 max_op) {
    UlTok t;
    u32 op;
    int right, id;
    for (;;) {
        if (gv3_lang_grammar_peek(&p->lx, &t) != SEM_OK) return left;
        if (t.kind != UL_TK_OP && t.kind != UL_TK_KW) return left;
        if (!gv3_lang_grammar_op_id(p->d, t.text, &op)) return left;
        if (op < min_op || op > max_op) return left;
        p->lx.p++;
        right = rhs(p);
        if (right < 0) return -1;
        id = gv3_aixd_binary(p->ir, op, left, right, (op >= AIXD_OP_EQ && op <= AIXD_OP_OR) ? AIXD_TY_BOOL : AIXD_TY_I64);
        if (id < 0) return pfail(p, SEM_CAPACITY);
        left = id;
    }
}

static int pmul(UlParse *p) {
    int left = pprimary(p);
    if (left < 0) return -1;
    return pbinop(p, left, pprimary, AIXD_OP_MUL, AIXD_OP_MOD);
}

static int padd(UlParse *p) {
    int left = pmul(p);
    if (left < 0) return -1;
    return pbinop(p, left, pmul, AIXD_OP_ADD, AIXD_OP_SUB);
}

static int pcmp(UlParse *p) {
    int left = padd(p);
    if (left < 0) return -1;
    return pbinop(p, left, padd, AIXD_OP_EQ, AIXD_OP_GE);
}

static int pand(UlParse *p) {
    int left = pcmp(p);
    if (left < 0) return -1;
    return pbinop(p, left, pcmp, AIXD_OP_AND, AIXD_OP_AND);
}

static int pexpr(UlParse *p) {
    int left = pand(p);
    if (left < 0) return -1;
    return pbinop(p, left, pand, AIXD_OP_OR, AIXD_OP_OR);
}

static int pblock_end(UlParse *p) {
    return ppeek_text(p, "}") || ppeek_text(p, "end") || ppeek_text(p, p->d->kw_else);
}

static int pstmt_list_until_end(UlParse *p) {
    int first = -1, last = -1, st;
    while (!pblock_end(p)) {
        UlTok t;
        if (gv3_lang_grammar_peek(&p->lx, &t) != SEM_OK) return pfail(p, SEM_INVALID);
        if (t.kind == UL_TK_EOF) break;
        st = pstmt(p);
        if (st < 0) return -1;
        if (first < 0) first = st;
        if (last >= 0 && gv3_aixd_set_c(p->ir, last, st) != SEM_OK) return pfail(p, SEM_INVALID);
        last = st;
        while (p->ir->node[last].c >= 0) last = p->ir->node[last].c;
    }
    return first;
}

static int pstmt(UlParse *p) {
    UlTok t;
    char name[UL_NAME];
    int cond, then_s, else_s, body, expr, id, next;
    if (gv3_lang_grammar_peek(&p->lx, &t) != SEM_OK) return pfail(p, SEM_INVALID);
    if (t.kind == UL_TK_KW && gv3_ul_eq(t.text, p->d->kw_return)) {
        p->lx.p++;
        expr = -1;
        if (!pblock_end(p) && !ppeek_text(p, ";")) {
            UlTok u;
            gv3_lang_grammar_peek(&p->lx, &u);
            if (u.kind != UL_TK_EOF && !(u.kind == UL_TK_KW && (gv3_ul_eq(u.text, p->d->kw_else) || gv3_ul_eq(u.text, "end"))))
                expr = pexpr(p);
        }
        if (expr < 0 && p->err) return -1;
        id = gv3_aixd_return(p->ir, expr, -1);
        gv3_lang_grammar_accept(&p->lx, ";");
        return id < 0 ? pfail(p, SEM_CAPACITY) : id;
    }
    if (t.kind == UL_TK_KW && gv3_ul_eq(t.text, p->d->kw_if)) {
        p->lx.p++;
        if (p->d->cond_paren && !gv3_lang_grammar_accept(&p->lx, "(")) return pfail(p, SEM_UNKNOWN);
        cond = pexpr(p);
        if (p->d->cond_paren && !gv3_lang_grammar_accept(&p->lx, ")")) return pfail(p, SEM_UNKNOWN);
        if (p->d->kw_then[0]) gv3_lang_grammar_accept(&p->lx, p->d->kw_then);
        if (p->d->block == UL_BLOCK_BRACE && !gv3_lang_grammar_accept(&p->lx, "{"))
            return pfail(p, SEM_UNKNOWN);
        then_s = pstmt_list_until_end(p);
        else_s = -1;
        if (p->d->block == UL_BLOCK_BRACE) {
            if (!gv3_lang_grammar_accept(&p->lx, "}")) return pfail(p, SEM_UNKNOWN);
        }
        if (ppeek_text(p, p->d->kw_else)) {
            p->lx.p++;
            if (p->d->block == UL_BLOCK_BRACE && !gv3_lang_grammar_accept(&p->lx, "{"))
                return pfail(p, SEM_UNKNOWN);
            else_s = pstmt_list_until_end(p);
            if (p->d->block == UL_BLOCK_BRACE && !gv3_lang_grammar_accept(&p->lx, "}"))
                return pfail(p, SEM_UNKNOWN);
        }
        if (p->d->block == UL_BLOCK_END && !gv3_lang_grammar_accept(&p->lx, "end"))
            return pfail(p, SEM_UNKNOWN);
        id = gv3_aixd_if(p->ir, cond, then_s, else_s, -1);
        return id < 0 ? pfail(p, SEM_CAPACITY) : id;
    }
    if (t.kind == UL_TK_KW && gv3_ul_eq(t.text, p->d->kw_while)) {
        p->lx.p++;
        if (p->d->cond_paren && !gv3_lang_grammar_accept(&p->lx, "(")) return pfail(p, SEM_UNKNOWN);
        cond = pexpr(p);
        if (p->d->cond_paren && !gv3_lang_grammar_accept(&p->lx, ")")) return pfail(p, SEM_UNKNOWN);
        if (p->d->kw_do[0]) gv3_lang_grammar_accept(&p->lx, p->d->kw_do);
        if (p->d->block == UL_BLOCK_BRACE && !gv3_lang_grammar_accept(&p->lx, "{"))
            return pfail(p, SEM_UNKNOWN);
        body = pstmt_list_until_end(p);
        if (p->d->block == UL_BLOCK_BRACE) {
            if (!gv3_lang_grammar_accept(&p->lx, "}")) return pfail(p, SEM_UNKNOWN);
        } else if (!gv3_lang_grammar_accept(&p->lx, "end")) {
            return pfail(p, SEM_UNKNOWN);
        }
        id = gv3_aixd_while(p->ir, cond, body, -1);
        return id < 0 ? pfail(p, SEM_CAPACITY) : id;
    }
    if (t.kind == UL_TK_KW && p->d->kw_decl[0] && gv3_ul_eq(t.text, p->d->kw_decl)) {
        p->lx.p++;
        if (p->d->param_form == UL_PARAM_TYPE_NAME && !p->d->dynamic_ty)
            pskip_type(p);
        if (!pident(p, name, UL_NAME)) return pfail(p, SEM_UNKNOWN);
        pskip_type(p);
        expr = -1;
        if (gv3_lang_grammar_accept(&p->lx, "=")) expr = pexpr(p);
        gv3_lang_grammar_accept(&p->lx, ";");
        if (!pmark(p, name)) return pfail(p, SEM_CAPACITY);
        id = gv3_aixd_decl(p->ir, name, AIXD_TY_I64, expr, -1);
        return id < 0 ? pfail(p, SEM_CAPACITY) : id;
    }
    if (t.kind == UL_TK_ID) {
        UlTok n1;
        u32 save = p->lx.p;
        gv3_ul_copy(name, UL_NAME, t.text);
        p->lx.p++;
        if (gv3_lang_grammar_peek(&p->lx, &n1) == SEM_OK && gv3_ul_eq(n1.text, "=")) {
            p->lx.p++;
            expr = pexpr(p);
            gv3_lang_grammar_accept(&p->lx, ";");
            if (!pdeclared(p, name)) {
                if (!pmark(p, name)) return pfail(p, SEM_CAPACITY);
                id = gv3_aixd_decl(p->ir, name, AIXD_TY_I64, expr, -1);
            } else {
                id = gv3_aixd_assign(p->ir, name, expr, -1);
            }
            return id < 0 ? pfail(p, SEM_CAPACITY) : id;
        }
        if (gv3_lang_grammar_peek(&p->lx, &n1) == SEM_OK && gv3_ul_eq(n1.text, "[")) {
            int arr, idx, val;
            p->lx.p = save;
            if (!pmark_ty(p, name, AIXD_TY_ARRAY)) return pfail(p, SEM_CAPACITY);
            arr = gv3_aixd_var(p->ir, name, AIXD_TY_ARRAY);
            p->lx.p++;
            if (!gv3_lang_grammar_accept(&p->lx, "[")) return pfail(p, SEM_UNKNOWN);
            idx = pexpr(p);
            if (!gv3_lang_grammar_accept(&p->lx, "]")) return pfail(p, SEM_UNKNOWN);
            if (p->d->index_base == 1) {
                int one = gv3_aixd_const_i64(p->ir, 1, AIXD_TY_I64);
                idx = gv3_aixd_binary(p->ir, AIXD_OP_SUB, idx, one, AIXD_TY_I64);
            }
            if (!gv3_lang_grammar_accept(&p->lx, "=")) return pfail(p, SEM_UNKNOWN);
            val = pexpr(p);
            gv3_lang_grammar_accept(&p->lx, ";");
            id = gv3_aixd_store(p->ir, arr, idx, val, -1);
            return id < 0 ? pfail(p, SEM_CAPACITY) : id;
        }
        p->lx.p = save;
        expr = pexpr(p);
        gv3_lang_grammar_accept(&p->lx, ";");
        if (expr < 0) return -1;
        next = expr;
        return next;
    }
    return pfail(p, SEM_UNKNOWN);
}

static int pmodule_head(UlParse *p) {
    UlTok t;
    if (gv3_lang_grammar_peek(&p->lx, &t) != SEM_OK) return 0;
    if (t.kind == UL_TK_KW && gv3_ul_eq(t.text, "package")) {
        p->lx.p++;
        gv3_lang_grammar_accept(&p->lx, "main");
        return 1;
    }
    return 1;
}

static int pparam_list(UlParse *p, int *first_out) {
    char name[UL_NAME];
    int first = -1, last = -1, id;
    u32 is_arr = 0;
    *first_out = -1;
    if (ppeek_text(p, ")")) {
        return 1;
    }
    for (;;) {
        is_arr = 0;
        if (p->d->param_form == UL_PARAM_TYPE_NAME) {
            pskip_type(p);
            if (!parray_type(p, &is_arr)) return 0;
            if (!pident(p, name, UL_NAME)) return 0;
            if (!is_arr && p->d->arr_form == UL_ARR_SUFFIX) {
                if (!parray_type(p, &is_arr)) return 0;
            }
        } else {
            if (!pident(p, name, UL_NAME)) return 0;
            if (!parray_type(p, &is_arr)) return 0;
            if (!p->d->dynamic_ty) pskip_type(p);
        }
        id = gv3_aixd_param(p->ir, name, is_arr ? AIXD_TY_ARRAY : AIXD_TY_I64, -1);
        if (id < 0) return 0;
        if (!pmark_ty(p, name, is_arr ? AIXD_TY_ARRAY : AIXD_TY_I64)) return 0;
        if (is_arr && gv3_aixd_set_ety(p->ir, id, AIXD_TY_I64) != SEM_OK) return 0;
        if (first < 0) first = id;
        if (last >= 0) p->ir->node[last].c = id;
        last = id;
        if (gv3_lang_grammar_accept(&p->lx, ",")) continue;
        break;
    }
    *first_out = first;
    return 1;
}

static int pfunction(UlParse *p) {
    UlTok t;
    char name[UL_NAME];
    int params = -1, body, fn;
    p->ndecl = 0;
    if (gv3_lang_grammar_peek(&p->lx, &t) != SEM_OK) return 0;
    if (!(t.kind == UL_TK_KW && gv3_ul_eq(t.text, p->d->kw_fn))) return 0;
    p->lx.p++;
    if (p->d->ret_form == UL_RET_BEFORE) pskip_type(p);
    if (!pident(p, name, UL_NAME)) return 0;
    if (p->d->fn_form != UL_FN_PS) {
        if (!gv3_lang_grammar_accept(&p->lx, "(")) return 0;
        if (!pparam_list(p, &params)) return 0;
        if (!gv3_lang_grammar_accept(&p->lx, ")")) return 0;
    }
    if (p->d->ret_form == UL_RET_AFTER) pskip_type(p);
    if (p->d->fn_form == UL_FN_END) {
        body = pstmt_list_until_end(p);
        if (!gv3_lang_grammar_accept(&p->lx, "end")) return 0;
    } else {
        if (!gv3_lang_grammar_accept(&p->lx, "{")) return 0;
        if (p->d->fn_form == UL_FN_PS) {
            if (!gv3_lang_grammar_accept(&p->lx, p->d->kw_param)) return 0;
            if (!gv3_lang_grammar_accept(&p->lx, "(")) return 0;
            if (!pparam_list(p, &params)) return 0;
            if (!gv3_lang_grammar_accept(&p->lx, ")")) return 0;
        }
        body = pstmt_list_until_end(p);
        if (!gv3_lang_grammar_accept(&p->lx, "}")) return 0;
    }
    fn = gv3_aixd_fn(p->ir, name, AIXD_TY_I64, params, body);
    if (fn < 0) return 0;
    if (p->ir->root < 0) p->ir->root = fn;
    return 1;
}

static void pfix_arrays(AixdIr *ir) {
    u32 i, j;
    if (!ir) return;
    for (i = 0; i < ir->count; i++) {
        int a = ir->node[i].a;
        if ((ir->node[i].kind == AIXD_INDEX || ir->node[i].kind == AIXD_LOAD ||
             ir->node[i].kind == AIXD_LEN || ir->node[i].kind == AIXD_STORE) &&
            a >= 0 && (u32)a < ir->count) {
            if (ir->node[a].kind == AIXD_VAR || ir->node[a].kind == AIXD_PARAM) {
                ir->node[a].ty = AIXD_TY_ARRAY;
                if (!ir->node[a].ety) ir->node[a].ety = AIXD_TY_I64;
                for (j = 0; j < ir->count; j++) {
                    if ((ir->node[j].kind == AIXD_VAR || ir->node[j].kind == AIXD_PARAM) &&
                        gv3_ul_eq(ir->node[j].name, ir->node[a].name)) {
                        ir->node[j].ty = AIXD_TY_ARRAY;
                        if (!ir->node[j].ety) ir->node[j].ety = AIXD_TY_I64;
                    }
                }
            }
        }
    }
}

int gv3_lang_lower_src(const UlLangDef *d, const char *src, AixdIr *ir) {
    UlParse p;
    UlTok t;
    int rc, saw = 0;
    if (!d || !src || !ir) return SEM_INVALID;
    rc = gv3_lang_schema_validate(d);
    if (rc != SEM_OK) return rc;
    if (gv3_aixd_init(ir) != SEM_OK) return SEM_INVALID;
    gv3_ul_zero(&p, (u32)sizeof p);
    p.d = d;
    p.ir = ir;
    rc = gv3_lang_grammar_lex(d, src, &p.lx);
    if (rc != SEM_OK) return rc;
    pmodule_head(&p);
    for (;;) {
        if (gv3_lang_grammar_peek(&p.lx, &t) != SEM_OK) return SEM_INVALID;
        if (t.kind == UL_TK_EOF) break;
        if (!pfunction(&p)) return p.err ? p.err : SEM_UNKNOWN;
        saw = 1;
        if (p.err) return p.err;
    }
    if (!saw) return SEM_UNKNOWN;
    pfix_arrays(ir);
    rc = gv3_aixd_validate(ir);
    if (rc != SEM_OK) return rc;
    return SEM_OK;
}
