/* Walk shared IR and emit source from the registered definition. Kernel32 only. */
#include "gv3_lang_emit.h"
#include "gv3_lang_infer.h"
#include "gv3_lang_types.h"

typedef struct {
    const UlLangDef *d;
    const AixdIr *ir;
    char *out;
    u32 cap, n;
    u32 indent;
    int err;
} UlEmit;

static int eput(UlEmit *e, const char *s) {
    u32 i = 0;
    if (!e || e->err) return 0;
    if (!s) return 1;
    while (s[i]) {
        if (e->n + 1 >= e->cap) {
            e->err = SEM_CAPACITY;
            return 0;
        }
        e->out[e->n++] = s[i++];
    }
    e->out[e->n] = 0;
    return 1;
}

static int eindent(UlEmit *e) {
    u32 i;
    for (i = 0; i < e->indent; i++)
        if (!eput(e, "    ")) return 0;
    return 1;
}

static int enl(UlEmit *e) {
    return eput(e, "\n");
}

static int eident(UlEmit *e, const char *name) {
    if (e->d->ident_prefix[0] && !eput(e, e->d->ident_prefix)) return 0;
    return eput(e, name);
}

static int eexpr(UlEmit *e, int id);
static int estmt(UlEmit *e, int id);

static int estmt_list(UlEmit *e, int id) {
    u32 guard = 0;
    while (id >= 0 && (u32)id < e->ir->count && guard++ < AIXD_NODE_MAX) {
        const AixdNode *n = &e->ir->node[id];
        if (n->kind == AIXD_SEQ) {
            if (!estmt_list(e, n->a) || !estmt_list(e, n->b)) return 0;
            return 1;
        }
        if (!estmt(e, id)) return 0;
        id = n->c;
    }
    return 1;
}

static int ecall_args(UlEmit *e, int id) {
    u32 first = 1, guard = 0;
    while (id >= 0 && (u32)id < e->ir->count && guard++ < AIXD_PARAM_MAX) {
        if (!first && !eput(e, ", ")) return 0;
        first = 0;
        if (!eexpr(e, id)) return 0;
        id = e->ir->node[id].c;
    }
    return 1;
}

static int eexpr(UlEmit *e, int id) {
    const AixdNode *n;
    char num[24];
    const char *op;
    if (e->err) return 0;
    if (id < 0 || (u32)id >= e->ir->count) {
        e->err = SEM_INVALID;
        return 0;
    }
    n = &e->ir->node[id];
    if (n->kind == AIXD_CONST) {
        if (n->ty == AIXD_TY_BOOL) {
            if (e->d->bool_as_int) return eput(e, n->num ? "1" : "0");
            return eput(e, n->num ? e->d->kw_true : e->d->kw_false);
        }
        gv3_ul_i64(n->num, num, sizeof num);
        return eput(e, num);
    }
    if (n->kind == AIXD_VAR || n->kind == AIXD_PARAM) return eident(e, n->name);
    if (n->kind == AIXD_UNARY) {
        op = gv3_lang_schema_op(e->d, n->op);
        if (!op || !op[0]) {
            e->err = SEM_UNKNOWN;
            return 0;
        }
        if (!eput(e, "(") || !eput(e, op) || !eput(e, " ") || !eexpr(e, n->a) || !eput(e, ")"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_BINARY) {
        op = gv3_lang_schema_op(e->d, n->op);
        if (n->op == AIXD_OP_DIV && n->ty == AIXD_TY_F64 && e->d->op_div_f64[0])
            op = e->d->op_div_f64;
        if (!op || !op[0]) {
            e->err = SEM_UNKNOWN;
            return 0;
        }
        if (!eput(e, "(") || !eexpr(e, n->a) || !eput(e, " ") || !eput(e, op) ||
            !eput(e, " ") || !eexpr(e, n->b) || !eput(e, ")"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_INDEX || n->kind == AIXD_LOAD) {
        if (!eexpr(e, n->a) || !eput(e, "[")) return 0;
        if (e->d->index_base == 1) {
            if (!eput(e, "((") || !eexpr(e, n->b) || !eput(e, ")+1)")) return 0;
        } else {
            if (!eexpr(e, n->b)) return 0;
        }
        return eput(e, "]");
    }
    if (n->kind == AIXD_LEN) {
        if (e->d->len_form == UL_LEN_HASH) {
            if (!eput(e, "#") || !eexpr(e, n->a)) return 0;
            return 1;
        }
        if (e->d->len_form == UL_LEN_FIELD) {
            if (!eexpr(e, n->a) || !eput(e, ".") || !eput(e, e->d->len_field)) return 0;
            return 1;
        }
        if (!eput(e, "len(") || !eexpr(e, n->a) || !eput(e, ")")) return 0;
        return 1;
    }
    if (n->kind == AIXD_CALL) {
        if (!eput(e, n->name) || !eput(e, "(") || !ecall_args(e, n->a) || !eput(e, ")"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_ARRAY) {
        e->err = SEM_UNKNOWN;
        return 0;
    }
    e->err = SEM_UNKNOWN;
    return 0;
}

static int econd(UlEmit *e, int id) {
    if (e->d->cond_paren && !eput(e, "(")) return 0;
    if (!eexpr(e, id)) return 0;
    if (e->d->cond_paren && !eput(e, ")")) return 0;
    return 1;
}

static int estmt(UlEmit *e, int id) {
    const AixdNode *n;
    char spell[UL_TOK];
    if (id < 0) return 1;
    if ((u32)id >= e->ir->count) {
        e->err = SEM_INVALID;
        return 0;
    }
    n = &e->ir->node[id];
    if (n->kind == AIXD_SEQ) return estmt_list(e, id);
    if (!eindent(e)) return 0;
    if (n->kind == AIXD_DECL) {
        if (e->d->kw_decl[0] && (!eput(e, e->d->kw_decl) || !eput(e, " "))) return 0;
        if (e->d->typed_decl && !e->d->dynamic_ty && e->d->param_form == UL_PARAM_TYPE_NAME) {
            if (gv3_lang_types_spell(e->d, n->ty ? n->ty : AIXD_TY_I64, spell, sizeof spell) != SEM_OK) {
                e->err = SEM_UNKNOWN;
                return 0;
            }
            if (spell[0] && (!eput(e, spell) || !eput(e, " "))) return 0;
            if (!eident(e, n->name)) return 0;
        } else {
            if (!eident(e, n->name)) return 0;
            if (e->d->typed_decl && !e->d->dynamic_ty) {
                if (gv3_lang_types_spell(e->d, n->ty ? n->ty : AIXD_TY_I64, spell, sizeof spell) != SEM_OK) {
                    e->err = SEM_UNKNOWN;
                    return 0;
                }
                if (!eput(e, " ") || !eput(e, spell)) return 0;
            }
        }
        if (n->a >= 0) {
            if (!eput(e, " = ") || !eexpr(e, n->a)) return 0;
        }
        if (e->d->stmt_semi && !eput(e, ";")) return 0;
        return enl(e);
    }
    if (n->kind == AIXD_ASSIGN) {
        if (!eident(e, n->name) || !eput(e, " = ") || !eexpr(e, n->a)) return 0;
        if (e->d->stmt_semi && !eput(e, ";")) return 0;
        return enl(e);
    }
    if (n->kind == AIXD_STORE || n->kind == AIXD_MEMSTORE) {
        if (!eexpr(e, n->a) || !eput(e, "[")) return 0;
        if (e->d->index_base == 1) {
            if (!eput(e, "((") || !eexpr(e, n->b) || !eput(e, ")+1)")) return 0;
        } else {
            if (!eexpr(e, n->b)) return 0;
        }
        if (!eput(e, "] = ") || !eexpr(e, (int)n->num)) return 0;
        if (e->d->stmt_semi && !eput(e, ";")) return 0;
        return enl(e);
    }
    if (n->kind == AIXD_RETURN) {
        if (!eput(e, e->d->kw_return)) return 0;
        if (n->a >= 0) {
            if (!eput(e, " ") || !eexpr(e, n->a)) return 0;
        }
        if (e->d->stmt_semi && !eput(e, ";")) return 0;
        return enl(e);
    }
    if (n->kind == AIXD_IF) {
        if (!eput(e, e->d->kw_if) || !eput(e, " ") || !econd(e, n->a)) return 0;
        if (e->d->block == UL_BLOCK_END) {
            if (e->d->kw_then[0] && (!eput(e, " ") || !eput(e, e->d->kw_then))) return 0;
            if (!enl(e)) return 0;
        } else {
            if (!eput(e, " {") || !enl(e)) return 0;
        }
        e->indent++;
        if (!estmt_list(e, n->b)) return 0;
        e->indent--;
        if ((int)n->num >= 0) {
            if (!eindent(e)) return 0;
            if (e->d->block == UL_BLOCK_BRACE) {
                if (!eput(e, "} ") || !eput(e, e->d->kw_else) || !eput(e, " {") || !enl(e))
                    return 0;
            } else {
                if (!eput(e, e->d->kw_else) || !enl(e)) return 0;
            }
            e->indent++;
            if (!estmt_list(e, (int)n->num)) return 0;
            e->indent--;
        }
        if (!eindent(e)) return 0;
        if (e->d->block == UL_BLOCK_BRACE) {
            if (!eput(e, "}") || !enl(e)) return 0;
        } else {
            if (!eput(e, "end") || !enl(e)) return 0;
        }
        return 1;
    }
    if (n->kind == AIXD_WHILE) {
        if (!eput(e, e->d->kw_while) || !eput(e, " ") || !econd(e, n->a)) return 0;
        if (e->d->block == UL_BLOCK_END) {
            if (e->d->kw_do[0] && (!eput(e, " ") || !eput(e, e->d->kw_do))) return 0;
            if (!enl(e)) return 0;
        } else {
            if (!eput(e, " {") || !enl(e)) return 0;
        }
        e->indent++;
        if (!estmt_list(e, n->b)) return 0;
        e->indent--;
        if (!eindent(e)) return 0;
        if (e->d->block == UL_BLOCK_BRACE) {
            if (!eput(e, "}") || !enl(e)) return 0;
        } else {
            if (!eput(e, "end") || !enl(e)) return 0;
        }
        return 1;
    }
    if (n->kind == AIXD_CALL) {
        if (!eexpr(e, id)) return 0;
        if (e->d->stmt_semi && !eput(e, ";")) return 0;
        return enl(e);
    }
    e->err = SEM_UNKNOWN;
    return 0;
}

static int eparams(UlEmit *e, int p) {
    u32 first = 1, guard = 0;
    char buf[96];
    int rc;
    while (p >= 0 && (u32)p < e->ir->count && e->ir->node[p].kind == AIXD_PARAM &&
           guard++ < AIXD_PARAM_MAX) {
        const AixdNode *n = &e->ir->node[p];
        if (!first && !eput(e, ", ")) return 0;
        first = 0;
        if (n->ty == AIXD_TY_ARRAY)
            rc = gv3_lang_types_array_param(e->d, n->name, n->ety, buf, sizeof buf);
        else
            rc = gv3_lang_types_scalar_param(e->d, n->name, n->ty, buf, sizeof buf);
        if (rc != SEM_OK) {
            e->err = rc;
            return 0;
        }
        if (!eput(e, buf)) return 0;
        p = n->c;
    }
    return 1;
}

static int efn(UlEmit *e, int fn) {
    const AixdNode *n;
    char spell[UL_TOK];
    if (fn < 0 || (u32)fn >= e->ir->count || e->ir->node[fn].kind != AIXD_FN) {
        e->err = SEM_INVALID;
        return 0;
    }
    n = &e->ir->node[fn];
    if (!eput(e, e->d->kw_fn) || !eput(e, " ")) return 0;
    if (e->d->ret_form == UL_RET_BEFORE && n->ty != AIXD_TY_VOID) {
        if (gv3_lang_types_spell(e->d, n->ty ? n->ty : AIXD_TY_I64, spell, sizeof spell) != SEM_OK) {
            e->err = SEM_UNKNOWN;
            return 0;
        }
        if (spell[0] && (!eput(e, spell) || !eput(e, " "))) return 0;
    }
    if (!eput(e, n->name)) return 0;
    if (e->d->fn_form != UL_FN_PS) {
        if (!eput(e, "(") || !eparams(e, n->a) || !eput(e, ")")) return 0;
    }
    if (e->d->ret_form == UL_RET_AFTER && n->ty != AIXD_TY_VOID && !e->d->dynamic_ty) {
        if (gv3_lang_types_spell(e->d, n->ty ? n->ty : AIXD_TY_I64, spell, sizeof spell) != SEM_OK) {
            e->err = SEM_UNKNOWN;
            return 0;
        }
        if (spell[0] && (!eput(e, " ") || !eput(e, spell))) return 0;
    }
    if (e->d->fn_form == UL_FN_END) {
        if (!enl(e)) return 0;
        e->indent = 1;
        if (e->d->fn_form == UL_FN_PS) {
        }
        if (!estmt_list(e, n->b)) return 0;
        e->indent = 0;
        if (!eput(e, "end") || !enl(e)) return 0;
        return 1;
    }
    if (!eput(e, " {") || !enl(e)) return 0;
    e->indent = 1;
    if (e->d->fn_form == UL_FN_PS) {
        if (!eindent(e) || !eput(e, e->d->kw_param) || !eput(e, "(") || !eparams(e, n->a) ||
            !eput(e, ")") || !enl(e))
            return 0;
    }
    if (!estmt_list(e, n->b)) return 0;
    e->indent = 0;
    if (!eput(e, "}") || !enl(e)) return 0;
    return 1;
}

int gv3_lang_emit_ir(const UlLangDef *d, const AixdIr *ir, char *out, u32 cap) {
    UlEmit e;
    AixdIr tmp;
    u32 i;
    int rc;
    if (!out || cap < 2) return SEM_INVALID;
    out[0] = 0;
    if (!d || !ir) return SEM_INVALID;
    rc = gv3_lang_schema_validate(d);
    if (rc != SEM_OK) return rc;
    tmp = *ir;
    rc = gv3_lang_infer_ir(d, &tmp);
    if (rc != SEM_OK) return rc;
    gv3_ul_zero(&e, (u32)sizeof e);
    e.d = d;
    e.ir = &tmp;
    e.out = out;
    e.cap = cap;
    if (d->module_head[0] && !eput(&e, d->module_head)) {
        out[0] = 0;
        return e.err ? e.err : SEM_CAPACITY;
    }
    for (i = 0; i < tmp.count; i++) {
        if (tmp.node[i].kind != AIXD_FN) continue;
        if (e.n && tmp.node[i].kind == AIXD_FN && !eput(&e, "\n") && e.err) {
            out[0] = 0;
            return e.err;
        }
        if (!efn(&e, (int)i)) {
            out[0] = 0;
            return e.err ? e.err : SEM_UNKNOWN;
        }
    }
    if (!e.n) {
        out[0] = 0;
        return SEM_UNKNOWN;
    }
    return SEM_OK;
}
