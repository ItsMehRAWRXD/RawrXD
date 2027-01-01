/* Type mapping for registered language definitions. Kernel32 only. */
#include "gv3_lang_types.h"

static int ul_put(char *out, u32 cap, u32 *n, const char *s) {
    u32 i = 0;
    if (!out || !cap || !n || !s) return 0;
    while (s[i]) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = s[i++];
    }
    out[*n] = 0;
    return 1;
}

int gv3_lang_types_ok(const UlLangDef *d, u32 ty) {
    const char *sp;
    if (!d) return 0;
    if (!gv3_lang_schema_allows_ty(d, ty)) return 0;
    if (ty == AIXD_TY_OBJECT) return 0;
    if (d->dynamic_ty) return 1;
    sp = gv3_lang_schema_ty(d, ty);
    if (ty == AIXD_TY_VOID) return 1;
    return sp && sp[0];
}

int gv3_lang_types_spell(const UlLangDef *d, u32 ty, char *out, u32 cap) {
    const char *sp;
    if (!out || cap < 2) return SEM_INVALID;
    out[0] = 0;
    if (!gv3_lang_types_ok(d, ty)) return SEM_UNKNOWN;
    if (d->dynamic_ty) return SEM_OK;
    sp = gv3_lang_schema_ty(d, ty);
    if (!sp) return SEM_UNKNOWN;
    gv3_ul_copy(out, cap, sp);
    return SEM_OK;
}

int gv3_lang_types_scalar_param(const UlLangDef *d, const char *name, u32 ty, char *out, u32 cap) {
    u32 n = 0;
    char spell[UL_TOK];
    if (!d || !name || !name[0] || !out || cap < 2) return SEM_INVALID;
    out[0] = 0;
    if (!gv3_lang_types_ok(d, ty ? ty : AIXD_TY_I64)) return SEM_UNKNOWN;
    if (d->ident_prefix[0] && !ul_put(out, cap, &n, d->ident_prefix)) return SEM_CAPACITY;
    if (d->param_form == UL_PARAM_TYPE_NAME) {
        if (gv3_lang_types_spell(d, ty ? ty : AIXD_TY_I64, spell, sizeof spell) != SEM_OK)
            return SEM_UNKNOWN;
        if (spell[0] && (!ul_put(out, cap, &n, spell) || !ul_put(out, cap, &n, " ")))
            return SEM_CAPACITY;
        if (!ul_put(out, cap, &n, name)) return SEM_CAPACITY;
        return SEM_OK;
    }
    if (!ul_put(out, cap, &n, name)) return SEM_CAPACITY;
    if (d->param_form == UL_PARAM_NAME_TYPE && !d->dynamic_ty) {
        if (gv3_lang_types_spell(d, ty ? ty : AIXD_TY_I64, spell, sizeof spell) != SEM_OK)
            return SEM_UNKNOWN;
        if (!ul_put(out, cap, &n, " ") || !ul_put(out, cap, &n, spell)) return SEM_CAPACITY;
    }
    return SEM_OK;
}

int gv3_lang_types_array_param(const UlLangDef *d, const char *name, u32 ety, char *out, u32 cap) {
    u32 n = 0;
    const char *elem;
    if (!d || !name || !name[0] || !out || cap < 2) return SEM_INVALID;
    out[0] = 0;
    if (!gv3_lang_types_ok(d, AIXD_TY_ARRAY)) return SEM_UNKNOWN;
    if (!gv3_lang_types_ok(d, ety ? ety : AIXD_TY_I64)) return SEM_UNKNOWN;
    elem = gv3_lang_schema_ty(d, ety ? ety : AIXD_TY_I64);
    if (d->param_form == UL_PARAM_TYPE_NAME && !d->dynamic_ty && d->arr_form != UL_ARR_PLAIN) {
        if (d->arr_form == UL_ARR_SLICE) {
            if (!ul_put(out, cap, &n, "[]")) return SEM_CAPACITY;
            if (elem && elem[0] && !ul_put(out, cap, &n, elem)) return SEM_CAPACITY;
            if (!ul_put(out, cap, &n, " ")) return SEM_CAPACITY;
        } else if (d->arr_form == UL_ARR_SUFFIX) {
            if (!elem || !elem[0]) return SEM_UNKNOWN;
            if (!ul_put(out, cap, &n, elem) || !ul_put(out, cap, &n, "[] ")) return SEM_CAPACITY;
        } else {
            return SEM_UNKNOWN;
        }
        if (d->ident_prefix[0] && !ul_put(out, cap, &n, d->ident_prefix)) return SEM_CAPACITY;
        if (!ul_put(out, cap, &n, name)) return SEM_CAPACITY;
        return SEM_OK;
    }
    if (d->ident_prefix[0] && !ul_put(out, cap, &n, d->ident_prefix)) return SEM_CAPACITY;
    if (!ul_put(out, cap, &n, name)) return SEM_CAPACITY;
    if (d->dynamic_ty || d->arr_form == UL_ARR_PLAIN) return SEM_OK;
    if (!elem || !elem[0]) return SEM_UNKNOWN;
    if (d->arr_form == UL_ARR_SLICE) {
        if (!ul_put(out, cap, &n, " []") || !ul_put(out, cap, &n, elem)) return SEM_CAPACITY;
        return SEM_OK;
    }
    if (d->arr_form == UL_ARR_SUFFIX) {
        if (!ul_put(out, cap, &n, " ") || !ul_put(out, cap, &n, elem) || !ul_put(out, cap, &n, "[]"))
            return SEM_CAPACITY;
        return SEM_OK;
    }
    return SEM_UNKNOWN;
}

int gv3_lang_types_check_ir(const UlLangDef *d, const AixdIr *ir) {
    u32 i;
    if (!d || !ir) return SEM_INVALID;
    for (i = 0; i < ir->count; i++) {
        u32 ty = ir->node[i].ty;
        u32 ety = ir->node[i].ety;
        if (ty && !gv3_lang_types_ok(d, ty) && ty != AIXD_TY_VOID && ty != AIXD_TY_NONE)
            return SEM_UNKNOWN;
        if (ety && !gv3_lang_types_ok(d, ety)) return SEM_UNKNOWN;
        if (ir->node[i].kind == AIXD_OBJECT || ir->node[i].kind == AIXD_IFACE ||
            ir->node[i].kind == AIXD_METHOD || ir->node[i].kind == AIXD_FIELD ||
            ir->node[i].kind == AIXD_FIELDSET || ir->node[i].kind == AIXD_ALLOC ||
            ir->node[i].kind == AIXD_LOAD || ir->node[i].kind == AIXD_MEMSTORE ||
            ir->node[i].kind == AIXD_UNSUPPORTED)
            return SEM_UNKNOWN;
        if (!gv3_lang_schema_allows_kind(d, ir->node[i].kind)) return SEM_UNKNOWN;
        if ((ir->node[i].kind == AIXD_UNARY || ir->node[i].kind == AIXD_BINARY) &&
            !gv3_lang_schema_allows_op(d, ir->node[i].op))
            return SEM_UNKNOWN;
    }
    return SEM_OK;
}
