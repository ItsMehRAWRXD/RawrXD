/* Foundational programming-rule catalog and SEM01-SEM30 support records. */
#include "gv3_gsr_priv.h"

GsrStore gsr;

static const GsrSemRec k_sem[GSR_SEM_N] = {
    {1, 1, 1, "SEM01", "primitive integer constant"},
    {2, 1, 1, "SEM02", "named variable binding"},
    {3, 1, 1, "SEM03", "integer addition operator"},
    {4, 1, 1, "SEM04", "integer subtraction operator"},
    {5, 1, 1, "SEM05", "integer multiplication operator"},
    {6, 1, 1, "SEM06", "integer division with nonzero divisor"},
    {7, 1, 1, "SEM07", "integer remainder with nonzero divisor"},
    {8, 1, 1, "SEM08", "integer comparison operators"},
    {9, 1, 1, "SEM09", "boolean and or not"},
    {10, 1, 1, "SEM10", "assignment statement"},
    {11, 1, 1, "SEM11", "sequential statement composition"},
    {12, 1, 1, "SEM12", "conditional branch"},
    {13, 1, 1, "SEM13", "bounded while loop"},
    {14, 1, 1, "SEM14", "function return"},
    {15, 1, 1, "SEM15", "bounded collection"},
    {16, 1, 1, "SEM16", "collection index"},
    {17, 1, 1, "SEM17", "collection length"},
    {18, 1, 1, "SEM18", "local declaration"},
    {19, 1, 1, "SEM19", "function abstraction"},
    {20, 1, 1, "SEM20", "fold or reduction principle"},
    {21, 1, 1, "SEM21", "fold identity element"},
    {22, 1, 1, "SEM22", "index-driven collection traversal"},
    {23, 1, 1, "SEM23", "compatible rule composition"},
    {24, 1, 1, "SEM24", "canonical equivalent rules"},
    {25, 1, 1, "SEM25", "composition constraints"},
    {26, 1, 1, "SEM26", "deterministic reconstruction path"},
    {27, 1, 1, "SEM27", "verification contracts"},
    {28, 1, 1, "SEM28", "verified principle retention"},
    {29, 1, 1, "SEM29", "bounded path expansion"},
    {30, 1, 1, "SEM30", "fail-closed abstain on unsupported"}
};

void gsr_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
int gsr_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static char gsr_low(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
int gsr_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (gsr_low(*a) != gsr_low(*b)) return 0; a++; b++; }
    return *a == *b;
}
u32 gsr_len(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
void gsr_zero(void *d, u32 n) { u8 *p = (u8 *)d; while (n--) *p++ = 0; }
void gsr_cpyb(void *d, const void *s, u32 n) {
    u8 *dd = (u8 *)d; const u8 *ss = (const u8 *)s;
    while (n--) *dd++ = *ss++;
}
u32 gsr_crc32(const void *p, u32 n) {
    const u8 *b = (const u8 *)p;
    u32 c = 0xffffffffu, i, k;
    if (!p && n) return 0;
    for (i = 0; i < n; i++) {
        c ^= b[i];
        for (k = 0; k < 8; k++) c = (c >> 1) ^ (0xedb88320u & (u32)(-(i64)(c & 1u)));
    }
    return ~c;
}

static void put_rule(GsrRule *r, u32 id, u32 kind, u32 support, u32 sem,
                     u32 knd, u32 ty, u32 ar, u32 ef, u32 dom, u32 ctrl, u32 idn, u32 comm,
                     const char *name) {
    gsr_zero(r, (u32)sizeof *r);
    r->id = id;
    r->kind = kind;
    r->support = support;
    r->sem_mask = sem;
    r->dim[GSR_D_KIND] = knd;
    r->dim[GSR_D_TYPE] = ty;
    r->dim[GSR_D_ARITY] = ar;
    r->dim[GSR_D_EFFECT] = ef;
    r->dim[GSR_D_DOMAIN] = dom;
    r->dim[GSR_D_CTRL] = ctrl;
    r->dim[GSR_D_IDENT] = idn;
    r->dim[GSR_D_COMM] = comm;
    gsr_copy(r->name, GSR_NAME, name);
}

static int addp(u32 id, u32 kind, u32 support, u32 sem,
                u32 knd, u32 ty, u32 ar, u32 ef, u32 dom, u32 ctrl, u32 idn, u32 comm,
                const char *name) {
    if (gsr.nprim >= GSR_PRIM_MAX) return 0;
    put_rule(&gsr.prim[gsr.nprim], id, kind, support, sem, knd, ty, ar, ef, dom, ctrl, idn, comm, name);
    gsr.nprim++;
    return 1;
}

static int add_path(u32 id, const u32 *st, u32 n) {
    u32 i;
    if (!st || !n || n > GSR_STEP_MAX || gsr.npath >= GSR_PATH_MAX) return 0;
    gsr.path[gsr.npath].used = 1;
    gsr.path[gsr.npath].id = id;
    gsr.path[gsr.npath].n = n;
    for (i = 0; i < n; i++) gsr.path[gsr.npath].step[i] = st[i];
    gsr.npath++;
    return 1;
}

int gsr_fill_canon(GsrRule *r);
int gv3_gsr_canonical(const GsrRule *r, char *out, u32 cap);

int gsr_need(void) { return gsr.ready ? GSR_OK : gv3_gsr_init(); }

int gsr_find(u32 id, const GsrRule **out) {
    u32 i;
    if (!out) return GSR_INVALID;
    *out = 0;
    if (gsr_need() != GSR_OK) return GSR_INVALID;
    for (i = 0; i < gsr.nprim; i++) if (gsr.prim[i].id == id) { *out = &gsr.prim[i]; return GSR_OK; }
    for (i = 0; i < gsr.ncomp; i++) if (gsr.comp[i].id == id) { *out = &gsr.comp[i]; return GSR_OK; }
    return GSR_ABSTAIN;
}

int gv3_gsr_init(void) {
    u32 i;
    static const u32 sum_path[] = {
        GSR_ST_BIND_COLL, GSR_ST_DECL_ACC, GSR_ST_DECL_IDX, GSR_ST_LOOP_LT_LEN,
        GSR_ST_ACC_ADD_IDX, GSR_ST_INC_IDX, GSR_ST_RETURN_ACC
    };
    static const u32 prod_path[] = {
        GSR_ST_BIND_COLL, GSR_ST_DECL_ACC, GSR_ST_DECL_IDX, GSR_ST_LOOP_LT_LEN,
        GSR_ST_ACC_MUL_IDX, GSR_ST_INC_IDX, GSR_ST_RETURN_ACC
    };
    gsr_zero(&gsr, (u32)sizeof gsr);
    gsr.next_comp = GSR_COMP_ID0;

    addp(GSR_P_CONST, GSR_K_PRIM, 1, 1u << 0, GSR_KIND_EXPR, GSR_TY_I64, 0, 0, GSR_DOM_SCALAR, 0, 0, 0, "const_i64");
    addp(GSR_P_VAR, GSR_K_PRIM, 1, 1u << 1, GSR_KIND_EXPR, GSR_TY_I64, 0, 0, GSR_DOM_SCALAR, 0, 0, 0, "var");
    addp(GSR_P_ADD, GSR_K_PRIM, 1, 1u << 2, GSR_KIND_OP, GSR_TY_I64, 2, 0, GSR_DOM_SCALAR, 0, GSR_IDN_ADD0, 1, "add");
    addp(GSR_P_SUB, GSR_K_PRIM, 1, 1u << 3, GSR_KIND_OP, GSR_TY_I64, 2, 0, GSR_DOM_SCALAR, 0, 0, 0, "sub");
    addp(GSR_P_MUL, GSR_K_PRIM, 1, 1u << 4, GSR_KIND_OP, GSR_TY_I64, 2, 0, GSR_DOM_SCALAR, 0, GSR_IDN_MUL1, 1, "mul");
    addp(GSR_P_DIV, GSR_K_PRIM, 1, 1u << 5, GSR_KIND_OP, GSR_TY_I64, 2, 0, GSR_DOM_SCALAR, 0, 0, 0, "div");
    addp(GSR_P_MOD, GSR_K_PRIM, 1, 1u << 6, GSR_KIND_OP, GSR_TY_I64, 2, 0, GSR_DOM_SCALAR, 0, 0, 0, "mod");
    addp(GSR_P_EQ, GSR_K_PRIM, 1, 1u << 7, GSR_KIND_OP, GSR_TY_BOOL, 2, 0, GSR_DOM_SCALAR, 0, 0, 1, "eq");
    addp(GSR_P_LT, GSR_K_PRIM, 1, 1u << 7, GSR_KIND_OP, GSR_TY_BOOL, 2, 0, GSR_DOM_SCALAR, 0, 0, 0, "lt");
    addp(GSR_P_AND, GSR_K_PRIM, 1, 1u << 8, GSR_KIND_OP, GSR_TY_BOOL, 2, 0, GSR_DOM_SCALAR, 0, 0, 1, "and");
    addp(GSR_P_OR, GSR_K_PRIM, 1, 1u << 8, GSR_KIND_OP, GSR_TY_BOOL, 2, 0, GSR_DOM_SCALAR, 0, 0, 1, "or");
    addp(GSR_P_NOT, GSR_K_PRIM, 1, 1u << 8, GSR_KIND_OP, GSR_TY_BOOL, 1, 0, GSR_DOM_SCALAR, 0, 0, 0, "not");
    addp(GSR_P_ASSIGN, GSR_K_PRIM, 1, 1u << 9, GSR_KIND_STMT, GSR_TY_VOID, 2, 1, GSR_DOM_CTRL, GSR_CTRL_SEQ, 0, 0, "assign");
    addp(GSR_P_SEQ, GSR_K_PRIM, 1, 1u << 10, GSR_KIND_STMT, GSR_TY_VOID, 2, 1, GSR_DOM_CTRL, GSR_CTRL_SEQ, 0, 0, "seq");
    addp(GSR_P_IF, GSR_K_PRIM, 1, 1u << 11, GSR_KIND_STMT, GSR_TY_VOID, 2, 1, GSR_DOM_CTRL, GSR_CTRL_BRANCH, 0, 0, "if");
    addp(GSR_P_WHILE, GSR_K_PRIM, 1, 1u << 12, GSR_KIND_STMT, GSR_TY_VOID, 2, 1, GSR_DOM_CTRL, GSR_CTRL_LOOP, 0, 0, "while");
    addp(GSR_P_RETURN, GSR_K_PRIM, 1, 1u << 13, GSR_KIND_STMT, GSR_TY_I64, 1, 0, GSR_DOM_CTRL, GSR_CTRL_SEQ, 0, 0, "return");
    addp(GSR_P_ARRAY, GSR_K_PRIM, 1, 1u << 14, GSR_KIND_COLL, GSR_TY_ARRAY, 0, 0, GSR_DOM_COLL, 0, 0, 0, "array");
    addp(GSR_P_INDEX, GSR_K_PRIM, 1, 1u << 15, GSR_KIND_OP, GSR_TY_I64, 2, 0, GSR_DOM_COLL, 0, 0, 0, "index");
    addp(GSR_P_LEN, GSR_K_PRIM, 1, 1u << 16, GSR_KIND_OP, GSR_TY_I64, 1, 0, GSR_DOM_COLL, 0, 0, 0, "len");
    addp(GSR_P_DECL, GSR_K_PRIM, 1, 1u << 17, GSR_KIND_STMT, GSR_TY_VOID, 2, 1, GSR_DOM_CTRL, GSR_CTRL_SEQ, 0, 0, "decl");
    addp(GSR_P_FN, GSR_K_PRIM, 1, 1u << 18, GSR_KIND_FN, GSR_TY_I64, 2, 0, GSR_DOM_CTRL, 0, 0, 0, "fn");
    addp(GSR_P_FOLD_ADD, GSR_K_PRIM, 1, 1u << 19, GSR_KIND_PRINCIPLE, GSR_TY_I64, 2, 0, GSR_DOM_COLL, GSR_CTRL_LOOP, GSR_IDN_ADD0, 1, "fold_add");
    addp(GSR_P_IDENT_ADD, GSR_K_PRIM, 1, 1u << 20, GSR_KIND_IDENT, GSR_TY_I64, 0, 0, GSR_DOM_SCALAR, 0, GSR_IDN_ADD0, 0, "identity_add");
    addp(GSR_P_TRAVERSE, GSR_K_PRIM, 1, 1u << 21, GSR_KIND_TRAV, GSR_TY_ARRAY, 1, 0, GSR_DOM_COLL, GSR_CTRL_LOOP, 0, 0, "traverse");
    addp(GSR_P_SUM_COLL, GSR_K_PRINCIPLE, 1,
         (1u << 19) | (1u << 20) | (1u << 21) | (1u << 22) | (1u << 23) | (1u << 24) |
         (1u << 25) | (1u << 26) | (1u << 27) | (1u << 28),
         GSR_KIND_PRINCIPLE, GSR_TY_I64, 1, 0, GSR_DOM_COLL, GSR_CTRL_LOOP, GSR_IDN_ADD0, 1, "sum_collection");
    addp(GSR_P_BOOL, GSR_K_PRIM, 1, 1u << 0, GSR_KIND_EXPR, GSR_TY_BOOL, 0, 0, GSR_DOM_SCALAR, 0, 0, 0, "const_bool");
    addp(GSR_P_GT, GSR_K_PRIM, 1, 1u << 7, GSR_KIND_OP, GSR_TY_BOOL, 2, 0, GSR_DOM_SCALAR, 0, 0, 0, "gt");
    addp(GSR_P_LE, GSR_K_PRIM, 1, 1u << 7, GSR_KIND_OP, GSR_TY_BOOL, 2, 0, GSR_DOM_SCALAR, 0, 0, 0, "le");
    addp(GSR_P_GE, GSR_K_PRIM, 1, 1u << 7, GSR_KIND_OP, GSR_TY_BOOL, 2, 0, GSR_DOM_SCALAR, 0, 0, 0, "ge");
    addp(GSR_P_NE, GSR_K_PRIM, 1, 1u << 7, GSR_KIND_OP, GSR_TY_BOOL, 2, 0, GSR_DOM_SCALAR, 0, 0, 1, "ne");
    addp(GSR_P_FOLD_MUL, GSR_K_PRIM, 1, 1u << 19, GSR_KIND_PRINCIPLE, GSR_TY_I64, 2, 0, GSR_DOM_COLL, GSR_CTRL_LOOP, GSR_IDN_MUL1, 1, "fold_mul");
    addp(GSR_P_IDENT_MUL, GSR_K_PRIM, 1, 1u << 20, GSR_KIND_IDENT, GSR_TY_I64, 0, 0, GSR_DOM_SCALAR, 0, GSR_IDN_MUL1, 0, "identity_mul");
    addp(GSR_P_PROD_COLL, GSR_K_PRINCIPLE, 1, (1u << 19) | (1u << 20) | (1u << 21) | (1u << 25),
         GSR_KIND_PRINCIPLE, GSR_TY_I64, 1, 0, GSR_DOM_COLL, GSR_CTRL_LOOP, GSR_IDN_MUL1, 1, "product_collection");
    addp(GSR_P_CONST_U32, GSR_K_PRIM, 1, 1u << 0, GSR_KIND_EXPR, GSR_TY_U32, 0, 0, GSR_DOM_SCALAR, 0, 0, 0, "const_u32");
    addp(GSR_P_F64, GSR_K_PRIM, 0, 1u << 29, GSR_KIND_EXPR, GSR_TY_F64, 0, 0, GSR_DOM_SCALAR, 0, 0, 0, "const_f64");

    if (!add_path(GSR_P_SUM_COLL, sum_path, 7)) return GSR_CAPACITY;
    if (!add_path(GSR_P_PROD_COLL, prod_path, 7)) return GSR_CAPACITY;

    gsr.ready = 1;
    for (i = 0; i < gsr.nprim; i++) {
        if (gv3_gsr_canonical(&gsr.prim[i], gsr.prim[i].canon, GSR_CANON) != GSR_OK) {
            gsr.ready = 0;
            return GSR_INVALID;
        }
    }
    return GSR_OK;
}

int gv3_gsr_ready(void) { return gsr.ready ? 1 : 0; }
u32 gv3_gsr_stored_rules(void) {
    if (gsr_need() != GSR_OK) return 0;
    return gsr.nprim + gsr.ncomp;
}
u32 gv3_gsr_stored_paths(void) {
    if (gsr_need() != GSR_OK) return 0;
    return gsr.npath;
}
int gv3_gsr_calculator_figures_verified(void) { return 0; }
int gv3_gsr_infinite_knowledge_claimed(void) { return 0; }

int gv3_gsr_lookup_id(u32 id, GsrRule *out) {
    const GsrRule *r = 0;
    int rc;
    if (!out) return GSR_INVALID;
    rc = gsr_find(id, &r);
    if (rc != GSR_OK || !r) return rc;
    *out = *r;
    return GSR_OK;
}

int gv3_gsr_sem_flag(u32 sem_id, GsrSemRec *out) {
    if (!out || sem_id < 1 || sem_id > GSR_SEM_N) return GSR_INVALID;
    *out = k_sem[sem_id - 1];
    return GSR_OK;
}
u32 gv3_gsr_sem_count(void) { return GSR_SEM_N; }
