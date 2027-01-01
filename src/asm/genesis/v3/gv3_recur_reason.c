/* Recursive compositional evaluator for nested arithmetic, boolean,
   list reductions and tree reductions. Depth is bounded. Malformed
   nesting, type contradiction, cycles and overflow fail closed.
   Kernel32 only. No CRT. No stored held-out answers. */
#include "gv3_recur_reason.h"

#define RR_IMAX 0x7FFFFFFFFFFFFFFFll
#define RR_IMIN (-RR_IMAX - 1)

typedef struct {
    const char *s;
    RR_Prog *p;
    int err;
} Px;

static void rr_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 rr_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int rr_eq(const char *a, const char *b)
{
    u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i] && a[i] == b[i])
        i++;
    return a[i] == 0 && b[i] == 0;
}

static int rr_space(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int rr_digit(int c)
{
    return c >= '0' && c <= '9';
}

static int rr_namech(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' ||
           c == '+' || c == '-' || c == '*' || c == '/' || c == '%' ||
           c == '=' || c == '<' || c == '>' || c == '!';
}

static void px_skip(Px *x)
{
    while (rr_space((unsigned char)*x->s))
        x->s++;
}

static int px_fail(Px *x, int code)
{
    if (!x->err)
        x->err = code;
    return 0;
}

static int rr_add(i64 a, i64 b, i64 *o)
{
    if (b > 0 && a > RR_IMAX - b)
        return 0;
    if (b < 0 && a < RR_IMIN - b)
        return 0;
    *o = a + b;
    return 1;
}

static int rr_sub(i64 a, i64 b, i64 *o)
{
    if (b > 0 && a < RR_IMIN + b)
        return 0;
    if (b < 0 && a > RR_IMAX + b)
        return 0;
    *o = a - b;
    return 1;
}

static int rr_mul(i64 a, i64 b, i64 *o)
{
    if (!a || !b) {
        *o = 0;
        return 1;
    }
    if (a > 0) {
        if (b > 0 && a > RR_IMAX / b)
            return 0;
        if (b < 0 && b < RR_IMIN / a)
            return 0;
    } else {
        if (b > 0 && a < RR_IMIN / b)
            return 0;
        if (b < 0 && a != 0 && b < RR_IMAX / a)
            return 0;
    }
    *o = a * b;
    return 1;
}

static int rr_new(Px *x, u32 op, i64 lit, int *id)
{
    RR_Node *n;
    if (x->p->nnode >= RR_NODE_MAX)
        return px_fail(x, RR_CAPACITY);
    n = &x->p->node[x->p->nnode];
    rr_zero(n, sizeof *n);
    n->op = op;
    n->lit = lit;
    n->a = -1;
    n->b = -1;
    n->c = -1;
    *id = (int)x->p->nnode;
    x->p->nnode++;
    return 1;
}

static int rr_kid(Px *x, int child)
{
    if (x->p->nchild >= RR_CHILD_MAX)
        return px_fail(x, RR_CAPACITY);
    x->p->child[x->p->nchild++] = child;
    return 1;
}

static int parse_expr(Px *x, u32 depth, int *id);

static int parse_i64(Px *x, i64 *out)
{
    const char *s = x->s;
    int neg = 0;
    u64 v = 0;
    u32 digits = 0;
    if (*s == '-') {
        neg = 1;
        s++;
    } else if (*s == '+') {
        s++;
    }
    if (!rr_digit((unsigned char)*s))
        return 0;
    while (rr_digit((unsigned char)*s)) {
        u64 d = (u64)(*s - '0');
        if (v > 1844674407370955161ull || (v == 1844674407370955161ull && d > 5ull))
            return px_fail(x, RR_OVERFLOW);
        v = v * 10ull + d;
        s++;
        digits++;
        if (digits > 20)
            return px_fail(x, RR_OVERFLOW);
    }
    if (neg) {
        if (v > (u64)RR_IMAX + 1ull)
            return px_fail(x, RR_OVERFLOW);
        *out = (v == (u64)RR_IMAX + 1ull) ? RR_IMIN : -(i64)v;
    } else {
        if (v > (u64)RR_IMAX)
            return px_fail(x, RR_OVERFLOW);
        *out = (i64)v;
    }
    x->s = s;
    return 1;
}

static int parse_name(Px *x, char *name, u32 cap)
{
    u32 n = 0;
    if (!rr_namech((unsigned char)*x->s))
        return 0;
    while (rr_namech((unsigned char)*x->s)) {
        if (n + 1 >= cap)
            return px_fail(x, RR_INVALID);
        name[n++] = *x->s++;
    }
    name[n] = 0;
    return n != 0;
}

static u32 op_from_name(const char *name)
{
    if (rr_eq(name, "+"))
        return RR_ADD;
    if (rr_eq(name, "-"))
        return RR_SUB;
    if (rr_eq(name, "*"))
        return RR_MUL;
    if (rr_eq(name, "/"))
        return RR_DIV;
    if (rr_eq(name, "%"))
        return RR_MOD;
    if (rr_eq(name, "neg"))
        return RR_NEG;
    if (rr_eq(name, "=") || rr_eq(name, "eq"))
        return RR_EQ;
    if (rr_eq(name, "<") || rr_eq(name, "lt"))
        return RR_LT;
    if (rr_eq(name, ">") || rr_eq(name, "gt"))
        return RR_GT;
    if (rr_eq(name, "<=") || rr_eq(name, "le"))
        return RR_LE;
    if (rr_eq(name, ">=") || rr_eq(name, "ge"))
        return RR_GE;
    if (rr_eq(name, "!=") || rr_eq(name, "ne"))
        return RR_NE;
    if (rr_eq(name, "and"))
        return RR_AND;
    if (rr_eq(name, "or"))
        return RR_OR;
    if (rr_eq(name, "not"))
        return RR_NOT;
    if (rr_eq(name, "if"))
        return RR_IF;
    if (rr_eq(name, "list"))
        return RR_LIST;
    if (rr_eq(name, "sum"))
        return RR_SUM;
    if (rr_eq(name, "prod"))
        return RR_PROD;
    if (rr_eq(name, "min"))
        return RR_MIN;
    if (rr_eq(name, "max"))
        return RR_MAX;
    if (rr_eq(name, "count"))
        return RR_COUNT;
    if (rr_eq(name, "all"))
        return RR_ALL;
    if (rr_eq(name, "any"))
        return RR_ANY;
    if (rr_eq(name, "n") || rr_eq(name, "node"))
        return RR_TNODE;
    if (rr_eq(name, "tsum"))
        return RR_TSUM;
    if (rr_eq(name, "tmin"))
        return RR_TMIN;
    if (rr_eq(name, "tmax"))
        return RR_TMAX;
    if (rr_eq(name, "tcount"))
        return RR_TCOUNT;
    return 0;
}

static int parse_atom(Px *x, int *id)
{
    i64 v;
    px_skip(x);
    if (x->s[0] == 't' && x->s[1] == 'r' && x->s[2] == 'u' && x->s[3] == 'e' &&
        !rr_namech((unsigned char)x->s[4])) {
        x->s += 4;
        return rr_new(x, RR_TRUE, 1, id);
    }
    if (x->s[0] == 'f' && x->s[1] == 'a' && x->s[2] == 'l' && x->s[3] == 's' &&
        x->s[4] == 'e' && !rr_namech((unsigned char)x->s[5])) {
        x->s += 5;
        return rr_new(x, RR_FALSE, 0, id);
    }
    if (x->s[0] == 'n' && x->s[1] == 'i' && x->s[2] == 'l' &&
        !rr_namech((unsigned char)x->s[3])) {
        x->s += 3;
        return rr_new(x, RR_NIL, 0, id);
    }
    if (*x->s == '-' || *x->s == '+' || rr_digit((unsigned char)*x->s)) {
        if (!parse_i64(x, &v))
            return x->err ? 0 : px_fail(x, RR_INVALID);
        return rr_new(x, RR_LIT, v, id);
    }
    return px_fail(x, RR_INVALID);
}

static int parse_nary_fold(Px *x, u32 op, u32 depth, int first, int *id)
{
    int acc = first, nxt, comb;
    px_skip(x);
    if (*x->s == ')') {
        *id = acc;
        return 1;
    }
    while (*x->s && *x->s != ')') {
        if (!parse_expr(x, depth + 1, &nxt))
            return 0;
        if (!rr_new(x, op, 0, &comb))
            return 0;
        x->p->node[comb].a = acc;
        x->p->node[comb].b = nxt;
        acc = comb;
        px_skip(x);
    }
    *id = acc;
    return 1;
}

static int parse_listish(Px *x, u32 op, u32 depth, int *id)
{
    int self, kid, kids[64];
    u32 start, nk = 0, i;
    if (!rr_new(x, op, 0, &self))
        return 0;
    px_skip(x);
    while (*x->s && *x->s != ')') {
        if (nk >= 64)
            return px_fail(x, RR_CAPACITY);
        if (!parse_expr(x, depth + 1, &kid))
            return 0;
        kids[nk++] = kid;
        px_skip(x);
    }
    start = x->p->nchild;
    for (i = 0; i < nk; i++) {
        if (!rr_kid(x, kids[i]))
            return 0;
    }
    x->p->node[self].kid0 = start;
    x->p->node[self].nkid = nk;
    *id = self;
    return 1;
}

static int parse_form(Px *x, u32 depth, int *id)
{
    char name[RR_NAME];
    u32 op;
    int a, b, c, self;
    if (depth > RR_MAX_DEPTH)
        return px_fail(x, RR_DEPTH);
    x->s++;
    px_skip(x);
    if (*x->s == ')' || !*x->s)
        return px_fail(x, RR_INVALID);
    if (!parse_name(x, name, sizeof name))
        return x->err ? 0 : px_fail(x, RR_INVALID);
    op = op_from_name(name);
    if (!op)
        return px_fail(x, RR_INVALID);
    px_skip(x);
    if (op == RR_NEG || op == RR_NOT) {
        if (!parse_expr(x, depth + 1, &a))
            return 0;
        px_skip(x);
        if (*x->s != ')')
            return px_fail(x, RR_INVALID);
        x->s++;
        if (!rr_new(x, op, 0, &self))
            return 0;
        x->p->node[self].a = a;
        *id = self;
        return 1;
    }
    if (op == RR_IF || op == RR_TNODE || op == RR_SUB || op == RR_DIV || op == RR_MOD ||
        op == RR_EQ || op == RR_LT || op == RR_GT || op == RR_LE || op == RR_GE || op == RR_NE) {
        if (!parse_expr(x, depth + 1, &a))
            return 0;
        if (!parse_expr(x, depth + 1, &b))
            return 0;
        if (op == RR_IF || op == RR_TNODE) {
            if (!parse_expr(x, depth + 1, &c))
                return 0;
        } else {
            c = -1;
        }
        px_skip(x);
        if (*x->s != ')')
            return px_fail(x, RR_INVALID);
        x->s++;
        if (!rr_new(x, op, 0, &self))
            return 0;
        x->p->node[self].a = a;
        x->p->node[self].b = b;
        x->p->node[self].c = c;
        *id = self;
        return 1;
    }
    if (op == RR_ADD || op == RR_MUL || op == RR_AND || op == RR_OR) {
        if (!parse_expr(x, depth + 1, &a))
            return 0;
        if (!parse_expr(x, depth + 1, &b))
            return 0;
        if (!rr_new(x, op, 0, &self))
            return 0;
        x->p->node[self].a = a;
        x->p->node[self].b = b;
        if (!parse_nary_fold(x, op, depth, self, id))
            return 0;
        px_skip(x);
        if (*x->s != ')')
            return px_fail(x, RR_INVALID);
        x->s++;
        return 1;
    }
    if (op == RR_LIST || op == RR_SUM || op == RR_PROD || op == RR_MIN || op == RR_MAX ||
        op == RR_COUNT || op == RR_ALL || op == RR_ANY) {
        if (!parse_listish(x, op, depth, id))
            return 0;
        px_skip(x);
        if (*x->s != ')')
            return px_fail(x, RR_INVALID);
        x->s++;
        if ((op != RR_LIST) && x->p->node[*id].nkid < 1)
            return px_fail(x, RR_INVALID);
        return 1;
    }
    if (op == RR_TSUM || op == RR_TMIN || op == RR_TMAX || op == RR_TCOUNT) {
        if (!parse_expr(x, depth + 1, &a))
            return 0;
        px_skip(x);
        if (*x->s != ')')
            return px_fail(x, RR_INVALID);
        x->s++;
        if (!rr_new(x, op, 0, &self))
            return 0;
        x->p->node[self].a = a;
        *id = self;
        return 1;
    }
    return px_fail(x, RR_INVALID);
}

static int parse_expr(Px *x, u32 depth, int *id)
{
    if (x->err)
        return 0;
    if (depth > RR_MAX_DEPTH)
        return px_fail(x, RR_DEPTH);
    px_skip(x);
    if (!*x->s)
        return px_fail(x, RR_INVALID);
    if (*x->s == '(')
        return parse_form(x, depth, id);
    if (*x->s == ')')
        return px_fail(x, RR_INVALID);
    return parse_atom(x, id);
}

void gv3_recur_prog_init(RR_Prog *p)
{
    if (!p)
        return;
    rr_zero(p, sizeof *p);
    p->root = -1;
}

int gv3_recur_parse(const char *text, RR_Prog *p)
{
    Px x;
    int root = -1;
    u32 n;
    if (!text || !p)
        return RR_INVALID;
    n = rr_len(text);
    if (!n)
        return RR_INVALID;
    if (n > RR_TEXT_MAX)
        return RR_DEPTH;
    gv3_recur_prog_init(p);
    x.s = text;
    x.p = p;
    x.err = 0;
    if (!parse_expr(&x, 1, &root))
        return x.err ? x.err : RR_INVALID;
    px_skip(&x);
    if (*x.s)
        return RR_INVALID;
    p->root = root;
    p->max_depth = RR_MAX_DEPTH;
    return gv3_recur_validate(p);
}

static int walk_depth(const RR_Prog *p, int id, u32 depth, u8 *vis, int *err)
{
    u32 i;
    const RR_Node *n;
    if (*err)
        return 0;
    if (id < 0 || (u32)id >= p->nnode) {
        *err = RR_INVALID;
        return 0;
    }
    if (depth > RR_MAX_DEPTH) {
        *err = RR_DEPTH;
        return 0;
    }
    if (vis[id] == 1) {
        *err = RR_CONFLICT;
        return 0;
    }
    if (vis[id] == 2)
        return 1;
    vis[id] = 1;
    n = &p->node[id];
    if (n->a >= 0 && !walk_depth(p, n->a, depth + 1, vis, err))
        return 0;
    if (n->b >= 0 && !walk_depth(p, n->b, depth + 1, vis, err))
        return 0;
    if (n->c >= 0 && !walk_depth(p, n->c, depth + 1, vis, err))
        return 0;
    if (n->nkid) {
        if (n->kid0 + n->nkid > p->nchild) {
            *err = RR_INVALID;
            return 0;
        }
        for (i = 0; i < n->nkid; i++) {
            if (!walk_depth(p, p->child[n->kid0 + i], depth + 1, vis, err))
                return 0;
        }
    }
    vis[id] = 2;
    return 1;
}

int gv3_recur_validate(const RR_Prog *p)
{
    u8 vis[RR_NODE_MAX];
    int err = 0;
    u32 i;
    if (!p || p->root < 0 || (u32)p->root >= p->nnode || !p->nnode)
        return RR_INVALID;
    for (i = 0; i < RR_NODE_MAX; i++)
        vis[i] = 0;
    if (!walk_depth(p, p->root, 1, vis, &err))
        return err ? err : RR_INVALID;
    return RR_OK;
}

static int eval_node(const RR_Prog *p, int id, u32 depth, u8 *vis, RR_Val *out, int *err);

static int as_i64(const RR_Val *v, i64 *n, int *err)
{
    if (v->ty != RR_TY_I64) {
        *err = RR_CONFLICT;
        return 0;
    }
    *n = v->num;
    return 1;
}

static int as_bool(const RR_Val *v, int *b, int *err)
{
    if (v->ty != RR_TY_BOOL) {
        *err = RR_CONFLICT;
        return 0;
    }
    *b = v->num ? 1 : 0;
    return 1;
}

static int as_tree(const RR_Val *v, int *err)
{
    if (v->ty != RR_TY_TREE) {
        *err = RR_CONFLICT;
        return 0;
    }
    return 1;
}

static int fold_list_i64(const RR_Prog *p, int id, u32 depth, u8 *vis, u32 mode, i64 *acc, u32 *cnt, int started, int *err);

static int reduce_i64_val(const RR_Prog *p, const RR_Val *v, u32 depth, u8 *vis, u32 mode, i64 *acc, u32 *cnt, int *started, int *err)
{
    i64 n;
    if (v->ty == RR_TY_LIST)
        return fold_list_i64(p, v->node, depth + 1, vis, mode, acc, cnt, *started, err);
    if (!as_i64(v, &n, err))
        return 0;
    if (mode == RR_COUNT) {
        (*cnt)++;
        *started = 1;
        return 1;
    }
    if (!*started) {
        *acc = n;
        *started = 1;
        (*cnt)++;
        return 1;
    }
    if (mode == RR_SUM) {
        if (!rr_add(*acc, n, acc)) {
            *err = RR_OVERFLOW;
            return 0;
        }
    } else if (mode == RR_PROD) {
        if (!rr_mul(*acc, n, acc)) {
            *err = RR_OVERFLOW;
            return 0;
        }
    } else if (mode == RR_MIN) {
        if (n < *acc)
            *acc = n;
    } else if (mode == RR_MAX) {
        if (n > *acc)
            *acc = n;
    }
    (*cnt)++;
    return 1;
}

static int fold_list_i64(const RR_Prog *p, int id, u32 depth, u8 *vis, u32 mode, i64 *acc, u32 *cnt, int started, int *err)
{
    const RR_Node *n;
    u32 i;
    RR_Val v;
    int st = started;
    if (depth > RR_MAX_DEPTH) {
        *err = RR_DEPTH;
        return 0;
    }
    if (id < 0 || (u32)id >= p->nnode) {
        *err = RR_INVALID;
        return 0;
    }
    if (vis[id] == 1) {
        *err = RR_CONFLICT;
        return 0;
    }
    n = &p->node[id];
    if (n->op != RR_LIST) {
        if (!eval_node(p, id, depth, vis, &v, err))
            return 0;
        return reduce_i64_val(p, &v, depth, vis, mode, acc, cnt, &st, err);
    }
    if (n->kid0 + n->nkid > p->nchild) {
        *err = RR_INVALID;
        return 0;
    }
    vis[id] = 1;
    for (i = 0; i < n->nkid; i++) {
        if (!eval_node(p, p->child[n->kid0 + i], depth + 1, vis, &v, err)) {
            vis[id] = 0;
            return 0;
        }
        if (!reduce_i64_val(p, &v, depth, vis, mode, acc, cnt, &st, err)) {
            vis[id] = 0;
            return 0;
        }
    }
    vis[id] = 0;
    return 1;
}

static int fold_list_bool(const RR_Prog *p, int id, u32 depth, u8 *vis, u32 mode, int *acc, u32 *cnt, int started, int *err);

static int reduce_bool_val(const RR_Prog *p, const RR_Val *v, u32 depth, u8 *vis, u32 mode, int *acc, u32 *cnt, int *started, int *err)
{
    int b;
    if (v->ty == RR_TY_LIST)
        return fold_list_bool(p, v->node, depth + 1, vis, mode, acc, cnt, *started, err);
    if (!as_bool(v, &b, err))
        return 0;
    if (!*started) {
        *acc = b;
        *started = 1;
    } else if (mode == RR_ALL) {
        *acc = *acc && b;
    } else {
        *acc = *acc || b;
    }
    (*cnt)++;
    return 1;
}

static int fold_list_bool(const RR_Prog *p, int id, u32 depth, u8 *vis, u32 mode, int *acc, u32 *cnt, int started, int *err)
{
    const RR_Node *n;
    u32 i;
    RR_Val v;
    int st = started;
    if (depth > RR_MAX_DEPTH) {
        *err = RR_DEPTH;
        return 0;
    }
    if (id < 0 || (u32)id >= p->nnode) {
        *err = RR_INVALID;
        return 0;
    }
    if (vis[id] == 1) {
        *err = RR_CONFLICT;
        return 0;
    }
    n = &p->node[id];
    if (n->op != RR_LIST) {
        if (!eval_node(p, id, depth, vis, &v, err))
            return 0;
        return reduce_bool_val(p, &v, depth, vis, mode, acc, cnt, &st, err);
    }
    vis[id] = 1;
    for (i = 0; i < n->nkid; i++) {
        if (!eval_node(p, p->child[n->kid0 + i], depth + 1, vis, &v, err)) {
            vis[id] = 0;
            return 0;
        }
        if (!reduce_bool_val(p, &v, depth, vis, mode, acc, cnt, &st, err)) {
            vis[id] = 0;
            return 0;
        }
    }
    vis[id] = 0;
    return 1;
}

static int reduce_args_i64(const RR_Prog *p, const RR_Node *n, u32 depth, u8 *vis, u32 mode, i64 *out, int *err)
{
    i64 acc = 0;
    u32 cnt = 0, i;
    int started = 0;
    RR_Val v;
    if (!n->nkid) {
        *err = RR_INVALID;
        return 0;
    }
    if (n->nkid == 1) {
        if (!eval_node(p, p->child[n->kid0], depth + 1, vis, &v, err))
            return 0;
        if (v.ty == RR_TY_LIST) {
            if (!fold_list_i64(p, v.node, depth + 1, vis, mode, &acc, &cnt, 0, err))
                return 0;
        } else if (!reduce_i64_val(p, &v, depth, vis, mode, &acc, &cnt, &started, err)) {
            return 0;
        }
    } else {
        for (i = 0; i < n->nkid; i++) {
            if (!eval_node(p, p->child[n->kid0 + i], depth + 1, vis, &v, err))
                return 0;
            if (!reduce_i64_val(p, &v, depth, vis, mode, &acc, &cnt, &started, err))
                return 0;
        }
    }
    if (mode == RR_COUNT) {
        *out = (i64)cnt;
        return 1;
    }
    if (mode == RR_SUM && !cnt) {
        *out = 0;
        return 1;
    }
    if (mode == RR_PROD && !cnt) {
        *out = 1;
        return 1;
    }
    if (!cnt) {
        *err = RR_CONFLICT;
        return 0;
    }
    *out = acc;
    return 1;
}

static int reduce_args_bool(const RR_Prog *p, const RR_Node *n, u32 depth, u8 *vis, u32 mode, int *out, int *err)
{
    int acc = 0;
    u32 cnt = 0, i;
    int started = 0;
    RR_Val v;
    if (!n->nkid) {
        *err = RR_INVALID;
        return 0;
    }
    if (n->nkid == 1) {
        if (!eval_node(p, p->child[n->kid0], depth + 1, vis, &v, err))
            return 0;
        if (v.ty == RR_TY_LIST) {
            if (!fold_list_bool(p, v.node, depth + 1, vis, mode, &acc, &cnt, 0, err))
                return 0;
        } else if (!reduce_bool_val(p, &v, depth, vis, mode, &acc, &cnt, &started, err)) {
            return 0;
        }
    } else {
        for (i = 0; i < n->nkid; i++) {
            if (!eval_node(p, p->child[n->kid0 + i], depth + 1, vis, &v, err))
                return 0;
            if (!reduce_bool_val(p, &v, depth, vis, mode, &acc, &cnt, &started, err))
                return 0;
        }
    }
    if (!cnt) {
        *err = RR_CONFLICT;
        return 0;
    }
    *out = acc;
    return 1;
}

static int tree_reduce(const RR_Prog *p, const RR_Val *tv, u32 depth, u8 *vis, u32 mode, i64 *acc, u32 *cnt, int *started, int *err)
{
    const RR_Node *n;
    RR_Val left, right, val;
    i64 num;
    if (depth > RR_MAX_DEPTH) {
        *err = RR_DEPTH;
        return 0;
    }
    if (!as_tree(tv, err))
        return 0;
    if (tv->num == 0 && p->node[tv->node].op == RR_NIL)
        return 1;
    n = &p->node[tv->node];
    if (n->op != RR_TNODE) {
        *err = RR_CONFLICT;
        return 0;
    }
    if (!eval_node(p, n->a, depth + 1, vis, &val, err))
        return 0;
    if (!as_i64(&val, &num, err))
        return 0;
    if (mode == RR_TCOUNT) {
        (*cnt)++;
    } else if (!*started) {
        *acc = num;
        *started = 1;
        (*cnt)++;
    } else {
        if (mode == RR_TSUM) {
            if (!rr_add(*acc, num, acc)) {
                *err = RR_OVERFLOW;
                return 0;
            }
        } else if (mode == RR_TMIN) {
            if (num < *acc)
                *acc = num;
        } else if (mode == RR_TMAX) {
            if (num > *acc)
                *acc = num;
        }
        (*cnt)++;
    }
    if (!eval_node(p, n->b, depth + 1, vis, &left, err))
        return 0;
    if (!tree_reduce(p, &left, depth + 1, vis, mode, acc, cnt, started, err))
        return 0;
    if (!eval_node(p, n->c, depth + 1, vis, &right, err))
        return 0;
    if (!tree_reduce(p, &right, depth + 1, vis, mode, acc, cnt, started, err))
        return 0;
    return 1;
}

static int eval_node(const RR_Prog *p, int id, u32 depth, u8 *vis, RR_Val *out, int *err)
{
    const RR_Node *n;
    RR_Val va, vb, vc;
    i64 a, b, r;
    int ba, bb, bc;
    if (*err)
        return 0;
    if (!out) {
        *err = RR_INVALID;
        return 0;
    }
    out->ty = RR_TY_NONE;
    out->num = 0;
    out->node = id;
    if (depth > RR_MAX_DEPTH) {
        *err = RR_DEPTH;
        return 0;
    }
    if (id < 0 || (u32)id >= p->nnode) {
        *err = RR_INVALID;
        return 0;
    }
    if (vis[id] == 1) {
        *err = RR_CONFLICT;
        return 0;
    }
    vis[id] = 1;
    n = &p->node[id];
    if (n->op == RR_LIT) {
        out->ty = RR_TY_I64;
        out->num = n->lit;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_TRUE || n->op == RR_FALSE) {
        out->ty = RR_TY_BOOL;
        out->num = n->op == RR_TRUE ? 1 : 0;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_NIL) {
        out->ty = RR_TY_TREE;
        out->num = 0;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_LIST) {
        out->ty = RR_TY_LIST;
        out->num = (i64)n->nkid;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_TNODE) {
        if (!eval_node(p, n->a, depth + 1, vis, &va, err) ||
            !eval_node(p, n->b, depth + 1, vis, &vb, err) ||
            !eval_node(p, n->c, depth + 1, vis, &vc, err)) {
            vis[id] = 0;
            return 0;
        }
        if (!as_i64(&va, &a, err) || !as_tree(&vb, err) || !as_tree(&vc, err)) {
            vis[id] = 0;
            return 0;
        }
        out->ty = RR_TY_TREE;
        out->num = 1;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_NEG) {
        if (!eval_node(p, n->a, depth + 1, vis, &va, err) || !as_i64(&va, &a, err)) {
            vis[id] = 0;
            return 0;
        }
        if (a == RR_IMIN) {
            *err = RR_OVERFLOW;
            vis[id] = 0;
            return 0;
        }
        out->ty = RR_TY_I64;
        out->num = -a;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_NOT) {
        if (!eval_node(p, n->a, depth + 1, vis, &va, err) || !as_bool(&va, &ba, err)) {
            vis[id] = 0;
            return 0;
        }
        out->ty = RR_TY_BOOL;
        out->num = ba ? 0 : 1;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_ADD || n->op == RR_SUB || n->op == RR_MUL || n->op == RR_DIV || n->op == RR_MOD) {
        if (!eval_node(p, n->a, depth + 1, vis, &va, err) ||
            !eval_node(p, n->b, depth + 1, vis, &vb, err) ||
            !as_i64(&va, &a, err) || !as_i64(&vb, &b, err)) {
            vis[id] = 0;
            return 0;
        }
        if (n->op == RR_ADD && !rr_add(a, b, &r)) {
            *err = RR_OVERFLOW;
            vis[id] = 0;
            return 0;
        }
        if (n->op == RR_SUB && !rr_sub(a, b, &r)) {
            *err = RR_OVERFLOW;
            vis[id] = 0;
            return 0;
        }
        if (n->op == RR_MUL && !rr_mul(a, b, &r)) {
            *err = RR_OVERFLOW;
            vis[id] = 0;
            return 0;
        }
        if (n->op == RR_DIV || n->op == RR_MOD) {
            if (!b) {
                *err = RR_DIV0;
                vis[id] = 0;
                return 0;
            }
            if (a == RR_IMIN && b == -1) {
                *err = RR_OVERFLOW;
                vis[id] = 0;
                return 0;
            }
            r = n->op == RR_DIV ? a / b : a % b;
        }
        out->ty = RR_TY_I64;
        out->num = r;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_EQ || n->op == RR_LT || n->op == RR_GT || n->op == RR_LE || n->op == RR_GE || n->op == RR_NE) {
        if (!eval_node(p, n->a, depth + 1, vis, &va, err) ||
            !eval_node(p, n->b, depth + 1, vis, &vb, err) ||
            !as_i64(&va, &a, err) || !as_i64(&vb, &b, err)) {
            vis[id] = 0;
            return 0;
        }
        ba = 0;
        if (n->op == RR_EQ)
            ba = a == b;
        else if (n->op == RR_LT)
            ba = a < b;
        else if (n->op == RR_GT)
            ba = a > b;
        else if (n->op == RR_LE)
            ba = a <= b;
        else if (n->op == RR_GE)
            ba = a >= b;
        else
            ba = a != b;
        out->ty = RR_TY_BOOL;
        out->num = ba ? 1 : 0;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_AND || n->op == RR_OR) {
        if (!eval_node(p, n->a, depth + 1, vis, &va, err) ||
            !eval_node(p, n->b, depth + 1, vis, &vb, err) ||
            !as_bool(&va, &ba, err) || !as_bool(&vb, &bb, err)) {
            vis[id] = 0;
            return 0;
        }
        out->ty = RR_TY_BOOL;
        out->num = (n->op == RR_AND) ? (ba && bb) : (ba || bb);
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_IF) {
        if (!eval_node(p, n->a, depth + 1, vis, &va, err) || !as_bool(&va, &ba, err)) {
            vis[id] = 0;
            return 0;
        }
        if (!eval_node(p, ba ? n->b : n->c, depth + 1, vis, &vb, err)) {
            vis[id] = 0;
            return 0;
        }
        /* Evaluate the unused branch as well so contradictory structure still fails closed. */
        if (!eval_node(p, ba ? n->c : n->b, depth + 1, vis, &vc, err)) {
            vis[id] = 0;
            return 0;
        }
        if (vb.ty != vc.ty) {
            *err = RR_CONFLICT;
            vis[id] = 0;
            return 0;
        }
        out->ty = vb.ty;
        out->num = vb.num;
        out->node = vb.node;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_SUM || n->op == RR_PROD || n->op == RR_MIN || n->op == RR_MAX || n->op == RR_COUNT) {
        if (!reduce_args_i64(p, n, depth, vis, n->op, &r, err)) {
            vis[id] = 0;
            return 0;
        }
        out->ty = RR_TY_I64;
        out->num = r;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_ALL || n->op == RR_ANY) {
        if (!reduce_args_bool(p, n, depth, vis, n->op, &bc, err)) {
            vis[id] = 0;
            return 0;
        }
        out->ty = RR_TY_BOOL;
        out->num = bc ? 1 : 0;
        vis[id] = 0;
        return 1;
    }
    if (n->op == RR_TSUM || n->op == RR_TMIN || n->op == RR_TMAX || n->op == RR_TCOUNT) {
        i64 acc = 0;
        u32 cnt = 0;
        int started = 0;
        if (!eval_node(p, n->a, depth + 1, vis, &va, err)) {
            vis[id] = 0;
            return 0;
        }
        if (!tree_reduce(p, &va, depth + 1, vis, n->op, &acc, &cnt, &started, err)) {
            vis[id] = 0;
            return 0;
        }
        if (n->op == RR_TCOUNT) {
            out->ty = RR_TY_I64;
            out->num = (i64)cnt;
            vis[id] = 0;
            return 1;
        }
        if (n->op == RR_TSUM && !cnt) {
            out->ty = RR_TY_I64;
            out->num = 0;
            vis[id] = 0;
            return 1;
        }
        if (!cnt) {
            *err = RR_CONFLICT;
            vis[id] = 0;
            return 0;
        }
        out->ty = RR_TY_I64;
        out->num = acc;
        vis[id] = 0;
        return 1;
    }
    *err = RR_INVALID;
    vis[id] = 0;
    return 0;
}

int gv3_recur_eval_prog(const RR_Prog *p, RR_Val *out)
{
    u8 vis[RR_NODE_MAX];
    u32 i;
    int err = 0, vrc;
    if (!p || !out)
        return RR_INVALID;
    vrc = gv3_recur_validate(p);
    if (vrc != RR_OK)
        return vrc;
    for (i = 0; i < RR_NODE_MAX; i++)
        vis[i] = 0;
    if (!eval_node(p, p->root, 1, vis, out, &err))
        return err ? err : RR_INVALID;
    return RR_OK;
}

int gv3_recur_eval_text(const char *text, RR_Val *out)
{
    RR_Prog p;
    int rc = gv3_recur_parse(text, &p);
    if (rc != RR_OK)
        return rc;
    return gv3_recur_eval_prog(&p, out);
}

static int up_put(char *out, u32 cap, u32 *n, const char *s)
{
    while (s && *s) {
        if (*n + 1 >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    if (out && cap)
        out[*n] = 0;
    return 1;
}

static int up_i64(char *out, u32 cap, u32 *n, i64 v)
{
    char t[24];
    int i = 24;
    u64 x;
    if (v < 0) {
        if (!up_put(out, cap, n, "-"))
            return 0;
        x = 0ull - (u64)v;
    } else {
        x = (u64)v;
    }
    do {
        t[--i] = (char)('0' + (x % 10ull));
        x /= 10ull;
    } while (x);
    t[24] = 0;
    return up_put(out, cap, n, t + i);
}

static const char *op_name(u32 op)
{
    if (op == RR_ADD)
        return "+";
    if (op == RR_SUB)
        return "-";
    if (op == RR_MUL)
        return "*";
    if (op == RR_DIV)
        return "/";
    if (op == RR_MOD)
        return "%";
    if (op == RR_NEG)
        return "neg";
    if (op == RR_EQ)
        return "eq";
    if (op == RR_LT)
        return "lt";
    if (op == RR_GT)
        return "gt";
    if (op == RR_LE)
        return "le";
    if (op == RR_GE)
        return "ge";
    if (op == RR_NE)
        return "ne";
    if (op == RR_AND)
        return "and";
    if (op == RR_OR)
        return "or";
    if (op == RR_NOT)
        return "not";
    if (op == RR_IF)
        return "if";
    if (op == RR_LIST)
        return "list";
    if (op == RR_SUM)
        return "sum";
    if (op == RR_PROD)
        return "prod";
    if (op == RR_MIN)
        return "min";
    if (op == RR_MAX)
        return "max";
    if (op == RR_COUNT)
        return "count";
    if (op == RR_ALL)
        return "all";
    if (op == RR_ANY)
        return "any";
    if (op == RR_TNODE)
        return "n";
    if (op == RR_TSUM)
        return "tsum";
    if (op == RR_TMIN)
        return "tmin";
    if (op == RR_TMAX)
        return "tmax";
    if (op == RR_TCOUNT)
        return "tcount";
    return 0;
}

static int unparse_node(const RR_Prog *p, int id, char *out, u32 cap, u32 *n, u32 depth)
{
    const RR_Node *nd;
    const char *name;
    u32 i;
    if (depth > RR_MAX_DEPTH + 2)
        return 0;
    if (id < 0 || (u32)id >= p->nnode)
        return 0;
    nd = &p->node[id];
    if (nd->op == RR_LIT)
        return up_i64(out, cap, n, nd->lit);
    if (nd->op == RR_TRUE)
        return up_put(out, cap, n, "true");
    if (nd->op == RR_FALSE)
        return up_put(out, cap, n, "false");
    if (nd->op == RR_NIL)
        return up_put(out, cap, n, "nil");
    name = op_name(nd->op);
    if (!name)
        return 0;
    if (!up_put(out, cap, n, "(") || !up_put(out, cap, n, name))
        return 0;
    if (nd->nkid) {
        for (i = 0; i < nd->nkid; i++) {
            if (!up_put(out, cap, n, " "))
                return 0;
            if (!unparse_node(p, p->child[nd->kid0 + i], out, cap, n, depth + 1))
                return 0;
        }
    } else {
        if (nd->a >= 0) {
            if (!up_put(out, cap, n, " ") || !unparse_node(p, nd->a, out, cap, n, depth + 1))
                return 0;
        }
        if (nd->b >= 0) {
            if (!up_put(out, cap, n, " ") || !unparse_node(p, nd->b, out, cap, n, depth + 1))
                return 0;
        }
        if (nd->c >= 0) {
            if (!up_put(out, cap, n, " ") || !unparse_node(p, nd->c, out, cap, n, depth + 1))
                return 0;
        }
    }
    return up_put(out, cap, n, ")");
}

int gv3_recur_unparse(const RR_Prog *p, char *out, u32 cap)
{
    u32 n = 0;
    int rc;
    if (!p || !out || cap < 2)
        return RR_INVALID;
    rc = gv3_recur_validate(p);
    if (rc != RR_OK)
        return rc;
    out[0] = 0;
    if (!unparse_node(p, p->root, out, cap, &n, 1))
        return RR_CAPACITY;
    return RR_OK;
}

int gv3_recur_roundtrip(const char *text, RR_Val *out)
{
    RR_Prog a, b;
    RR_Val va, vb;
    char buf[RR_TEXT_MAX];
    int rc;
    rc = gv3_recur_parse(text, &a);
    if (rc != RR_OK)
        return rc;
    rc = gv3_recur_eval_prog(&a, &va);
    if (rc != RR_OK)
        return rc;
    rc = gv3_recur_unparse(&a, buf, sizeof buf);
    if (rc != RR_OK)
        return rc;
    rc = gv3_recur_parse(buf, &b);
    if (rc != RR_OK)
        return rc;
    rc = gv3_recur_eval_prog(&b, &vb);
    if (rc != RR_OK)
        return rc;
    if (va.ty != vb.ty || va.num != vb.num)
        return RR_CONFLICT;
    if (out) {
        out->ty = va.ty;
        out->num = va.num;
        out->node = va.node;
    }
    return RR_OK;
}

int gv3_recur_check_i64(const char *text, i64 expected)
{
    RR_Val v;
    int rc = gv3_recur_roundtrip(text, &v);
    if (rc != RR_OK)
        return rc;
    if (v.ty != RR_TY_I64)
        return RR_CONFLICT;
    return v.num == expected ? RR_OK : RR_CONFLICT;
}

int gv3_recur_check_bool(const char *text, int expected)
{
    RR_Val v;
    int rc = gv3_recur_roundtrip(text, &v);
    if (rc != RR_OK)
        return rc;
    if (v.ty != RR_TY_BOOL)
        return RR_CONFLICT;
    return ((v.num ? 1 : 0) == (expected ? 1 : 0)) ? RR_OK : RR_CONFLICT;
}

const char *gv3_recur_error(int code)
{
    if (code == RR_OK)
        return "ok";
    if (code == RR_UNKNOWN)
        return "unknown";
    if (code == RR_INVALID)
        return "malformed nesting or structure";
    if (code == RR_DEPTH)
        return "recursion depth overflow";
    if (code == RR_CAPACITY)
        return "capacity exceeded";
    if (code == RR_CONFLICT)
        return "contradictory structure";
    if (code == RR_DIV0)
        return "division by zero";
    if (code == RR_OVERFLOW)
        return "integer overflow";
    return "unknown";
}

/* Nested English composition: "the sum of X and Y", with X/Y themselves
   nested phrases or integers. Bare "A and B and C" without an operator
   grouping is ambiguous and fails closed. Answers are evaluated, never
   looked up from stored prompt keys. */

static char rr_low(int c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return (char)c;
}

static int rr_ieq(const char *a, const char *b)
{
    u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i] && rr_low(a[i]) == rr_low(b[i]))
        i++;
    return a[i] == 0 && b[i] == 0;
}

typedef struct {
    char t[96][RR_NAME + 8];
    u32 n;
    u32 i;
    int err;
} NlPx;

static int nl_word_num(const char *s, i64 *out)
{
    static const char *const w[] = {
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
        "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen",
        "nineteen", "twenty"};
    u32 i;
    i64 v;
    const char *p = s;
    int neg = 0;
    u64 acc = 0;
    if (!s || !out)
        return 0;
    if (*p == '-') {
        neg = 1;
        p++;
    }
    if (rr_digit((unsigned char)*p)) {
        while (rr_digit((unsigned char)*p)) {
            acc = acc * 10ull + (u64)(*p - '0');
            p++;
        }
        if (*p)
            return 0;
        v = (i64)acc;
        *out = neg ? -v : v;
        return 1;
    }
    for (i = 0; i < 21; i++) {
        if (rr_ieq(s, w[i])) {
            *out = (i64)i;
            return 1;
        }
    }
    return 0;
}

static u32 nl_op_word(const char *s)
{
    if (rr_ieq(s, "sum") || rr_ieq(s, "plus") || rr_ieq(s, "add"))
        return RR_ADD;
    if (rr_ieq(s, "difference") || rr_ieq(s, "minus") || rr_ieq(s, "subtract"))
        return RR_SUB;
    if (rr_ieq(s, "product") || rr_ieq(s, "times") || rr_ieq(s, "multiply"))
        return RR_MUL;
    if (rr_ieq(s, "quotient") || rr_ieq(s, "divide"))
        return RR_DIV;
    return 0;
}

static int nl_tokenize(const char *text, NlPx *x)
{
    u32 i = 0, n;
    rr_zero(x, sizeof *x);
    if (!text)
        return RR_INVALID;
    n = rr_len(text);
    if (!n)
        return RR_INVALID;
    if (n > RR_TEXT_MAX)
        return RR_DEPTH;
    while (text[i]) {
        while (text[i] && (rr_space((unsigned char)text[i]) || text[i] == ',' || text[i] == '?' ||
                           text[i] == '.' || text[i] == ';' || text[i] == '"' || text[i] == '\''))
            i++;
        if (!text[i])
            break;
        if (x->n >= 96)
            return RR_CAPACITY;
        if (text[i] == '(' || text[i] == ')') {
            x->t[x->n][0] = text[i++];
            x->t[x->n][1] = 0;
            x->n++;
            continue;
        }
        {
            u32 k = 0;
            if (text[i] == '-' && rr_digit((unsigned char)text[i + 1]))
                x->t[x->n][k++] = text[i++];
            while (text[i] && !rr_space((unsigned char)text[i]) && text[i] != ',' && text[i] != '?' &&
                   text[i] != '.' && text[i] != ';' && text[i] != '(' && text[i] != ')') {
                if (k + 1 >= RR_NAME + 8)
                    return RR_INVALID;
                x->t[x->n][k++] = rr_low(text[i++]);
            }
            x->t[x->n][k] = 0;
            if (k)
                x->n++;
        }
    }
    return x->n ? RR_OK : RR_INVALID;
}

static int nl_eat(NlPx *x, const char *w)
{
    if (x->i < x->n && rr_ieq(x->t[x->i], w)) {
        x->i++;
        return 1;
    }
    return 0;
}

static int nl_parse_expr(NlPx *x, RR_Prog *p, u32 depth, int *id);

static int nl_new(RR_Prog *p, u32 op, i64 lit, int *id)
{
    RR_Node *n;
    if (p->nnode >= RR_NODE_MAX)
        return RR_CAPACITY;
    n = &p->node[p->nnode];
    rr_zero(n, sizeof *n);
    n->op = op;
    n->lit = lit;
    n->a = -1;
    n->b = -1;
    n->c = -1;
    *id = (int)p->nnode;
    p->nnode++;
    return RR_OK;
}

static int nl_parse_atom(NlPx *x, RR_Prog *p, u32 depth, int *id)
{
    i64 v;
    int rc;
    if (depth > RR_MAX_DEPTH)
        return RR_DEPTH;
    if (x->i >= x->n)
        return RR_INVALID;
    if (x->t[x->i][0] == '(' && x->t[x->i][1] == 0) {
        x->i++;
        rc = nl_parse_expr(x, p, depth + 1, id);
        if (rc != RR_OK)
            return rc;
        if (x->i >= x->n || x->t[x->i][0] != ')' || x->t[x->i][1])
            return RR_INVALID;
        x->i++;
        return RR_OK;
    }
    nl_eat(x, "the");
    nl_eat(x, "a");
    if (x->i < x->n && nl_op_word(x->t[x->i]))
        return nl_parse_expr(x, p, depth, id);
    if (x->i < x->n && nl_word_num(x->t[x->i], &v)) {
        x->i++;
        return nl_new(p, RR_LIT, v, id);
    }
    return RR_INVALID;
}

static int nl_parse_expr(NlPx *x, RR_Prog *p, u32 depth, int *id)
{
    u32 op;
    int a, b, self, rc;
    if (depth > RR_MAX_DEPTH)
        return RR_DEPTH;
    nl_eat(x, "the");
    nl_eat(x, "what");
    nl_eat(x, "is");
    if (x->i >= x->n)
        return RR_INVALID;
    op = nl_op_word(x->t[x->i]);
    if (!op)
        return nl_parse_atom(x, p, depth, id);
    x->i++;
    nl_eat(x, "of");
    rc = nl_parse_atom(x, p, depth + 1, &a);
    if (rc != RR_OK)
        return rc;
    if (!nl_eat(x, "and") && !nl_eat(x, "plus") && !nl_eat(x, "with")) {
        i64 dummy;
        /* "product 6 7" is accepted; "sum of 3 and 4 and 5" leaves leftover and. */
        if (x->i < x->n && !nl_word_num(x->t[x->i], &dummy) && !nl_op_word(x->t[x->i]) &&
            !(x->t[x->i][0] == '('))
            return RR_INVALID;
    }
    rc = nl_parse_atom(x, p, depth + 1, &b);
    if (rc != RR_OK)
        return rc;
    rc = nl_new(p, op, 0, &self);
    if (rc != RR_OK)
        return rc;
    p->node[self].a = a;
    p->node[self].b = b;
    *id = self;
    return RR_OK;
}

int gv3_recur_compose_nl_parse(const char *text, RR_Prog *p)
{
    NlPx x;
    int root = -1, rc;
    if (!text || !p)
        return RR_INVALID;
    rc = nl_tokenize(text, &x);
    if (rc != RR_OK)
        return rc;
    gv3_recur_prog_init(p);
    rc = nl_parse_expr(&x, p, 1, &root);
    if (rc != RR_OK)
        return rc;
    if (x.i != x.n)
        return RR_CONFLICT;
    p->root = root;
    p->max_depth = RR_MAX_DEPTH;
    return gv3_recur_validate(p);
}

int gv3_recur_compose_nl(const char *text, RR_Val *out)
{
    RR_Prog p;
    int rc = gv3_recur_compose_nl_parse(text, &p);
    if (rc != RR_OK)
        return rc;
    return gv3_recur_eval_prog(&p, out);
}
