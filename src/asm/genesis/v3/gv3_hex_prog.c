/* Hex Mag-style parallel programming split. Kernel32 only, no CRT.
   Architect, codegen, and verification run as independent Kernel32 workers.
   A program is accepted only when their training results agree and an
   independent held-out interpretation of the emitted C matches the held-out
   labels. This is not general parallel programming intelligence. */
#include "gv3_hex_prog.h"

#define HP_TOK_MAX 256
#define HP_WORD 32
#define HP_I64_MAX ((i64)0x7FFFFFFFFFFFFFFFui64)
#define HP_I64_MIN ((i64)(-HP_I64_MAX - 1))
#define HP_C_TOK 192

enum {
    HP_P_NONE = 0,
    HP_P_ADD,
    HP_P_SUB,
    HP_P_MUL,
    HP_P_MIN2,
    HP_P_MAX2,
    HP_P_ABS_DIFF,
    HP_P_EQ,
    HP_P_LT,
    HP_P_GT,
    HP_P_IDENT,
    HP_P_NEG,
    HP_P_ABS,
    HP_P_SQR,
    HP_P_INC,
    HP_P_DEC,
    HP_P_SUM1N,
    HP_P_FACT,
    HP_P_LAST = HP_P_FACT
};

enum {
    HP_SH_NONE = 0,
    HP_SH_ARITY1 = 1,
    HP_SH_ARITY2 = 2
};

typedef struct {
    char text[HP_WORD];
    i64 num;
    u32 is_num;
} HpTok;

typedef struct {
    u32 arity;
    i64 a;
    i64 b;
    i64 out;
} HpEx;

typedef struct {
    u32 lang;
    u32 arity;
    u32 ntrain;
    u32 nhold;
    char name[GV3_HP_NAME];
    HpEx train[GV3_HP_EX_MAX];
    HpEx hold[GV3_HP_HO_MAX];
} HpTask;

typedef struct {
    u32 ok;
    u32 missing;
    u32 timed_out;
    u32 proc;
    u32 n;
    i64 val[GV3_HP_EX_MAX];
    char design[GV3_HP_DESIGN];
} HpRoleOut;

typedef struct {
    const HpTask *task;
    u32 fault;
    u32 timeout_ms;
    u64 deadline_us;
    HpRoleOut arch;
    HpRoleOut code;
    HpRoleOut ver;
    char src[GV3_HP_SRC];
    HANDLE ev_arch;
    HANDLE ev_code;
    HANDLE ev_src;
    HANDLE ev_ver;
} HpJob;

typedef struct {
    char text[HP_WORD];
    i64 num;
    u32 is_num;
} HpCTok;

typedef struct {
    const char *s;
    HpCTok tok[HP_C_TOK];
    u32 ntok;
    u32 i;
    u32 arity;
    char fname[GV3_HP_NAME];
    i64 arg[2];
    i64 loc_v[8];
    char loc_n[8][HP_WORD];
    u32 nloc;
    i64 ret;
    u32 returned;
} HpEval;

static void hp_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 hp_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void hp_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (s) {
        while (s[i] && i + 1 < cap) {
            d[i] = s[i];
            i++;
        }
    }
    d[i] = 0;
}

static int hp_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int hp_ieq(const char *a, const char *b)
{
    char ca, cb;
    if (!a || !b)
        return 0;
    while (*a && *b) {
        ca = *a;
        cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int hp_space(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int hp_id0(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int hp_id(int c)
{
    return hp_id0(c) || (c >= '0' && c <= '9');
}

static int hp_digit(int c)
{
    return c >= '0' && c <= '9';
}

static u64 hp_absu(i64 a)
{
    if (a >= 0)
        return (u64)a;
    return (u64)(-(a + 1)) + 1;
}

static int hp_add(i64 a, i64 b, i64 *r)
{
    if (b > 0 && a > HP_I64_MAX - b)
        return 0;
    if (b < 0 && a < HP_I64_MIN - b)
        return 0;
    *r = a + b;
    return 1;
}

static int hp_sub(i64 a, i64 b, i64 *r)
{
    if (b > 0 && a < HP_I64_MIN + b)
        return 0;
    if (b < 0 && a > HP_I64_MAX + b)
        return 0;
    *r = a - b;
    return 1;
}

static int hp_mul(i64 a, i64 b, i64 *r)
{
    u64 ua, ub, limit, product;
    int negative;

    if (!a || !b) {
        *r = 0;
        return 1;
    }
    negative = (a < 0) != (b < 0);
    ua = hp_absu(a);
    ub = hp_absu(b);
    limit = negative ? 0x8000000000000000ui64 : 0x7FFFFFFFFFFFFFFFui64;
    if (ub && ua > limit / ub)
        return 0;
    product = ua * ub;
    if (negative) {
        if (product == 0x8000000000000000ui64)
            *r = HP_I64_MIN;
        else
            *r = -(i64)product;
    } else {
        *r = (i64)product;
    }
    return 1;
}

static int hp_div(i64 a, i64 b, i64 *r)
{
    if (!b)
        return 0;
    if (a == HP_I64_MIN && b == -1)
        return 0;
    *r = a / b;
    return 1;
}

static int hp_mod(i64 a, i64 b, i64 *r)
{
    if (!b)
        return 0;
    if (a == HP_I64_MIN && b == -1)
        return 0;
    *r = a % b;
    return 1;
}

static u64 hp_now_us(void)
{
    LARGE_INTEGER f, c;
    if (!QueryPerformanceFrequency(&f) || !QueryPerformanceCounter(&c) || !f.QuadPart)
        return 0;
    return (u64)((c.QuadPart * 1000000ll) / f.QuadPart);
}

static int hp_past(u64 deadline_us)
{
    u64 now = hp_now_us();
    if (!deadline_us || !now)
        return 0;
    return now > deadline_us ? 1 : 0;
}

static u32 hp_shape_of(u32 proc)
{
    if (proc >= HP_P_ADD && proc <= HP_P_GT)
        return HP_SH_ARITY2;
    if (proc >= HP_P_IDENT && proc <= HP_P_FACT)
        return HP_SH_ARITY1;
    return HP_SH_NONE;
}

const char *gv3_hex_prog_proc_name(u32 proc)
{
    switch (proc) {
    case HP_P_ADD: return "hp_add";
    case HP_P_SUB: return "hp_sub";
    case HP_P_MUL: return "hp_mul";
    case HP_P_MIN2: return "hp_min2";
    case HP_P_MAX2: return "hp_max2";
    case HP_P_ABS_DIFF: return "hp_abs_diff";
    case HP_P_EQ: return "hp_eq";
    case HP_P_LT: return "hp_lt";
    case HP_P_GT: return "hp_gt";
    case HP_P_IDENT: return "hp_ident";
    case HP_P_NEG: return "hp_neg";
    case HP_P_ABS: return "hp_abs";
    case HP_P_SQR: return "hp_sqr";
    case HP_P_INC: return "hp_inc";
    case HP_P_DEC: return "hp_dec";
    case HP_P_SUM1N: return "hp_sum1n";
    case HP_P_FACT: return "hp_fact";
    default: return "";
    }
}

static int hp_run(u32 proc, const HpEx *ex, i64 *out)
{
    i64 acc, i, t;

    if (!ex || !out)
        return 0;
    if (hp_shape_of(proc) == HP_SH_ARITY2 && ex->arity != 2)
        return 0;
    if (hp_shape_of(proc) == HP_SH_ARITY1 && ex->arity != 1)
        return 0;

    switch (proc) {
    case HP_P_ADD:
        return hp_add(ex->a, ex->b, out);
    case HP_P_SUB:
        return hp_sub(ex->a, ex->b, out);
    case HP_P_MUL:
        return hp_mul(ex->a, ex->b, out);
    case HP_P_MIN2:
        *out = ex->a < ex->b ? ex->a : ex->b;
        return 1;
    case HP_P_MAX2:
        *out = ex->a > ex->b ? ex->a : ex->b;
        return 1;
    case HP_P_ABS_DIFF:
        if (ex->a >= ex->b)
            return hp_sub(ex->a, ex->b, out);
        return hp_sub(ex->b, ex->a, out);
    case HP_P_EQ:
        *out = ex->a == ex->b ? 1 : 0;
        return 1;
    case HP_P_LT:
        *out = ex->a < ex->b ? 1 : 0;
        return 1;
    case HP_P_GT:
        *out = ex->a > ex->b ? 1 : 0;
        return 1;
    case HP_P_IDENT:
        *out = ex->a;
        return 1;
    case HP_P_NEG:
        return hp_sub(0, ex->a, out);
    case HP_P_ABS:
        if (ex->a >= 0) {
            *out = ex->a;
            return 1;
        }
        return hp_sub(0, ex->a, out);
    case HP_P_SQR:
        return hp_mul(ex->a, ex->a, out);
    case HP_P_INC:
        return hp_add(ex->a, 1, out);
    case HP_P_DEC:
        return hp_sub(ex->a, 1, out);
    case HP_P_SUM1N:
        if (ex->a < 0)
            return 0;
        acc = 0;
        i = 1;
        while (i <= ex->a) {
            if (!hp_add(acc, i, &acc))
                return 0;
            if (!hp_add(i, 1, &i))
                return 0;
        }
        *out = acc;
        return 1;
    case HP_P_FACT:
        if (ex->a < 0 || ex->a > 20)
            return 0;
        acc = 1;
        i = 2;
        while (i <= ex->a) {
            if (!hp_mul(acc, i, &t))
                return 0;
            acc = t;
            if (!hp_add(i, 1, &i))
                return 0;
        }
        *out = acc;
        return 1;
    default:
        return 0;
    }
}

static int hp_fits_all(u32 proc, const HpEx *ex, u32 n)
{
    u32 i;
    i64 got;
    if (!ex || !n)
        return 0;
    for (i = 0; i < n; i++) {
        if (!hp_run(proc, &ex[i], &got) || got != ex[i].out)
            return 0;
    }
    return 1;
}

static void hp_fill_probe(HpEx *ex, u32 arity, u32 k)
{
    static const i64 xs[8] = { 0, 1, 2, 3, 5, -2, 4, 7 };
    static const i64 ys[8] = { 0, 2, 2, -1, 5, 3, 1, -4 };
    hp_zero(ex, sizeof *ex);
    ex->arity = arity;
    ex->a = xs[k % 8];
    if (arity == 2)
        ex->b = ys[k % 8];
}

static int hp_probe_disagree(u32 a, u32 b, u32 arity)
{
    HpEx p;
    i64 va, vb;
    u32 k;
    for (k = 0; k < 8; k++) {
        hp_fill_probe(&p, arity, k);
        if (!hp_run(a, &p, &va) || !hp_run(b, &p, &vb))
            return 1;
        if (va != vb)
            return 1;
    }
    return 0;
}

static int hp_induce(const HpEx *train, u32 ntrain, u32 arity, int reverse, u32 *proc_out)
{
    u32 proc, fit_n, first, rivals, start, end, i;

    if (!train || !ntrain || !proc_out)
        return GV3_HP_ARGS;
    *proc_out = HP_P_NONE;
    if (ntrain < 3)
        return GV3_HP_UNDERDET;
    for (i = 0; i < ntrain; i++) {
        if (train[i].arity != arity)
            return GV3_HP_PARSE;
    }

    fit_n = 0;
    first = HP_P_NONE;
    rivals = 0;
    if (!reverse) {
        start = HP_P_ADD;
        end = HP_P_LAST;
    } else {
        start = HP_P_LAST;
        end = HP_P_ADD;
    }
    proc = start;
    for (;;) {
        if (hp_shape_of(proc) == arity && hp_fits_all(proc, train, ntrain)) {
            fit_n++;
            if (first == HP_P_NONE)
                first = proc;
            else {
                rivals++;
                if (hp_probe_disagree(first, proc, arity))
                    rivals++;
            }
        }
        if (proc == end)
            break;
        if (!reverse)
            proc++;
        else
            proc--;
    }

    if (!fit_n)
        return GV3_HP_NOT_FOUND;
    if (fit_n != 1)
        return GV3_HP_UNDERDET;
    *proc_out = first;
    return GV3_HP_OK;
}

static int hp_put(char *out, u32 cap, u32 *n, const char *s)
{
    if (!out || !n || !s || !cap)
        return 0;
    while (*s) {
        if (*n + 1 >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int hp_put_name_sig(char *out, u32 cap, u32 *n, const char *name, u32 arity)
{
    if (!hp_put(out, cap, n, "long long ") || !hp_put(out, cap, n, name) ||
        !hp_put(out, cap, n, "("))
        return 0;
    if (arity == 1)
        return hp_put(out, cap, n, "long long x)\n{\n");
    return hp_put(out, cap, n, "long long x, long long y)\n{\n");
}

static int hp_emit(u32 proc, const char *name, u32 arity, char *out, u32 cap)
{
    u32 n = 0;
    if (!out || cap < 8 || !name || !name[0])
        return 0;
    out[0] = 0;
    if (hp_shape_of(proc) != arity)
        return 0;
    if (!hp_put_name_sig(out, cap, &n, name, arity))
        return 0;
    switch (proc) {
    case HP_P_ADD:
        return hp_put(out, cap, &n, "    return x + y;\n}\n");
    case HP_P_SUB:
        return hp_put(out, cap, &n, "    return x - y;\n}\n");
    case HP_P_MUL:
        return hp_put(out, cap, &n, "    return x * y;\n}\n");
    case HP_P_MIN2:
        return hp_put(out, cap, &n,
                      "    if (x < y) {\n        return x;\n    }\n    return y;\n}\n");
    case HP_P_MAX2:
        return hp_put(out, cap, &n,
                      "    if (x > y) {\n        return x;\n    }\n    return y;\n}\n");
    case HP_P_ABS_DIFF:
        return hp_put(out, cap, &n,
                      "    if (x >= y) {\n        return x - y;\n    }\n    return y - x;\n}\n");
    case HP_P_EQ:
        return hp_put(out, cap, &n,
                      "    if (x == y) {\n        return 1;\n    }\n    return 0;\n}\n");
    case HP_P_LT:
        return hp_put(out, cap, &n,
                      "    if (x < y) {\n        return 1;\n    }\n    return 0;\n}\n");
    case HP_P_GT:
        return hp_put(out, cap, &n,
                      "    if (x > y) {\n        return 1;\n    }\n    return 0;\n}\n");
    case HP_P_IDENT:
        return hp_put(out, cap, &n, "    return x;\n}\n");
    case HP_P_NEG:
        return hp_put(out, cap, &n, "    return 0 - x;\n}\n");
    case HP_P_ABS:
        return hp_put(out, cap, &n,
                      "    if (x < 0) {\n        return 0 - x;\n    }\n    return x;\n}\n");
    case HP_P_SQR:
        return hp_put(out, cap, &n, "    return x * x;\n}\n");
    case HP_P_INC:
        return hp_put(out, cap, &n, "    return x + 1;\n}\n");
    case HP_P_DEC:
        return hp_put(out, cap, &n, "    return x - 1;\n}\n");
    case HP_P_SUM1N:
        return hp_put(out, cap, &n,
                      "    long long acc;\n"
                      "    long long i;\n"
                      "    acc = 0;\n"
                      "    i = 1;\n"
                      "    while (i <= x) {\n"
                      "        acc = acc + i;\n"
                      "        i = i + 1;\n"
                      "    }\n"
                      "    return acc;\n}\n");
    case HP_P_FACT:
        return hp_put(out, cap, &n,
                      "    long long acc;\n"
                      "    long long i;\n"
                      "    acc = 1;\n"
                      "    i = 2;\n"
                      "    while (i <= x) {\n"
                      "        acc = acc * i;\n"
                      "        i = i + 1;\n"
                      "    }\n"
                      "    return acc;\n}\n");
    default:
        return 0;
    }
}

static int hp_lex_num(const char *s, u32 *i, i64 *out)
{
    u32 p = *i;
    int neg = 0;
    i64 v = 0;
    int any = 0;

    if (s[p] == '-') {
        neg = 1;
        p++;
    }
    if (!hp_digit((int)(unsigned char)s[p]))
        return 0;
    while (hp_digit((int)(unsigned char)s[p])) {
        i64 d = (i64)(s[p] - '0');
        if (v > (HP_I64_MAX - d) / 10)
            return 0;
        v = v * 10 + d;
        p++;
        any = 1;
    }
    if (!any)
        return 0;
    if (neg)
        *out = -v;
    else
        *out = v;
    *i = p;
    return 1;
}

static int hp_tokenize(const char *spec, HpTok *tok, u32 *ntok)
{
    u32 i = 0, n = 0;
    if (!spec || !tok || !ntok)
        return 0;
    *ntok = 0;
    while (spec[i]) {
        u32 k;
        if (hp_space((int)(unsigned char)spec[i])) {
            i++;
            continue;
        }
        if (n >= HP_TOK_MAX)
            return 0;
        hp_zero(&tok[n], sizeof tok[n]);
        if (spec[i] == '-' && spec[i + 1] == '>') {
            tok[n].text[0] = '-';
            tok[n].text[1] = '>';
            i += 2;
            n++;
            continue;
        }
        if (hp_id0((int)(unsigned char)spec[i])) {
            k = 0;
            while (spec[i] && hp_id((int)(unsigned char)spec[i]) && k + 1 < HP_WORD)
                tok[n].text[k++] = spec[i++];
            tok[n].text[k] = 0;
            if (spec[i] && hp_id((int)(unsigned char)spec[i]))
                return 0;
            n++;
            continue;
        }
        if (hp_digit((int)(unsigned char)spec[i]) ||
            (spec[i] == '-' && hp_digit((int)(unsigned char)spec[i + 1]))) {
            if (!hp_lex_num(spec, &i, &tok[n].num))
                return 0;
            tok[n].is_num = 1;
            n++;
            continue;
        }
        return 0;
    }
    *ntok = n;
    return 1;
}

static int hp_parse_ex_row(HpTok *tok, u32 ntok, u32 *i, u32 arity, HpEx *ex)
{
    hp_zero(ex, sizeof *ex);
    ex->arity = arity;
    if (*i >= ntok || !tok[*i].is_num)
        return 0;
    ex->a = tok[*i].num;
    (*i)++;
    if (arity == 2) {
        if (*i >= ntok || !tok[*i].is_num)
            return 0;
        ex->b = tok[*i].num;
        (*i)++;
    }
    if (*i >= ntok || tok[*i].is_num || !hp_eq(tok[*i].text, "->"))
        return 0;
    (*i)++;
    if (*i >= ntok || !tok[*i].is_num)
        return 0;
    ex->out = tok[*i].num;
    (*i)++;
    return 1;
}

static int hp_parse_spec(const char *spec, HpTask *task)
{
    HpTok tok[HP_TOK_MAX];
    u32 ntok = 0, i = 0, lang = 0;

    hp_zero(task, sizeof *task);
    if (!hp_tokenize(spec, tok, &ntok) || ntok < 8)
        return GV3_HP_PARSE;
    if (tok[i].is_num || !hp_ieq(tok[i].text, "lang"))
        return GV3_HP_PARSE;
    i++;
    if (i >= ntok || tok[i].is_num)
        return GV3_HP_PARSE;
    if (gv3_hex_prog_lang(tok[i].text, &lang) != GV3_HP_OK)
        return GV3_HP_UNKNOWN_LANG;
    task->lang = lang;
    i++;
    if (i >= ntok || tok[i].is_num || !hp_ieq(tok[i].text, "fn"))
        return GV3_HP_PARSE;
    i++;
    if (i >= ntok || tok[i].is_num || !hp_id0((int)(unsigned char)tok[i].text[0]))
        return GV3_HP_PARSE;
    hp_copy(task->name, GV3_HP_NAME, tok[i].text);
    i++;
    if (i >= ntok || tok[i].is_num || !hp_ieq(tok[i].text, "arity"))
        return GV3_HP_PARSE;
    i++;
    if (i >= ntok || !tok[i].is_num)
        return GV3_HP_PARSE;
    if (tok[i].num != 1 && tok[i].num != 2)
        return GV3_HP_UNSUPPORTED;
    task->arity = (u32)tok[i].num;
    i++;
    if (i >= ntok || tok[i].is_num || !hp_ieq(tok[i].text, "train"))
        return GV3_HP_PARSE;
    i++;
    while (i < ntok && !( !tok[i].is_num && hp_ieq(tok[i].text, "hold"))) {
        if (task->ntrain >= GV3_HP_EX_MAX)
            return GV3_HP_CAPACITY;
        if (!hp_parse_ex_row(tok, ntok, &i, task->arity, &task->train[task->ntrain]))
            return GV3_HP_PARSE;
        task->ntrain++;
    }
    if (task->ntrain < 3)
        return GV3_HP_UNDERDET;
    if (i >= ntok || tok[i].is_num || !hp_ieq(tok[i].text, "hold"))
        return GV3_HP_PARSE;
    i++;
    while (i < ntok) {
        if (task->nhold >= GV3_HP_HO_MAX)
            return GV3_HP_CAPACITY;
        if (!hp_parse_ex_row(tok, ntok, &i, task->arity, &task->hold[task->nhold]))
            return GV3_HP_PARSE;
        task->nhold++;
    }
    if (!task->nhold)
        return GV3_HP_UNVERIFIED;
    return GV3_HP_OK;
}

static int hp_c_space(int c)
{
    return hp_space(c);
}

static int hp_c_lex(HpEval *ev)
{
    const char *s = ev->s;
    u32 i = 0, n = 0, k;

    ev->ntok = 0;
    ev->i = 0;
    while (s[i]) {
        if (hp_c_space((int)(unsigned char)s[i])) {
            i++;
            continue;
        }
        if (n >= HP_C_TOK)
            return 0;
        hp_zero(&ev->tok[n], sizeof ev->tok[n]);
        if (hp_id0((int)(unsigned char)s[i])) {
            k = 0;
            while (s[i] && hp_id((int)(unsigned char)s[i]) && k + 1 < HP_WORD)
                ev->tok[n].text[k++] = s[i++];
            ev->tok[n].text[k] = 0;
            n++;
            continue;
        }
        if (hp_digit((int)(unsigned char)s[i]) ||
            (s[i] == '-' && hp_digit((int)(unsigned char)s[i + 1]) &&
             (n == 0 || ev->tok[n - 1].is_num == 0) &&
             !(n && (hp_eq(ev->tok[n - 1].text, ")") || hp_id0((int)(unsigned char)ev->tok[n - 1].text[0]) ||
                     hp_eq(ev->tok[n - 1].text, "]"))))) {
            if (!hp_lex_num(s, &i, &ev->tok[n].num))
                return 0;
            ev->tok[n].is_num = 1;
            n++;
            continue;
        }
        if ((s[i] == '<' || s[i] == '>' || s[i] == '=' || s[i] == '!') && s[i + 1] == '=') {
            ev->tok[n].text[0] = s[i];
            ev->tok[n].text[1] = '=';
            i += 2;
            n++;
            continue;
        }
        ev->tok[n].text[0] = s[i];
        i++;
        n++;
    }
    ev->ntok = n;
    return n > 0;
}

static int hp_c_peek(HpEval *ev, const char *t)
{
    if (ev->i >= ev->ntok)
        return 0;
    if (ev->tok[ev->i].is_num)
        return 0;
    return hp_eq(ev->tok[ev->i].text, t);
}

static int hp_c_take(HpEval *ev, const char *t)
{
    if (!hp_c_peek(ev, t))
        return 0;
    ev->i++;
    return 1;
}

static int hp_c_ident(HpEval *ev, char *out, u32 cap)
{
    if (ev->i >= ev->ntok || ev->tok[ev->i].is_num)
        return 0;
    if (!hp_id0((int)(unsigned char)ev->tok[ev->i].text[0]))
        return 0;
    hp_copy(out, cap, ev->tok[ev->i].text);
    ev->i++;
    return 1;
}

static int hp_lookup(HpEval *ev, const char *name, i64 *out)
{
    u32 i;
    if (hp_eq(name, "x")) {
        *out = ev->arg[0];
        return 1;
    }
    if (ev->arity == 2 && hp_eq(name, "y")) {
        *out = ev->arg[1];
        return 1;
    }
    for (i = 0; i < ev->nloc; i++) {
        if (hp_eq(ev->loc_n[i], name)) {
            *out = ev->loc_v[i];
            return 1;
        }
    }
    return 0;
}

static int hp_store(HpEval *ev, const char *name, i64 v)
{
    u32 i;
    for (i = 0; i < ev->nloc; i++) {
        if (hp_eq(ev->loc_n[i], name)) {
            ev->loc_v[i] = v;
            return 1;
        }
    }
    return 0;
}

static int hp_parse_expr(HpEval *ev, i64 *out);

static int hp_parse_primary(HpEval *ev, i64 *out)
{
    char name[HP_WORD];
    if (ev->i >= ev->ntok)
        return 0;
    if (ev->tok[ev->i].is_num) {
        *out = ev->tok[ev->i].num;
        ev->i++;
        return 1;
    }
    if (hp_c_take(ev, "(")) {
        if (!hp_parse_expr(ev, out) || !hp_c_take(ev, ")"))
            return 0;
        return 1;
    }
    if (hp_c_take(ev, "-")) {
        i64 inner;
        if (!hp_parse_primary(ev, &inner) || !hp_sub(0, inner, out))
            return 0;
        return 1;
    }
    if (!hp_c_ident(ev, name, HP_WORD))
        return 0;
    return hp_lookup(ev, name, out);
}

static int hp_parse_mul(HpEval *ev, i64 *out)
{
    i64 rhs;
    if (!hp_parse_primary(ev, out))
        return 0;
    for (;;) {
        if (hp_c_take(ev, "*")) {
            if (!hp_parse_primary(ev, &rhs) || !hp_mul(*out, rhs, out))
                return 0;
        } else if (hp_c_take(ev, "/")) {
            if (!hp_parse_primary(ev, &rhs) || !hp_div(*out, rhs, out))
                return 0;
        } else if (hp_c_take(ev, "%")) {
            if (!hp_parse_primary(ev, &rhs) || !hp_mod(*out, rhs, out))
                return 0;
        } else {
            return 1;
        }
    }
}

static int hp_parse_add(HpEval *ev, i64 *out)
{
    i64 rhs;
    if (!hp_parse_mul(ev, out))
        return 0;
    for (;;) {
        if (hp_c_take(ev, "+")) {
            if (!hp_parse_mul(ev, &rhs) || !hp_add(*out, rhs, out))
                return 0;
        } else if (hp_c_take(ev, "-")) {
            if (!hp_parse_mul(ev, &rhs) || !hp_sub(*out, rhs, out))
                return 0;
        } else {
            return 1;
        }
    }
}

static int hp_parse_cmp(HpEval *ev, i64 *out)
{
    i64 rhs;
    int op = 0;
    if (!hp_parse_add(ev, out))
        return 0;
    if (hp_c_take(ev, "=="))
        op = 1;
    else if (hp_c_take(ev, "!="))
        op = 2;
    else if (hp_c_take(ev, "<="))
        op = 3;
    else if (hp_c_take(ev, ">="))
        op = 4;
    else if (hp_c_take(ev, "<"))
        op = 5;
    else if (hp_c_take(ev, ">"))
        op = 6;
    else
        return 1;
    if (!hp_parse_add(ev, &rhs))
        return 0;
    if (op == 1)
        *out = *out == rhs ? 1 : 0;
    else if (op == 2)
        *out = *out != rhs ? 1 : 0;
    else if (op == 3)
        *out = *out <= rhs ? 1 : 0;
    else if (op == 4)
        *out = *out >= rhs ? 1 : 0;
    else if (op == 5)
        *out = *out < rhs ? 1 : 0;
    else
        *out = *out > rhs ? 1 : 0;
    return 1;
}

static int hp_parse_expr(HpEval *ev, i64 *out)
{
    return hp_parse_cmp(ev, out);
}

static int hp_parse_stmt(HpEval *ev, u32 depth);

static int hp_skip_to_block_end(HpEval *ev)
{
    u32 nest = 0;
    while (ev->i < ev->ntok) {
        if (hp_c_peek(ev, "{"))
            nest++;
        else if (hp_c_peek(ev, "}")) {
            if (!nest)
                return 1;
            nest--;
        }
        ev->i++;
    }
    return 0;
}

static int hp_parse_block(HpEval *ev, u32 depth)
{
    if (!hp_c_take(ev, "{"))
        return 0;
    while (!hp_c_peek(ev, "}")) {
        if (ev->returned) {
            if (!hp_skip_to_block_end(ev))
                return 0;
            break;
        }
        if (!hp_parse_stmt(ev, depth + 1))
            return 0;
        if (ev->i >= ev->ntok)
            return 0;
    }
    return hp_c_take(ev, "}");
}

static int hp_parse_stmt(HpEval *ev, u32 depth)
{
    char name[HP_WORD];
    i64 v, c;
    u32 guard;
    u32 saved_i;

    saved_i = 0;
    guard = 0;

    if (depth > 16)
        return 0;
    if (ev->i >= ev->ntok)
        return 0;

    if (!ev->tok[ev->i].is_num && hp_eq(ev->tok[ev->i].text, "long")) {
        ev->i++;
        if (!hp_c_take(ev, "long") || !hp_c_ident(ev, name, HP_WORD) || !hp_c_take(ev, ";"))
            return 0;
        if (ev->nloc >= 8)
            return 0;
        hp_copy(ev->loc_n[ev->nloc], HP_WORD, name);
        ev->loc_v[ev->nloc] = 0;
        ev->nloc++;
        return 1;
    }
    if (hp_c_take(ev, "return")) {
        if (!hp_parse_expr(ev, &v) || !hp_c_take(ev, ";"))
            return 0;
        ev->ret = v;
        ev->returned = 1;
        return 1;
    }
    if (hp_c_take(ev, "if")) {
        if (!hp_c_take(ev, "(") || !hp_parse_expr(ev, &c) || !hp_c_take(ev, ")"))
            return 0;
        if (c) {
            if (hp_c_peek(ev, "{")) {
                if (!hp_parse_block(ev, depth))
                    return 0;
            } else if (!hp_parse_stmt(ev, depth + 1)) {
                return 0;
            }
            if (hp_c_peek(ev, "else")) {
                ev->i++;
                if (hp_c_peek(ev, "{")) {
                    u32 nest = 0;
                    if (!hp_c_take(ev, "{"))
                        return 0;
                    nest = 1;
                    while (nest && ev->i < ev->ntok) {
                        if (hp_c_peek(ev, "{"))
                            nest++;
                        else if (hp_c_peek(ev, "}"))
                            nest--;
                        ev->i++;
                    }
                    if (nest)
                        return 0;
                } else {
                    u32 save_ret = ev->returned;
                    i64 save_v = ev->ret;
                    if (!hp_parse_stmt(ev, depth + 1))
                        return 0;
                    ev->returned = save_ret;
                    ev->ret = save_v;
                }
            }
            return 1;
        }
        if (hp_c_peek(ev, "{")) {
            u32 nest = 0;
            if (!hp_c_take(ev, "{"))
                return 0;
            nest = 1;
            while (nest && ev->i < ev->ntok) {
                if (hp_c_peek(ev, "{"))
                    nest++;
                else if (hp_c_peek(ev, "}"))
                    nest--;
                ev->i++;
            }
            if (nest)
                return 0;
        } else if (!hp_parse_stmt(ev, depth + 1)) {
            return 0;
        }
        if (hp_c_take(ev, "else")) {
            if (hp_c_peek(ev, "{")) {
                if (!hp_parse_block(ev, depth))
                    return 0;
            } else if (!hp_parse_stmt(ev, depth + 1)) {
                return 0;
            }
        }
        return 1;
    }
    if (hp_c_take(ev, "while")) {
        if (!hp_c_take(ev, "("))
            return 0;
        saved_i = ev->i;
        guard = 0;
        for (;;) {
            ev->i = saved_i;
            if (!hp_parse_expr(ev, &c) || !hp_c_take(ev, ")"))
                return 0;
            if (!c) {
                if (hp_c_peek(ev, "{")) {
                    u32 nest = 0;
                    if (!hp_c_take(ev, "{"))
                        return 0;
                    nest = 1;
                    while (nest && ev->i < ev->ntok) {
                        if (hp_c_peek(ev, "{"))
                            nest++;
                        else if (hp_c_peek(ev, "}"))
                            nest--;
                        ev->i++;
                    }
                    if (nest)
                        return 0;
                } else if (!hp_parse_stmt(ev, depth + 1)) {
                    return 0;
                }
                return 1;
            }
            if (hp_c_peek(ev, "{")) {
                if (!hp_parse_block(ev, depth))
                    return 0;
            } else if (!hp_parse_stmt(ev, depth + 1)) {
                return 0;
            }
            if (ev->returned)
                return 1;
            guard++;
            if (guard > 100000)
                return 0;
        }
    }
    if (hp_c_peek(ev, "{"))
        return hp_parse_block(ev, depth);

    if (!hp_c_ident(ev, name, HP_WORD) || !hp_c_take(ev, "=") || !hp_parse_expr(ev, &v) ||
        !hp_c_take(ev, ";"))
        return 0;
    return hp_store(ev, name, v);
}

static int hp_eval_c(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    HpEval ev;
    char t1[HP_WORD], t2[HP_WORD], pname[HP_WORD];

    if (!src || !src[0] || !args || !out)
        return 0;
    hp_zero(&ev, sizeof ev);
    ev.s = src;
    if (!hp_c_lex(&ev))
        return 0;
    if (!hp_c_take(&ev, "long") || !hp_c_take(&ev, "long") || !hp_c_ident(&ev, t1, HP_WORD) ||
        !hp_c_take(&ev, "(") || !hp_c_take(&ev, "long") || !hp_c_take(&ev, "long") ||
        !hp_c_ident(&ev, pname, HP_WORD))
        return 0;
    hp_copy(ev.fname, GV3_HP_NAME, t1);
    ev.arg[0] = args[0];
    if (hp_c_take(&ev, ",")) {
        if (nargs != 2)
            return 0;
        if (!hp_c_take(&ev, "long") || !hp_c_take(&ev, "long") || !hp_c_ident(&ev, t2, HP_WORD) ||
            !hp_c_take(&ev, ")"))
            return 0;
        ev.arity = 2;
        ev.arg[1] = args[1];
    } else {
        if (nargs != 1 || !hp_c_take(&ev, ")"))
            return 0;
        ev.arity = 1;
    }
    if (!hp_parse_block(&ev, 0) || !ev.returned)
        return 0;
    if (ev.i != ev.ntok)
        return 0;
    *out = ev.ret;
    return 1;
}

static int hp_eval_rows(const char *src, const HpEx *ex, u32 n, i64 *vals)
{
    u32 i;
    i64 args[2];
    if (!src || !ex || !vals || !n)
        return 0;
    for (i = 0; i < n; i++) {
        args[0] = ex[i].a;
        args[1] = ex[i].b;
        if (!hp_eval_c(src, args, ex[i].arity, &vals[i]))
            return 0;
    }
    return 1;
}

static void hp_role_fail(HpRoleOut *r, u32 missing, u32 timed_out)
{
    hp_zero(r, sizeof *r);
    r->missing = missing;
    r->timed_out = timed_out;
}

static void hp_spin_past(u64 deadline_us, u32 timeout_ms)
{
    u32 waited = 0;
    while (!hp_past(deadline_us) && waited < timeout_ms + 50) {
        Sleep(10);
        waited += 10;
    }
    Sleep(20);
}

static DWORD WINAPI hp_arch_thread(LPVOID p)
{
    HpJob *job = (HpJob *)p;
    const HpTask *task;
    u32 proc = HP_P_NONE;
    u32 i;
    int rc;
    i64 got;

    if (!job || !job->task) {
        return 1;
    }
    task = job->task;
    hp_zero(&job->arch, sizeof job->arch);

    if (job->fault == GV3_HP_FAULT_ARCH_TIMEOUT) {
        hp_spin_past(job->deadline_us, job->timeout_ms);
        hp_role_fail(&job->arch, 0, 1);
        SetEvent(job->ev_arch);
        return 0;
    }
    if (hp_past(job->deadline_us)) {
        hp_role_fail(&job->arch, 0, 1);
        SetEvent(job->ev_arch);
        return 0;
    }

    rc = hp_induce(task->train, task->ntrain, task->arity, 0, &proc);
    if (rc != GV3_HP_OK) {
        hp_role_fail(&job->arch, 1, 0);
        SetEvent(job->ev_arch);
        return 0;
    }
    if (job->fault == GV3_HP_FAULT_ARCH_WRONG) {
        if (proc == HP_P_ADD)
            proc = HP_P_SUB;
        else if (proc == HP_P_MAX2)
            proc = HP_P_MIN2;
        else if (proc == HP_P_SUM1N)
            proc = HP_P_SQR;
        else
            proc = (task->arity == 2) ? HP_P_ADD : HP_P_IDENT;
    }

    job->arch.proc = proc;
    job->arch.n = task->ntrain;
    for (i = 0; i < task->ntrain; i++) {
        if (!hp_run(proc, &task->train[i], &got)) {
            hp_role_fail(&job->arch, 1, 0);
            SetEvent(job->ev_arch);
            return 0;
        }
        job->arch.val[i] = got;
    }
    hp_copy(job->arch.design, GV3_HP_DESIGN, "design ");
    {
        u32 n = hp_len(job->arch.design);
        const char *pn = gv3_hex_prog_proc_name(proc);
        u32 k = 0;
        while (pn[k] && n + 1 < GV3_HP_DESIGN)
            job->arch.design[n++] = pn[k++];
        job->arch.design[n] = 0;
    }
    job->arch.ok = 1;
    SetEvent(job->ev_arch);
    return 0;
}

static DWORD WINAPI hp_code_thread(LPVOID p)
{
    HpJob *job = (HpJob *)p;
    const HpTask *task;
    u32 proc = HP_P_NONE;
    int rc;

    if (!job || !job->task)
        return 1;
    task = job->task;
    hp_zero(&job->code, sizeof job->code);
    job->src[0] = 0;

    if (job->fault == GV3_HP_FAULT_CODEGEN_TIMEOUT) {
        hp_spin_past(job->deadline_us, job->timeout_ms);
        hp_role_fail(&job->code, 0, 1);
        SetEvent(job->ev_src);
        SetEvent(job->ev_code);
        return 0;
    }
    if (hp_past(job->deadline_us)) {
        hp_role_fail(&job->code, 0, 1);
        SetEvent(job->ev_src);
        SetEvent(job->ev_code);
        return 0;
    }

    rc = hp_induce(task->train, task->ntrain, task->arity, 1, &proc);
    if (rc != GV3_HP_OK) {
        hp_role_fail(&job->code, 1, 0);
        SetEvent(job->ev_src);
        SetEvent(job->ev_code);
        return 0;
    }
    if (job->fault == GV3_HP_FAULT_CODEGEN_WRONG) {
        if (proc == HP_P_ADD)
            proc = HP_P_SUB;
        else if (proc == HP_P_MAX2)
            proc = HP_P_MIN2;
        else if (proc == HP_P_SUM1N)
            proc = HP_P_SQR;
        else
            proc = (task->arity == 2) ? HP_P_SUB : HP_P_INC;
    }
    if (job->fault == GV3_HP_FAULT_CODEGEN_MISSING) {
        hp_role_fail(&job->code, 1, 0);
        SetEvent(job->ev_src);
        SetEvent(job->ev_code);
        return 0;
    }
    if (!hp_emit(proc, task->name, task->arity, job->src, GV3_HP_SRC) || !job->src[0]) {
        hp_role_fail(&job->code, 1, 0);
        job->src[0] = 0;
        SetEvent(job->ev_src);
        SetEvent(job->ev_code);
        return 0;
    }
    job->code.proc = proc;
    job->code.n = task->ntrain;
    if (!hp_eval_rows(job->src, task->train, task->ntrain, job->code.val)) {
        hp_role_fail(&job->code, 1, 0);
        SetEvent(job->ev_src);
        SetEvent(job->ev_code);
        return 0;
    }
    job->code.ok = 1;
    SetEvent(job->ev_src);
    SetEvent(job->ev_code);
    return 0;
}

static DWORD WINAPI hp_ver_thread(LPVOID p)
{
    HpJob *job = (HpJob *)p;
    const HpTask *task;
    DWORD wr;
    u32 remain;
    u32 i;

    if (!job || !job->task)
        return 1;
    task = job->task;
    hp_zero(&job->ver, sizeof job->ver);

    remain = job->timeout_ms;
    wr = WaitForSingleObject(job->ev_src, remain);
    if (wr == WAIT_TIMEOUT) {
        hp_role_fail(&job->ver, 0, 1);
        SetEvent(job->ev_ver);
        return 0;
    }
    if (wr != WAIT_OBJECT_0) {
        hp_role_fail(&job->ver, 1, 0);
        SetEvent(job->ev_ver);
        return 0;
    }
    if (job->fault == GV3_HP_FAULT_VERIFY_MISSING) {
        hp_role_fail(&job->ver, 1, 0);
        SetEvent(job->ev_ver);
        return 0;
    }
    if (!job->src[0]) {
        hp_role_fail(&job->ver, 1, 0);
        SetEvent(job->ev_ver);
        return 0;
    }
    if (!hp_eval_rows(job->src, task->train, task->ntrain, job->ver.val)) {
        hp_role_fail(&job->ver, 1, 0);
        SetEvent(job->ev_ver);
        return 0;
    }
    job->ver.n = task->ntrain;
    if (job->fault == GV3_HP_FAULT_VERIFY_WRONG) {
        for (i = 0; i < task->ntrain; i++)
            job->ver.val[i] = job->ver.val[i] + 1;
    }
    job->ver.ok = 1;
    SetEvent(job->ev_ver);
    return 0;
}

static int hp_close3(HANDLE a, HANDLE b, HANDLE c, HANDLE d, HANDLE e, HANDLE f, HANDLE g)
{
    if (a)
        CloseHandle(a);
    if (b)
        CloseHandle(b);
    if (c)
        CloseHandle(c);
    if (d)
        CloseHandle(d);
    if (e)
        CloseHandle(e);
    if (f)
        CloseHandle(f);
    if (g)
        CloseHandle(g);
    return 0;
}

static int hp_agree(const HpTask *task, const HpRoleOut *a, const HpRoleOut *c, const HpRoleOut *v)
{
    u32 i;
    if (!a->ok || !c->ok || !v->ok)
        return 0;
    if (a->n != task->ntrain || c->n != task->ntrain || v->n != task->ntrain)
        return 0;
    if (a->proc != c->proc)
        return 0;
    for (i = 0; i < task->ntrain; i++) {
        if (a->val[i] != c->val[i] || a->val[i] != v->val[i] || a->val[i] != task->train[i].out)
            return 0;
    }
    return 1;
}

static int hp_holdout(const char *src, const HpTask *task, i64 *got)
{
    u32 i;
    i64 args[2], v;
    if (!src || !src[0] || !task || !got)
        return 0;
    for (i = 0; i < task->nhold; i++) {
        args[0] = task->hold[i].a;
        args[1] = task->hold[i].b;
        if (!hp_eval_c(src, args, task->hold[i].arity, &v))
            return 0;
        got[i] = v;
        if (v != task->hold[i].out)
            return 0;
    }
    return 1;
}

int gv3_hex_prog_lang(const char *name, u32 *lang)
{
    if (!name || !lang)
        return GV3_HP_ARGS;
    if (hp_ieq(name, "c")) {
        *lang = GV3_HP_LANG_C;
        return GV3_HP_OK;
    }
    return GV3_HP_UNKNOWN_LANG;
}

int gv3_hex_prog_eval(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    if (!hp_eval_c(src, args, nargs, out))
        return GV3_HP_UNVERIFIED;
    return GV3_HP_OK;
}

int gv3_hex_prog_ex(const char *spec, char *src, u32 cap, GvHexProgResult *out,
                    u32 fault, u32 timeout_ms)
{
    HpTask task;
    HpJob job;
    HANDLE th_a = 0, th_c = 0, th_v = 0;
    HANDLE waits[3];
    DWORD wr;
    int prc;
    u32 i;
    u64 start_us;

    if (out)
        hp_zero(out, sizeof *out);
    if (src && cap)
        src[0] = 0;
    if (!spec || !spec[0] || !src || cap < 8 || !out)
        return GV3_HP_ARGS;
    if (fault > GV3_HP_FAULT_CODEGEN_TIMEOUT)
        return GV3_HP_ARGS;
    if (!timeout_ms)
        timeout_ms = GV3_HP_TIMEOUT_MS;

    prc = hp_parse_spec(spec, &task);
    if (prc != GV3_HP_OK) {
        out->status = (u32)prc;
        return prc;
    }

    hp_zero(&job, sizeof job);
    job.task = &task;
    job.fault = fault;
    job.timeout_ms = timeout_ms;
    start_us = hp_now_us();
    job.deadline_us = start_us ? start_us + (u64)timeout_ms * 1000ull : 0;

    job.ev_arch = CreateEventA(0, 1, 0, 0);
    job.ev_code = CreateEventA(0, 1, 0, 0);
    job.ev_src = CreateEventA(0, 1, 0, 0);
    job.ev_ver = CreateEventA(0, 1, 0, 0);
    if (!job.ev_arch || !job.ev_code || !job.ev_src || !job.ev_ver) {
        hp_close3(job.ev_arch, job.ev_code, job.ev_src, job.ev_ver, 0, 0, 0);
        out->status = GV3_HP_MISSING;
        return GV3_HP_MISSING;
    }

    th_a = CreateThread(0, 0, hp_arch_thread, &job, 0, 0);
    th_c = CreateThread(0, 0, hp_code_thread, &job, 0, 0);
    th_v = CreateThread(0, 0, hp_ver_thread, &job, 0, 0);
    if (!th_a || !th_c || !th_v) {
        if (th_a)
            WaitForSingleObject(th_a, timeout_ms + 200);
        if (th_c)
            WaitForSingleObject(th_c, timeout_ms + 200);
        if (th_v)
            WaitForSingleObject(th_v, timeout_ms + 200);
        hp_close3(job.ev_arch, job.ev_code, job.ev_src, job.ev_ver, th_a, th_c, th_v);
        out->status = GV3_HP_MISSING;
        return GV3_HP_MISSING;
    }

    waits[0] = job.ev_arch;
    waits[1] = job.ev_code;
    waits[2] = job.ev_ver;
    wr = WaitForMultipleObjects(3, waits, 1, timeout_ms);

    WaitForSingleObject(th_a, timeout_ms + 250);
    WaitForSingleObject(th_c, timeout_ms + 250);
    WaitForSingleObject(th_v, timeout_ms + 250);

    out->lang = task.lang;
    out->arity = task.arity;
    out->ntrain = task.ntrain;
    out->nhold = task.nhold;
    out->fault = fault;
    hp_copy(out->name, GV3_HP_NAME, task.name);
    hp_copy(out->arch_design, GV3_HP_DESIGN, job.arch.design);
    out->proc = job.code.ok ? job.code.proc : job.arch.proc;
    hp_copy(out->proc_name, GV3_HP_NAME, gv3_hex_prog_proc_name(out->proc));
    for (i = 0; i < task.ntrain && i < GV3_HP_EX_MAX; i++) {
        out->arch_train[i] = job.arch.val[i];
        out->code_train[i] = job.code.val[i];
        out->ver_train[i] = job.ver.val[i];
    }

    if (wr == WAIT_TIMEOUT || job.arch.timed_out || job.code.timed_out || job.ver.timed_out) {
        hp_close3(job.ev_arch, job.ev_code, job.ev_src, job.ev_ver, th_a, th_c, th_v);
        out->status = GV3_HP_TIMEOUT;
        src[0] = 0;
        return GV3_HP_TIMEOUT;
    }
    if (wr != WAIT_OBJECT_0) {
        hp_close3(job.ev_arch, job.ev_code, job.ev_src, job.ev_ver, th_a, th_c, th_v);
        out->status = GV3_HP_MISSING;
        src[0] = 0;
        return GV3_HP_MISSING;
    }

    out->roles_done = (job.arch.ok ? 1u : 0u) + (job.code.ok ? 1u : 0u) + (job.ver.ok ? 1u : 0u);
    if (!job.arch.ok || !job.code.ok || !job.ver.ok || !job.src[0]) {
        hp_close3(job.ev_arch, job.ev_code, job.ev_src, job.ev_ver, th_a, th_c, th_v);
        out->status = GV3_HP_MISSING;
        src[0] = 0;
        return GV3_HP_MISSING;
    }

    if (!hp_agree(&task, &job.arch, &job.code, &job.ver)) {
        hp_close3(job.ev_arch, job.ev_code, job.ev_src, job.ev_ver, th_a, th_c, th_v);
        out->status = GV3_HP_DISAGREE;
        src[0] = 0;
        return GV3_HP_DISAGREE;
    }
    out->agree = 1;

    if (!hp_holdout(job.src, &task, out->hold_got)) {
        hp_close3(job.ev_arch, job.ev_code, job.ev_src, job.ev_ver, th_a, th_c, th_v);
        out->status = GV3_HP_UNVERIFIED;
        src[0] = 0;
        return GV3_HP_UNVERIFIED;
    }
    out->hold_pass = 1;

    if (hp_len(job.src) + 1 > cap) {
        hp_close3(job.ev_arch, job.ev_code, job.ev_src, job.ev_ver, th_a, th_c, th_v);
        out->status = GV3_HP_CAPACITY;
        src[0] = 0;
        return GV3_HP_CAPACITY;
    }
    hp_copy(src, cap, job.src);
    hp_close3(job.ev_arch, job.ev_code, job.ev_src, job.ev_ver, th_a, th_c, th_v);
    out->accepted = 1;
    out->status = GV3_HP_OK;
    return GV3_HP_OK;
}

int gv3_hex_prog(const char *spec, char *src, u32 cap, GvHexProgResult *out)
{
    return gv3_hex_prog_ex(spec, src, cap, out, GV3_HP_FAULT_NONE, GV3_HP_TIMEOUT_MS);
}
