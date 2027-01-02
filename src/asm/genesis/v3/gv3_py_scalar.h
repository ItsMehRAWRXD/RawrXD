/* Native bounded Python integer-expression grammar, shared by synthesis and
   the host-independent regression test. No allocation, OS call or CRT call.
   Only exact expressions over declared parameters, integer literals, unary
   +/- and arithmetic + - * // %, with an optional single comparison.
   Signed 64-bit intermediates are checked; true division is unsupported. */
#ifndef GV3_PY_SCALAR_H
#define GV3_PY_SCALAR_H

#define PYS_MAX 9223372036854775807LL
#define PYS_MIN (-9223372036854775807LL - 1LL)
enum { PYS_SYNTAX = 0, PYS_OK = 1, PYS_DOMAIN = -1 };

typedef struct {
    const char *p;
    const char *const *names;
    const long long *values;
    unsigned count, depth;
    int syntax, domain;
} PyScalarParser;

static int pys_id0(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}
static int pys_digit(char c) { return c >= '0' && c <= '9'; }
static int pys_id(char c) { return pys_id0(c) || pys_digit(c); }
static int pys_equal(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static int pys_identifier(const char *s) {
    static const char *const keywords[] = {
        "False","None","True","and","as","assert","async","await","break","class",
        "continue","def","del","elif","else","except","finally","for","from","global",
        "if","import","in","is","lambda","nonlocal","not","or","pass","raise",
        "return","try","while","with","yield"
    };
    const char *p = s;
    unsigned n;
    if (!p || !pys_id0(*p++)) return 0;
    while (*p) if (!pys_id(*p++)) return 0;
    for (n = 0; n < sizeof keywords / sizeof keywords[0]; ++n)
        if (pys_equal(s, keywords[n])) return 0;
    return 1;
}
static void pys_skip(PyScalarParser *p) {
    while (*p->p == ' ' || *p->p == '\t') ++p->p;
}
static long long pys_bad_domain(PyScalarParser *p) {
    p->domain = 0; return 0;
}
static long long pys_add(PyScalarParser *p,long long a,long long b) {
    if ((b > 0 && a > PYS_MAX-b) || (b < 0 && a < PYS_MIN-b))
        return pys_bad_domain(p);
    return a+b;
}
static long long pys_sub(PyScalarParser *p,long long a,long long b) {
    if ((b > 0 && a < PYS_MIN+b) || (b < 0 && a > PYS_MAX+b))
        return pys_bad_domain(p);
    return a-b;
}
static long long pys_mul(PyScalarParser *p,long long a,long long b) {
    unsigned long long ua = a < 0 ? 0ull-(unsigned long long)a : (unsigned long long)a;
    unsigned long long ub = b < 0 ? 0ull-(unsigned long long)b : (unsigned long long)b;
    int negative = (a < 0) != (b < 0);
    unsigned long long limit = (unsigned long long)PYS_MAX + (negative ? 1ull : 0ull), product;
    if (ua && ub > limit/ua) return pys_bad_domain(p);
    product=ua*ub;
    if (!negative) return (long long)product;
    return product == (unsigned long long)PYS_MAX + 1ull ? PYS_MIN : -(long long)product;
}
static long long pys_divmod(PyScalarParser *p,long long a,long long b,int mod) {
    long long q,r;
    if (!b) return pys_bad_domain(p);
    if (a == PYS_MIN && b == -1) return mod ? 0 : pys_bad_domain(p);
    q=a/b; r=a%b;
    /* Python floor division and remainder carry the divisor's sign. */
    if (r && ((r < 0) != (b < 0))) { --q; r+=b; }
    return mod ? r : q;
}
static long long pys_expr(PyScalarParser *p);
static long long pys_atom(PyScalarParser *p) {
    long long v=0;
    pys_skip(p);
    if (*p->p == '(') {
        ++p->p;
        if (p->depth >= 64u) { p->syntax=0; return 0; }
        ++p->depth; v=pys_expr(p); --p->depth;
        pys_skip(p);
        if (*p->p != ')') { p->syntax=0; return 0; }
        ++p->p; return v;
    }
    if (*p->p == '+' || *p->p == '-') {
        char op=*p->p++;
        if (p->depth >= 64u) { p->syntax=0; return 0; }
        ++p->depth; v=pys_atom(p); --p->depth;
        return op=='-' ? pys_sub(p,0,v) : v;
    }
    if (pys_digit(*p->p)) {
        int leading_zero=*p->p=='0';
        while (pys_digit(*p->p)) {
            int d=*p->p++-'0';
            if (leading_zero && d) p->syntax=0;
            if (v > (PYS_MAX-d)/10) { p->domain=0; v=0; }
            else v=v*10+d;
        }
        return v;
    }
    if (pys_id0(*p->p)) {
        const char *start=p->p, *end;
        unsigned i;
        while (pys_id(*p->p)) ++p->p;
        end=p->p;
        for (i=0;i<p->count;++i) {
            const char *a=start, *b=p->names[i];
            while (a<end && *b && *a==*b) { ++a; ++b; }
            if (a==end && !*b) return p->values[i];
        }
    }
    p->syntax=0; return 0;
}
static long long pys_term(PyScalarParser *p) {
    long long v=pys_atom(p);
    while (p->syntax) {
        char op; long long r;
        pys_skip(p); op=*p->p;
        if (op=='/' && p->p[1]=='/') p->p+=2;
        else if (op=='*' || op=='%') ++p->p;
        else break; /* single slash and other operators are not in grammar */
        r=pys_atom(p);
        if (op=='*') v=pys_mul(p,v,r);
        else v=pys_divmod(p,v,r,op=='%');
    }
    return v;
}
static long long pys_expr(PyScalarParser *p) {
    long long v=pys_term(p);
    while (p->syntax) {
        char op; long long r;
        pys_skip(p); op=*p->p;
        if (op!='+' && op!='-') break;
        ++p->p; r=pys_term(p);
        v=op=='+' ? pys_add(p,v,r) : pys_sub(p,v,r);
    }
    return v;
}
static int gv3_py_scalar_eval(const char *expr,const char *const *names,
                              const long long *values,unsigned count,
                              long long *out,int *is_bool) {
    PyScalarParser p; long long v,r; unsigned i,j;
    int compare=0; char op;
    if (!expr || !names || !values || !out || !count || count>8u) return PYS_SYNTAX;
    for (i=0;i<count;++i) {
        if (!pys_identifier(names[i])) return PYS_SYNTAX;
        for(j=0;j<i;++j) if(pys_equal(names[i],names[j])) return PYS_SYNTAX;
    }
    p.p=expr; p.names=names; p.values=values; p.count=count; p.depth=0; p.syntax=1; p.domain=1;
    v=pys_expr(&p); pys_skip(&p);
    op=*p.p;
    if (p.syntax && (op=='<' || op=='>' || op=='=' || op=='!')) {
        int eq;
        ++p.p; eq=*p.p=='=';
        if (eq) ++p.p;
        if ((op=='=' || op=='!') && !eq) return PYS_SYNTAX;
        r=pys_expr(&p); pys_skip(&p); compare=1;
        if (op=='<') v=eq ? v<=r : v<r;
        else if(op=='>') v=eq ? v>=r : v>r;
        else if(op=='=') v=v==r;
        else v=v!=r;
    }
    if (!p.syntax || *p.p) return PYS_SYNTAX;
    if (!p.domain) return PYS_DOMAIN;
    *out=v;
    if (is_bool) *is_bool=compare;
    return PYS_OK;
}

static int pys_append(char *out,unsigned cap,unsigned *n,const char *s) {
    while (*s) {
        if (*n>=cap-1u) return 0;
        out[(*n)++]=*s++;
    }
    out[*n]=0; return 1;
}
/* This exact production emitter is called by the synthesis scalar branch.
   Accept only grammar-checked expressions; domain-specific errors at probe
   zero are allowed here because the caller performs multiple value checks. */
static int gv3_py_scalar_emit(const char *fn,const char *const *names,unsigned count,
                              const char *expr,char *out,unsigned cap) {
    unsigned n=0,i;
    long long values[8]={0},v=0;
    if (!out || !cap) return 0;
    out[0]=0;
    if (!pys_identifier(fn) || gv3_py_scalar_eval(expr,names,values,count,&v,0)==PYS_SYNTAX)
        return 0;
    if (!pys_append(out,cap,&n,"def ") || !pys_append(out,cap,&n,fn) ||
        !pys_append(out,cap,&n,"(")) goto fail;
    for (i=0;i<count;++i) {
        if ((i && !pys_append(out,cap,&n,", ")) || !pys_append(out,cap,&n,names[i])) goto fail;
    }
    if (!pys_append(out,cap,&n,"):\n    return ") ||
        !pys_append(out,cap,&n,expr) || !pys_append(out,cap,&n,"\n")) goto fail;
    return 1;
fail:
    out[0]=0; return 0;
}
#endif
