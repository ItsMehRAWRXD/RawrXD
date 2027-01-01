/* Compiler-guided synthesis for Genesis. Real cl.exe diagnostics are parsed
   into constraint IR. Candidates that fail recompile or tests are rejected.
   Kernel32 only: no CRT. */
#include "gv3_diag.h"

enum { WC = 4, WT = 3, WR = 2, WS = 1, REPAIR_TRIES = 8, MEM_MAX = 16 };

static char s_mem[MEM_MAX][160];
static u32 s_mem_n;
static char s_logbuf[GV3_DIAG_LOG];
static char s_srcbuf[GV3_DIAG_SRC];
static char s_trybuf[GV3_DIAG_SRC];
static Gv3DiagSet s_prev;
static Gv3DiagSet s_now;
static wchar_t s_cmd[4096];
static char s_ids[64][64];

static void dz(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void dc(void *d, const void *s, u32 n)
{
    u8 *dd = (u8 *)d;
    const u8 *ss = (const u8 *)s;
    while (n--)
        *dd++ = *ss++;
}

static u32 dlen(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int deq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int dstarts(const char *s, const char *p)
{
    if (!s || !p)
        return 0;
    while (*p) {
        if (*s++ != *p++)
            return 0;
    }
    return 1;
}

static int dcontains(const char *s, const char *p)
{
    u32 i, j;
    if (!s || !p || !p[0])
        return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j] && s[i + j] == p[j]; j++) {
        }
        if (!p[j])
            return 1;
    }
    return 0;
}

static int disid0(int c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static int disid(int c)
{
    return disid0(c) || (c >= '0' && c <= '9');
}

static int dspace(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static void dcopy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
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

static void dapp(char *d, u32 cap, const char *s)
{
    u32 n = dlen(d);
    dcopy(d + n, cap > n ? cap - n : 0, s);
}

static int dnum(const char *s, u32 *out, u32 *used)
{
    u32 v = 0, n = 0;
    if (!s || s[0] < '0' || s[0] > '9')
        return 0;
    while (s[n] >= '0' && s[n] <= '9') {
        v = v * 10u + (u32)(s[n] - '0');
        n++;
    }
    *out = v;
    if (used)
        *used = n;
    return 1;
}

static void extract_quoted(const char *s, char *out, u32 cap)
{
    u32 i = 0, n = 0;
    out[0] = 0;
    if (!s)
        return;
    while (s[i] && s[i] != '\'')
        i++;
    if (s[i] != '\'')
        return;
    i++;
    while (s[i] && s[i] != '\'' && n + 1 < cap)
        out[n++] = s[i++];
    out[n] = 0;
}

static u32 edit1(const char *a, const char *b)
{
    u32 la = dlen(a), lb = dlen(b), i, j, diff = 0;
    if (la == lb) {
        for (i = 0; i < la; i++) {
            if (a[i] != b[i])
                diff++;
            if (diff > 1)
                return 2;
        }
        return diff;
    }
    if (la + 1 == lb) {
        i = j = 0;
        while (i < la && j < lb) {
            if (a[i] == b[j]) {
                i++;
                j++;
            } else {
                if (diff)
                    return 2;
                diff = 1;
                j++;
            }
        }
        return 1;
    }
    if (lb + 1 == la)
        return edit1(b, a);
    return 2;
}

u32 gv3_language_constraint_of(const char *code)
{
    if (!code)
        return GV3_CON_NONE;
    if (deq(code, "C4013") || deq(code, "C2371") || deq(code, "C2223"))
        return GV3_CON_DECL;
    if (deq(code, "C2065") || deq(code, "C3861") || deq(code, "C2039"))
        return GV3_CON_SCOPE;
    if (deq(code, "C2143") || deq(code, "C2146") || deq(code, "C2059") || deq(code, "C1004") || deq(code, "C1075"))
        return GV3_CON_GRAMMAR;
    if (deq(code, "C2664") || deq(code, "C2440") || deq(code, "C2197") || deq(code, "C2064"))
        return GV3_CON_TYPE;
    if (deq(code, "C2198") || deq(code, "C2197") || deq(code, "C2660") || deq(code, "C2661"))
        return GV3_CON_ARITY;
    if (deq(code, "C2084") || deq(code, "C2374") || deq(code, "C2373"))
        return GV3_CON_DUPDEF;
    if (deq(code, "LNK2019") || deq(code, "LNK2001"))
        return GV3_CON_LINK_DEF;
    if (deq(code, "LNK2005") || deq(code, "LNK1169"))
        return GV3_CON_LINK_OWN;
    if (deq(code, "C2220") || deq(code, "C2220"))
        return GV3_CON_SEVERITY;
    if (deq(code, "C4100") || deq(code, "C4189") || deq(code, "C4101"))
        return GV3_CON_UNUSED;
    return GV3_CON_NONE;
}

const char *gv3_language_constraint_name(u32 c)
{
    if (c == GV3_CON_DECL)
        return "declaration-visibility";
    if (c == GV3_CON_SCOPE)
        return "scope-name-resolution";
    if (c == GV3_CON_GRAMMAR)
        return "language-grammar";
    if (c == GV3_CON_TYPE)
        return "type-compatibility";
    if (c == GV3_CON_ARITY)
        return "function-signature";
    if (c == GV3_CON_DUPDEF)
        return "definition-uniqueness";
    if (c == GV3_CON_LINK_DEF)
        return "declaration-to-definition";
    if (c == GV3_CON_LINK_OWN)
        return "linkage-ownership";
    if (c == GV3_CON_SEVERITY)
        return "diagnostic-severity";
    if (c == GV3_CON_UNUSED)
        return "unused-symbol";
    return "unknown";
}

static int parse_one_line(const char *line, Gv3Diag *d)
{
    u32 i = 0, n, line_no = 0, col = 0;
    char code[16];
    dz(d, sizeof *d);
    while (line[i]) {
        if (line[i] == '(' && line[i + 1] >= '0' && line[i + 1] <= '9')
            break;
        i++;
    }
    if (line[i] == '(' && line[i + 1] >= '0' && line[i + 1] <= '9') {
        if (i && i < sizeof d->path) {
            dc(d->path, line, i);
            d->path[i] = 0;
        }
        i++;
        if (!dnum(line + i, &line_no, &n))
            return 0;
        i += n;
        d->line = line_no;
        if (line[i] == ',') {
            i++;
            dnum(line + i, &col, &n);
            i += n;
            d->col = col;
        }
        while (line[i] && line[i] != ')')
            i++;
        if (line[i] == ')')
            i++;
    }
    while (line[i] == ' ' || line[i] == '\t')
        i++;
    if (line[i] == ':')
        i++;
    while (line[i] == ' ' || line[i] == '\t')
        i++;
    if (dstarts(line + i, "error")) {
        d->severity = 2;
        i += 5;
    } else if (dstarts(line + i, "warning")) {
        d->severity = 1;
        i += 7;
    } else if (dstarts(line + i, "fatal error")) {
        d->severity = 3;
        i += 11;
    } else if (dcontains(line, "error LNK") || dcontains(line, "error C")) {
        d->severity = 2;
        i = 0;
        while (line[i] && !dstarts(line + i, "error") && !dstarts(line + i, "warning"))
            i++;
        if (dstarts(line + i, "error")) {
            d->severity = 2;
            i += 5;
        } else if (dstarts(line + i, "warning")) {
            d->severity = 1;
            i += 7;
        } else
            return 0;
    } else
        return 0;
    while (line[i] == ' ' || line[i] == '\t')
        i++;
    n = 0;
    while (line[i] && line[i] != ':' && line[i] != ' ' && n + 1 < sizeof code)
        code[n++] = line[i++];
    code[n] = 0;
    if (!(code[0] == 'C' || (code[0] == 'L' && code[1] == 'N' && code[2] == 'K')))
        return 0;
    dcopy(d->code, sizeof d->code, code);
    d->constraint = gv3_language_constraint_of(code);
    if (line[i] == ':')
        i++;
    while (line[i] == ' ')
        i++;
    dcopy(d->text, sizeof d->text, line + i);
    extract_quoted(d->text, d->ident, sizeof d->ident);
    if (d->ident[0]) {
        u32 a = 0, b = 0, last = 0, nlen = dlen(d->ident);
        while (d->ident[a] && !disid0((unsigned char)d->ident[a]))
            a++;
        if (dcontains(d->ident, "(")) {
            while (d->ident[b] && d->ident[b] != '(') {
                if (disid0((unsigned char)d->ident[b])) {
                    last = b;
                    while (disid((unsigned char)d->ident[b]))
                        b++;
                } else
                    b++;
            }
            a = last;
        }
        if (a) {
            b = 0;
            while (d->ident[a] && disid((unsigned char)d->ident[a]) && b + 1 < sizeof d->ident)
                d->ident[b++] = d->ident[a++];
            d->ident[b] = 0;
        } else if (nlen && !disid0((unsigned char)d->ident[0]))
            d->ident[0] = 0;
    }
    if (!d->ident[0] && d->constraint == GV3_CON_LINK_DEF) {
        /* LNK2019: unresolved external symbol _foo referenced */
        const char *p = d->text;
        u32 k = 0;
        while (*p && !dstarts(p, "symbol "))
            p++;
        if (dstarts(p, "symbol "))
            p += 7;
        if (*p == '_')
            p++;
        while (disid((unsigned char)*p) && k + 1 < sizeof d->ident)
            d->ident[k++] = *p++;
        d->ident[k] = 0;
    }
    return 1;
}

int gv3_diagnostic_ir_parse(const char *log, Gv3DiagSet *out)
{
    u32 i = 0, start;
    Gv3Diag d;
    if (!log || !out)
        return GV3_DIAG_ARGS;
    dz(out, sizeof *out);
    while (log[i]) {
        start = i;
        while (log[i] && log[i] != '\n')
            i++;
        {
            char line[512];
            u32 n = i - start, k;
            if (n >= sizeof line)
                n = sizeof line - 1;
            for (k = 0; k < n; k++)
                line[k] = log[start + k];
            line[n] = 0;
            if (n && line[n - 1] == '\r')
                line[n - 1] = 0;
            if (parse_one_line(line, &d) && out->n < GV3_DIAG_MAX) {
                out->item[out->n++] = d;
                if (d.severity >= 2)
                    out->errors++;
                else
                    out->warnings++;
            }
        }
        if (log[i] == '\n')
            i++;
    }
    return GV3_DIAG_OK;
}

int gv3_correction_rank(const Gv3DiagSet *set, u32 *order, u32 cap)
{
    u32 i, j, tmp;
    if (!set || !order || !cap)
        return GV3_DIAG_ARGS;
    for (i = 0; i < set->n && i < cap; i++)
        order[i] = i;
    for (i = 0; i < set->n && i < cap; i++) {
        for (j = i + 1; j < set->n && j < cap; j++) {
            u32 a = set->item[order[i]].constraint;
            u32 b = set->item[order[j]].constraint;
            u32 ra = (a == GV3_CON_GRAMMAR) ? 0 : (a == GV3_CON_DECL) ? 1 : (a == GV3_CON_SCOPE) ? 2
                : (a == GV3_CON_UNUSED || a == GV3_CON_SEVERITY) ? 3 : (a == GV3_CON_DUPDEF) ? 4 : 5;
            u32 rb = (b == GV3_CON_GRAMMAR) ? 0 : (b == GV3_CON_DECL) ? 1 : (b == GV3_CON_SCOPE) ? 2
                : (b == GV3_CON_UNUSED || b == GV3_CON_SEVERITY) ? 3 : (b == GV3_CON_DUPDEF) ? 4 : 5;
            if (rb < ra) {
                tmp = order[i];
                order[i] = order[j];
                order[j] = tmp;
            }
        }
    }
    return (int)(set->n < cap ? set->n : cap);
}

static int find_fn_def(const char *src, const char *name, u32 *sig_off, u32 *body_off, u32 *end_off)
{
    u32 i = 0, nlen = dlen(name), depth = 0;
    if (!src || !name || !name[0])
        return 0;
    while (src[i]) {
        if (i && disid((unsigned char)src[i - 1])) {
            i++;
            continue;
        }
        if (dstarts(src + i, name) && !disid((unsigned char)src[i + nlen])) {
            u32 j = i + nlen;
            while (dspace((unsigned char)src[j]))
                j++;
            if (src[j] == '(') {
                u32 k = j;
                int par = 0;
                while (src[k]) {
                    if (src[k] == '(')
                        par++;
                    else if (src[k] == ')') {
                        par--;
                        if (!par) {
                            k++;
                            break;
                        }
                    }
                    k++;
                }
                while (dspace((unsigned char)src[k]))
                    k++;
                if (src[k] == '{') {
                    u32 b = k, e = k;
                    int br = 0;
                    while (src[e]) {
                        if (src[e] == '{')
                            br++;
                        else if (src[e] == '}') {
                            br--;
                            if (!br) {
                                e++;
                                break;
                            }
                        }
                        e++;
                    }
                    if (sig_off)
                        *sig_off = i;
                    if (body_off)
                        *body_off = k;
                    if (end_off)
                        *end_off = e;
                    return 1;
                }
            }
        }
        if (src[i] == '{')
            depth++;
        i++;
    }
    (void)depth;
    return 0;
}

static int proto_from_def(const char *src, const char *name, char *proto, u32 cap)
{
    u32 sig, body, i, n = 0, start;
    if (!find_fn_def(src, name, &sig, &body, 0))
        return 0;
    start = sig;
    while (start && src[start - 1] != '\n' && src[start - 1] != ';' && src[start - 1] != '}')
        start--;
    while (dspace((unsigned char)src[start]))
        start++;
    for (i = start; i < body && n + 2 < cap; i++) {
        if (src[i] == '\n' || src[i] == '\r')
            proto[n++] = ' ';
        else
            proto[n++] = src[i];
    }
    while (n && proto[n - 1] == ' ')
        n--;
    proto[n++] = ';';
    proto[n++] = '\n';
    proto[n] = 0;
    return n > 2;
}

static int insert_at(const char *src, u32 off, const char *ins, char *out, u32 cap)
{
    u32 a = dlen(src), b = dlen(ins);
    if (a + b + 1 > cap || off > a)
        return 0;
    dc(out, src, off);
    dc(out + off, ins, b);
    dc(out + off + b, src + off, a - off + 1);
    return 1;
}

static int line_start_off(const char *src, u32 line)
{
    u32 i = 0, ln = 1;
    if (line <= 1)
        return 0;
    while (src[i]) {
        if (src[i] == '\n') {
            ln++;
            if (ln == line)
                return i + 1;
        }
        i++;
    }
    return i;
}

static int collect_idents(const char *src, char ids[][64], u32 cap, u32 *n)
{
    u32 i = 0, k;
    *n = 0;
    while (src[i]) {
        if (disid0((unsigned char)src[i])) {
            char w[64];
            u32 m = 0;
            while (disid((unsigned char)src[i]) && m + 1 < sizeof w)
                w[m++] = src[i++];
            w[m] = 0;
            for (k = 0; k < *n; k++) {
                if (deq(ids[k], w))
                    break;
            }
            if (k == *n && *n < cap) {
                dcopy(ids[*n], 64, w);
                (*n)++;
            }
        } else
            i++;
    }
    return 1;
}

int gv3_symbol_reason(const char *src, const Gv3Diag *d, char *out, u32 cap)
{
    char proto[256];
    u32 nids = 0, i, hits = 0, best = 0;
    if (!src || !d || !out || cap < 8)
        return 0;
    out[0] = 0;
    if (d->constraint == GV3_CON_DECL && d->ident[0]) {
        if (!proto_from_def(src, d->ident, proto, sizeof proto))
            return 0;
        if (!insert_at(src, 0, proto, out, cap))
            return 0;
        return 1;
    }
    if (d->constraint == GV3_CON_SCOPE && d->ident[0]) {
        collect_idents(src, s_ids, 64, &nids);
        for (i = 0; i < nids; i++) {
            if (deq(s_ids[i], d->ident))
                continue;
            if (edit1(s_ids[i], d->ident) == 1) {
                hits++;
                best = i;
            }
        }
        if (hits != 1)
            return 0;
        {
            u32 a = dlen(src), b = dlen(d->ident), c = dlen(s_ids[best]), o = 0, p = 0;
            if (a + c + 8 > cap)
                return 0;
            while (src[p]) {
                if (disid0((unsigned char)src[p])) {
                    u32 m = 0;
                    char w[64];
                    while (disid((unsigned char)src[p]) && m + 1 < sizeof w)
                        w[m++] = src[p++];
                    w[m] = 0;
                    if (deq(w, d->ident)) {
                        dc(out + o, s_ids[best], c);
                        o += c;
                    } else {
                        dc(out + o, w, m);
                        o += m;
                    }
                } else
                    out[o++] = src[p++];
            }
            out[o] = 0;
            return !deq(out, src);
        }
    }
    if ((d->constraint == GV3_CON_DUPDEF || d->constraint == GV3_CON_LINK_OWN) && d->ident[0]) {
        u32 s1, b1, e1, s2 = 0, b2, i2, count = 0, name_at = 0;
        const char *name = d->ident;
        u32 nlen = dlen(name);
        for (i2 = 0; src[i2]; i2++) {
            if (i2 && disid((unsigned char)src[i2 - 1]))
                continue;
            if (dstarts(src + i2, name) && !disid((unsigned char)src[i2 + nlen])) {
                u32 j = i2 + nlen, k, br;
                while (dspace((unsigned char)src[j]))
                    j++;
                if (src[j] != '(')
                    continue;
                k = j;
                br = 0;
                while (src[k]) {
                    if (src[k] == '(')
                        br++;
                    else if (src[k] == ')') {
                        br--;
                        if (!br) {
                            k++;
                            break;
                        }
                    }
                    k++;
                }
                while (dspace((unsigned char)src[k]))
                    k++;
                if (src[k] == '{') {
                    count++;
                    if (count == 1) {
                        s1 = i2;
                        b1 = k;
                    } else if (count == 2) {
                        s2 = i2;
                        b2 = k;
                        name_at = i2;
                    }
                }
            }
        }
        if (count < 2)
            return 0;
        {
            u32 e = b2;
            int br = 0;
            u32 start = s2;
            while (start && src[start - 1] != '\n')
                start--;
            while (src[e]) {
                if (src[e] == '{')
                    br++;
                else if (src[e] == '}') {
                    br--;
                    if (!br) {
                        e++;
                        break;
                    }
                }
                e++;
            }
            if (src[e] == '\n')
                e++;
            if (dlen(src) + 1 > cap)
                return 0;
            dc(out, src, start);
            dcopy(out + start, cap - start, src + e);
            (void)s1;
            (void)b1;
            (void)e1;
            (void)name_at;
            return 1;
        }
    }
    if (d->constraint == GV3_CON_LINK_DEF && d->ident[0]) {
        u32 n2 = 0, h = 0, b = 0;
        if (find_fn_def(src, d->ident, 0, 0, 0))
            return 0;
        collect_idents(src, s_ids, 64, &n2);
        for (i = 0; i < n2; i++) {
            if (edit1(s_ids[i], d->ident) == 1 && find_fn_def(src, s_ids[i], 0, 0, 0)) {
                h++;
                b = i;
            }
        }
        if (h != 1)
            return 0;
        {
            Gv3Diag fake = *d;
            dcopy(fake.ident, sizeof fake.ident, d->ident);
            fake.constraint = GV3_CON_SCOPE;
            /* reuse scope rename toward the unique defined neighbour */
            dcopy(fake.ident, sizeof fake.ident, d->ident);
            {
                u32 a = dlen(src), o = 0, p = 0, c = dlen(s_ids[b]), idn = dlen(d->ident);
                if (a + c + 8 > cap)
                    return 0;
                while (src[p]) {
                    if (disid0((unsigned char)src[p])) {
                        u32 m = 0;
                        char w[64];
                        while (disid((unsigned char)src[p]) && m + 1 < sizeof w)
                            w[m++] = src[p++];
                        w[m] = 0;
                        if (deq(w, d->ident)) {
                            dc(out + o, s_ids[b], c);
                            o += c;
                        } else {
                            dc(out + o, w, m);
                            o += m;
                        }
                    } else
                        out[o++] = src[p++];
                }
                out[o] = 0;
                (void)idn;
                return !deq(out, src);
            }
        }
    }
    return 0;
}

int gv3_type_reason(const char *src, const Gv3Diag *d, char *out, u32 cap)
{
    (void)src;
    (void)cap;
    if (!d || !out)
        return 0;
    out[0] = 0;
    /* Type and arity mismatches are not rewritten blindly. Fail closed. */
    return 0;
}

int gv3_dependency_reason(const char *src, const Gv3Diag *d, char *out, u32 cap)
{
    u32 off, end, i, n;
    if (!src || !d || !out || cap < 16)
        return 0;
    out[0] = 0;
    if (d->constraint != GV3_CON_GRAMMAR || !d->line)
        return 0;
    if (!(dcontains(d->text, "';'") || dcontains(d->text, "missing ';'") || dcontains(d->text, "missing ';'")))
        return 0;
    off = line_start_off(src, d->line);
    end = off;
    while (src[end] && src[end] != '\n')
        end++;
    i = end;
    if (dcontains(d->text, "before '}'")) {
        i = off;
        while (i < end && src[i] != '}')
            i++;
        if (i >= end || src[i] != '}')
            return 0;
    }
    while (i > off && (src[i - 1] == ' ' || src[i - 1] == '\t' || src[i - 1] == '\r'))
        i--;
    if (i && src[i - 1] == ';')
        return 0;
    n = dlen(src);
    if (n + 2 > cap)
        return 0;
    dc(out, src, i);
    out[i] = ';';
    dcopy(out + i + 1, cap - i - 1, src + i);
    return 1;
}

static int unused_repair(const char *src, const Gv3Diag *d, char *out, u32 cap)
{
    u32 sig, body, i, n;
    char ins[96];
    if (d->constraint != GV3_CON_UNUSED && d->constraint != GV3_CON_SEVERITY)
        return 0;
    if (!d->ident[0])
        return 0;
    /* Find a function body that owns this line and insert (void)ident; */
    {
        u32 lineoff = line_start_off(src, d->line ? d->line : 1);
        u32 lineend = lineoff, p = 0, last_body = 0;
        int found = 0;
        while (src[lineend] && src[lineend] != '\n')
            lineend++;
        while (src[p] && p <= lineend) {
            if (src[p] == '{') {
                last_body = p;
                found = 1;
            }
            p++;
        }
        if (!found)
            return 0;
        body = last_body;
        (void)sig;
    }
    dcopy(ins, sizeof ins, " (void)");
    dapp(ins, sizeof ins, d->ident);
    dapp(ins, sizeof ins, ";");
    n = dlen(src);
    i = body + 1;
    if (n + dlen(ins) + 1 > cap)
        return 0;
    if (dcontains(src, ins))
        return 0;
    dc(out, src, i);
    dc(out + i, ins, dlen(ins));
    dcopy(out + i + dlen(ins), cap - i - dlen(ins), src + i);
    return 1;
}

static int apply_repair(const char *src, const Gv3Diag *d, char *out, u32 cap)
{
    if (gv3_dependency_reason(src, d, out, cap))
        return 1;
    if (gv3_symbol_reason(src, d, out, cap))
        return 1;
    if (unused_repair(src, d, out, cap))
        return 1;
    if (gv3_type_reason(src, d, out, cap))
        return 1;
    return 0;
}

static int file_exists_w(const wchar_t *p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int find_vsdev(wchar_t *out, u32 cap)
{
    static const wchar_t *cand[] = {
        L"C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\Common7\\Tools\\VsDevCmd.bat",
        L"C:\\Program Files\\Microsoft Visual Studio\\2022\\Community\\Common7\\Tools\\VsDevCmd.bat",
        L"C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional\\Common7\\Tools\\VsDevCmd.bat",
        L"C:\\Program Files\\Microsoft Visual Studio\\2022\\Enterprise\\Common7\\Tools\\VsDevCmd.bat",
        L"C:\\Program Files\\Microsoft Visual Studio\\2022\\BuildTools\\Common7\\Tools\\VsDevCmd.bat",
        0
    };
    u32 i;
    for (i = 0; cand[i]; i++) {
        if (file_exists_w(cand[i])) {
            u32 n = 0;
            while (cand[i][n] && n + 1 < cap) {
                out[n] = cand[i][n];
                n++;
            }
            out[n] = 0;
            return 1;
        }
    }
    return 0;
}

static wchar_t *widen_local(const char *s, wchar_t *w, u32 cap)
{
    u32 i = 0;
    if (!s || !w || !cap) {
        if (w && cap)
            w[0] = 0;
        return w;
    }
    while (s[i] && i + 1 < cap) {
        w[i] = (wchar_t)(unsigned char)s[i];
        i++;
    }
    w[i] = 0;
    return w;
}

static int write_file_a(const char *path, const char *data, u32 len)
{
    wchar_t w[MAX_PATH];
    HANDLE h;
    DWORD wr = 0;
    widen_local(path, w, MAX_PATH);
    h = CreateFileW(w, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (len && !WriteFile(h, data, len, &wr, 0)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return wr == len;
}

static int ensure_dir(const char *path)
{
    wchar_t w[MAX_PATH];
    widen_local(path, w, MAX_PATH);
    if (GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES)
        return 1;
    return CreateDirectoryW(w, 0) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static int run_cmd_capture(wchar_t *cmd, const char *cwd, char *log, u32 logcap, int *exit_code)
{
    SECURITY_ATTRIBUTES sa;
    HANDLE rd = 0, wr = 0;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD n = 0, total = 0, code = 1;
    wchar_t wcwd[MAX_PATH];
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = 0;
    sa.bInheritHandle = 1;
    if (log && logcap)
        log[0] = 0;
    if (!CreatePipe(&rd, &wr, &sa, 0))
        return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    dz(&si, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    dz(&pi, sizeof pi);
    widen_local(cwd, wcwd, MAX_PATH);
    if (!CreateProcessW(0, cmd, 0, 0, 1, CREATE_NO_WINDOW, 0, cwd ? wcwd : 0, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return 0;
    }
    CloseHandle(wr);
    while (ReadFile(rd, s_logbuf + total, (DWORD)((GV3_DIAG_LOG - 1) - total), &n, 0) && n) {
        total += n;
        if (total >= GV3_DIAG_LOG - 1)
            break;
    }
    s_logbuf[total] = 0;
    WaitForSingleObject(pi.hProcess, 120000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    if (exit_code)
        *exit_code = (int)code;
    if (log && logcap)
        dcopy(log, logcap, s_logbuf);
    return 1;
}

static int default_workdir(char *out, u32 cap)
{
    if (GetFileAttributesW(L"E:\\rawrxd_build_tmp") != INVALID_FILE_ATTRIBUTES) {
        dcopy(out, cap, "E:\\rawrxd_build_tmp\\gv3_repair");
        ensure_dir("E:\\rawrxd_build_tmp");
        ensure_dir(out);
        return 1;
    }
    dcopy(out, cap, "gv3_repair");
    ensure_dir(out);
    return 1;
}

int gv3_build_verify(const char *src, u32 srclen, const char *workdir, char *log, u32 logcap, int *exit_code)
{
    wchar_t vs[MAX_PATH];
    char work[MAX_PATH], srcp[MAX_PATH], objp[MAX_PATH];
    u32 i = 0;
    if (!src || !srclen)
        return GV3_DIAG_ARGS;
    if (workdir && workdir[0])
        dcopy(work, sizeof work, workdir);
    else
        default_workdir(work, sizeof work);
    ensure_dir(work);
    dcopy(srcp, sizeof srcp, work);
    dapp(srcp, sizeof srcp, "\\cand.c");
    dcopy(objp, sizeof objp, work);
    dapp(objp, sizeof objp, "\\cand.obj");
    if (!write_file_a(srcp, src, srclen))
        return GV3_DIAG_IO;
    if (!find_vsdev(vs, MAX_PATH))
        return GV3_DIAG_NO_COMPILER;
    /* cmd /c ""VsDevCmd" -arch=amd64 && cl /nologo /W3 /WX /c /Fo... src" */
    {
        const char *pre = "cmd.exe /d /s /c \"\"";
        u32 k = 0;
        while (pre[k])
            s_cmd[i++] = (wchar_t)pre[k++];
        k = 0;
        while (vs[k] && i + 1 < 4096)
            s_cmd[i++] = vs[k++];
        s_cmd[i++] = L'"';
        {
            const char *mid = " -arch=amd64 -host_arch=amd64 && cl /nologo /W4 /WX /c /Fo";
            k = 0;
            while (mid[k] && i + 1 < 4096)
                s_cmd[i++] = (wchar_t)mid[k++];
        }
        k = 0;
        while (objp[k] && i + 1 < 4096)
            s_cmd[i++] = (wchar_t)(unsigned char)objp[k++];
        s_cmd[i++] = L' ';
        k = 0;
        while (srcp[k] && i + 1 < 4096)
            s_cmd[i++] = (wchar_t)(unsigned char)srcp[k++];
        s_cmd[i++] = L'"';
        s_cmd[i] = 0;
    }
    if (!run_cmd_capture(s_cmd, work, log, logcap, exit_code))
        return GV3_DIAG_IO;
    return (*exit_code == 0) ? GV3_DIAG_OK : GV3_DIAG_COMPILE_FAIL;
}

int gv3_semantic_verify(const char *src, u32 srclen, const char *driver, const char *workdir, char *log, u32 logcap)
{
    wchar_t vs[MAX_PATH];
    char work[MAX_PATH], srcp[MAX_PATH], drvp[MAX_PATH], exep[MAX_PATH];
    int code = 1;
    u32 i = 0, k;
    if (!driver || !driver[0])
        return GV3_DIAG_OK;
    if (!src || !srclen)
        return GV3_DIAG_ARGS;
    if (workdir && workdir[0])
        dcopy(work, sizeof work, workdir);
    else
        default_workdir(work, sizeof work);
    ensure_dir(work);
    dcopy(srcp, sizeof srcp, work);
    dapp(srcp, sizeof srcp, "\\cand.c");
    dcopy(drvp, sizeof drvp, work);
    dapp(drvp, sizeof drvp, "\\driver.c");
    dcopy(exep, sizeof exep, work);
    dapp(exep, sizeof exep, "\\cand_test.exe");
    if (!write_file_a(srcp, src, srclen) || !write_file_a(drvp, driver, dlen(driver)))
        return GV3_DIAG_IO;
    if (!find_vsdev(vs, MAX_PATH))
        return GV3_DIAG_NO_COMPILER;
    {
        const char *pre = "cmd.exe /d /s /c \"\"";
        k = 0;
        while (pre[k])
            s_cmd[i++] = (wchar_t)pre[k++];
        k = 0;
        while (vs[k] && i + 1 < 4096)
            s_cmd[i++] = vs[k++];
        s_cmd[i++] = L'"';
        {
            const char *mid = " -arch=amd64 -host_arch=amd64 && cl /nologo /W4 /WX /Fe:";
            k = 0;
            while (mid[k] && i + 1 < 4096)
                s_cmd[i++] = (wchar_t)mid[k++];
        }
        k = 0;
        while (exep[k] && i + 1 < 4096)
            s_cmd[i++] = (wchar_t)(unsigned char)exep[k++];
        s_cmd[i++] = L' ';
        k = 0;
        while (srcp[k] && i + 1 < 4096)
            s_cmd[i++] = (wchar_t)(unsigned char)srcp[k++];
        s_cmd[i++] = L' ';
        k = 0;
        while (drvp[k] && i + 1 < 4096)
            s_cmd[i++] = (wchar_t)(unsigned char)drvp[k++];
        {
            const char *run = " && ";
            k = 0;
            while (run[k] && i + 1 < 4096)
                s_cmd[i++] = (wchar_t)run[k++];
        }
        k = 0;
        while (exep[k] && i + 1 < 4096)
            s_cmd[i++] = (wchar_t)(unsigned char)exep[k++];
        s_cmd[i++] = L'"';
        s_cmd[i] = 0;
    }
    if (!run_cmd_capture(s_cmd, work, log, logcap, &code))
        return GV3_DIAG_IO;
    return code == 0 ? GV3_DIAG_OK : GV3_DIAG_TEST_FAIL;
}

int gv3_repair_memory_retain(const char *principle)
{
    if (!principle || !principle[0])
        return GV3_DIAG_ARGS;
    if (s_mem_n >= MEM_MAX)
        return GV3_DIAG_CAPACITY;
    dcopy(s_mem[s_mem_n], 160, principle);
    s_mem_n++;
    return GV3_DIAG_OK;
}

u32 gv3_repair_memory_count(void)
{
    return s_mem_n;
}

int gv3_progress_detect(const Gv3DiagSet *prev, const Gv3DiagSet *now)
{
    u32 i;
    if (!prev || !now)
        return 0;
    if (prev->n != now->n || prev->errors != now->errors)
        return 0;
    for (i = 0; i < prev->n; i++) {
        if (!deq(prev->item[i].code, now->item[i].code) || prev->item[i].line != now->item[i].line)
            return 0;
        if (!deq(prev->item[i].ident, now->item[i].ident))
            return 0;
    }
    return 1;
}

static void score_of(const Gv3DiagSet *d, int tests_ok, int tests_required, int spec_ok, Gv3RepairScore *s)
{
    dz(s, sizeof *s);
    s->compile_errors = (int)(d ? d->errors : 0);
    s->failed_tests = tests_required && !tests_ok ? 1 : 0;
    s->regressions = 0;
    s->spec_delta = spec_ok ? 0 : 1;
    s->loss = WC * s->compile_errors + WT * s->failed_tests + WR * s->regressions + WS * s->spec_delta;
}

static const char *principle_for(u32 c)
{
    if (c == GV3_CON_DECL)
        return "a call requires a visible declaration matching the later definition";
    if (c == GV3_CON_SCOPE)
        return "an identifier must resolve in the current scope; a unique near name may be a misspelling";
    if (c == GV3_CON_GRAMMAR)
        return "a statement terminator is required before the next syntactic form";
    if (c == GV3_CON_UNUSED)
        return "an unreferenced parameter must be consumed or the diagnostic severity must allow it";
    if (c == GV3_CON_DUPDEF)
        return "a function may have only one definition with external linkage in a translation unit";
    if (c == GV3_CON_LINK_DEF)
        return "every referenced external symbol needs a matching definition";
    return "a verified repair must eliminate the violated constraint without changing required behaviour";
}

int gv3_compiler_repair(const char *src, const char *driver, const char *workdir, char *out, u32 cap, Gv3RepairResult *res)
{
    char work[MAX_PATH];
    int exitc = 1, rc, tests_req;
    u32 slen, order[GV3_DIAG_MAX], nrank, t, r;
    if (!src || !out || cap < 8 || !res)
        return GV3_DIAG_ARGS;
    dz(res, sizeof *res);
    slen = dlen(src);
    if (!slen || slen + 1 > GV3_DIAG_SRC || slen + 1 > cap)
        return GV3_DIAG_CAPACITY;
    if (workdir && workdir[0])
        dcopy(work, sizeof work, workdir);
    else
        default_workdir(work, sizeof work);
    ensure_dir(work);
    dcopy(s_srcbuf, sizeof s_srcbuf, src);
    dcopy(out, cap, src);
    tests_req = driver && driver[0];
    rc = gv3_build_verify(s_srcbuf, slen, work, res->clog, sizeof res->clog, &exitc);
    if (rc == GV3_DIAG_NO_COMPILER) {
        dcopy(res->reason, sizeof res->reason, "MSVC VsDevCmd.bat was not found");
        return rc;
    }
    gv3_diagnostic_ir_parse(s_logbuf, &s_now);
    res->diags = s_now;
    score_of(&s_now, 0, tests_req, 1, &res->before);
    if (rc == GV3_DIAG_OK) {
        res->compiled = 1;
        if (tests_req) {
            int tr = gv3_semantic_verify(s_srcbuf, slen, driver, work, res->clog, sizeof res->clog);
            res->tests_ok = tr == GV3_DIAG_OK;
            if (!res->tests_ok) {
                dcopy(res->reason, sizeof res->reason, "original candidate compiled but failed independent tests");
                score_of(&s_now, 0, 1, 0, &res->after);
                dcopy(out, cap, src);
                return GV3_DIAG_TEST_FAIL;
            }
        } else
            res->tests_ok = 1;
        res->accepted = 1;
        score_of(&s_now, 1, tests_req, 1, &res->after);
        dcopy(res->reason, sizeof res->reason, "original candidate already compiled and satisfied tests");
        return GV3_DIAG_OK;
    }
    s_prev = s_now;
    for (t = 0; t < REPAIR_TRIES; t++) {
        int changed = 0;
        res->attempts = t + 1;
        nrank = (u32)gv3_correction_rank(&s_now, order, GV3_DIAG_MAX);
        for (r = 0; r < nrank; r++) {
            const Gv3Diag *d = &s_now.item[order[r]];
            u32 cons = d->constraint;
            if (cons == GV3_CON_NONE || cons == GV3_CON_SEVERITY)
                continue;
            if (!apply_repair(s_srcbuf, d, s_trybuf, sizeof s_trybuf))
                continue;
            if (deq(s_trybuf, s_srcbuf))
                continue;
            changed = 1;
            rc = gv3_build_verify(s_trybuf, dlen(s_trybuf), work, res->clog, sizeof res->clog, &exitc);
            gv3_diagnostic_ir_parse(s_logbuf, &s_now);
            if (gv3_progress_detect(&s_prev, &s_now) && rc != GV3_DIAG_OK) {
                /* candidate did not change the constraint set: reject it */
                continue;
            }
            if (rc != GV3_DIAG_OK && s_now.errors >= s_prev.errors && s_now.n >= s_prev.n) {
                /* unsuccessful candidate is not retained */
                continue;
            }
            if (rc == GV3_DIAG_OK) {
                int tok = 1;
                if (tests_req) {
                    int tr = gv3_semantic_verify(s_trybuf, dlen(s_trybuf), driver, work, res->clog, sizeof res->clog);
                    tok = tr == GV3_DIAG_OK;
                }
                score_of(&s_now, tok, tests_req, tok, &res->after);
                if (!tok) {
                    dcopy(res->reason, sizeof res->reason, "candidate compiled but failed independent tests; original preserved");
                    dcopy(out, cap, src);
                    res->compiled = 1;
                    res->tests_ok = 0;
                    res->accepted = 0;
                    res->diags = s_now;
                    return GV3_DIAG_TEST_FAIL;
                }
                dcopy(s_srcbuf, sizeof s_srcbuf, s_trybuf);
                dcopy(out, cap, s_trybuf);
                dcopy(res->principle, sizeof res->principle, principle_for(cons));
                gv3_repair_memory_retain(res->principle);
                res->compiled = 1;
                res->tests_ok = 1;
                res->accepted = 1;
                res->diags = s_now;
                dcopy(res->reason, sizeof res->reason, "verified repair accepted after recompile and tests");
                return GV3_DIAG_OK;
            }
            /* Unsuccessful compile: keep searching; do not accept. */
            s_prev = s_now;
            dcopy(s_srcbuf, sizeof s_srcbuf, s_trybuf);
        }
        if (!changed)
            break;
        if (gv3_progress_detect(&s_prev, &s_now) && s_now.errors)
            break;
    }
    dcopy(out, cap, src);
    res->diags = s_now;
    score_of(&s_now, 0, tests_req, 0, &res->after);
    res->accepted = 0;
    res->compiled = 0;
    if (s_now.errors)
        dcopy(res->reason, sizeof res->reason, "no candidate eliminated the compiler constraints; original preserved");
    else
        dcopy(res->reason, sizeof res->reason, "repair search stalled; original preserved");
    return s_now.errors ? GV3_DIAG_UNRESOLVED : GV3_DIAG_STALL;
}
