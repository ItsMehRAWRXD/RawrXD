/* Product quantity/equals conversion for educational unit sentences.
   Digests 'One UNIT equals QTY UNIT', composes chains, fail-closes on
   unknown units, and persists records the product CLI actually reloads. */
#include "gv3_qty.h"

#define QTY_UNIT 24
#define QTY_MAX 64
#define QTY_TOK 32
#define QTY_WORD 40
#define QTY_TEXT (1u << 20)
#define QTY_ANS 192
#define QTY_DEPTH 8

typedef struct {
    char from[QTY_UNIT];
    char to[QTY_UNIT];
    i64 from_qty;
    i64 to_qty;
} QtyRec;

static QtyRec g_rec[QTY_MAX];
static u32 g_nrec;
static u32 g_conflict;
static wchar_t g_mind_qty[MAX_PATH];

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static char lowc(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + 32);
    return c;
}

static int ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (lowc(*a) != lowc(*b)) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

static void scpy(char *d, u32 cap, const char *s) {
    u32 n = 0;
    if (!d || cap == 0) return;
    if (!s) { d[0] = 0; return; }
    while (s[n] && n + 1 < cap) { d[n] = s[n]; n++; }
    d[n] = 0;
}

static void slower(char *d, u32 cap, const char *s) {
    u32 n = 0;
    if (!d || cap == 0) return;
    if (!s) { d[0] = 0; return; }
    while (s[n] && n + 1 < cap) { d[n] = lowc(s[n]); n++; }
    d[n] = 0;
}

static int is_alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static int is_alpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static int parse_i64(const char *s, i64 *out) {
    u64 v = 0;
    int any = 0;
    if (!s || !out || !s[0]) return 0;
    while (*s) {
        if (*s < '0' || *s > '9') return 0;
        if (v > 922337203685477580ull) return 0;
        v = v * 10ull + (u64)(*s - '0');
        any = 1;
        s++;
    }
    if (!any) return 0;
    *out = (i64)v;
    return 1;
}

static int parse_qty(const char *s, i64 *out) {
    static const char *const w[] = {
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
        "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty"
    };
    u32 i;
    if (parse_i64(s, out)) return 1;
    if (!s || !out) return 0;
    for (i = 0; i < 21; i++) if (ieq(s, w[i])) { *out = (i64)i; return 1; }
    return 0;
}

static int tokenize(const char *s, char tok[][QTY_WORD], int max) {
    int n = 0;
    if (!s) return 0;
    while (*s && n < max) {
        u32 k = 0;
        while (*s && !is_alnum(*s)) s++;
        if (!*s) break;
        while (*s && is_alnum(*s) && k + 1 < QTY_WORD) tok[n][k++] = lowc(*s++);
        tok[n][k] = 0;
        while (*s && is_alnum(*s)) s++;
        if (tok[n][0]) n++;
    }
    return n;
}

static i64 gcd_i64(i64 a, i64 b) {
    if (a < 0) a = -a;
    if (b < 0) b = -b;
    while (b) { i64 t = a % b; a = b; b = t; }
    return a ? a : 1;
}

static int mul_ok(i64 a, i64 b, i64 *out) {
    if (!out) return 0;
    if (a < 0 || b < 0) return 0;
    if (a && b > (9223372036854775807ll / a)) return 0;
    *out = a * b;
    return 1;
}

static int reserved_non_unit(const char *s) {
    static const char *const w[] = {
        "equals", "equal", "how", "many", "much", "convert", "conversion",
        "to", "in", "into", "of", "the", "a", "an", "is", "are", "was", "were",
        "what", "does", "do", "did", "from", "via", "and", "or", "not", "no",
        "if", "then", "than", "all", "some", "every", "each", "any", "none",
        "i", "me", "my", "mine", "you", "your", "yours", "he", "him", "his",
        "she", "her", "hers", "it", "its", "we", "us", "our", "ours", "they",
        "them", "their", "theirs", "this", "that", "these", "those", "who",
        "whom", "whose", "which", "where", "when", "why", "there", "here",
        "cost", "costs", "cheapest", "shortest", "path", "route", "left",
        "remain", "remains", "remaining", "now", "after", "before", "total",
        "plus", "minus", "times", "divided", "yes", "answer", "please"
    };
    u32 i;
    if (!s || !s[0]) return 1;
    for (i = 0; i < (u32)(sizeof w / sizeof w[0]); i++) if (ieq(s, w[i])) return 1;
    return 0;
}

static int unit_ok(const char *s) {
    u32 i, n;
    if (!s || !s[0] || !is_alpha(s[0])) return 0;
    n = slen(s);
    if (n >= QTY_UNIT) return 0;
    for (i = 0; i < n; i++) if (!is_alnum(s[i])) return 0;
    {
        i64 dummy = 0;
        if (parse_qty(s, &dummy)) return 0;
    }
    if (reserved_non_unit(s)) return 0;
    return 1;
}

static int unit_known(const char *u) {
    u32 i;
    char n[QTY_UNIT];
    slower(n, QTY_UNIT, u);
    for (i = 0; i < g_nrec; i++) {
        if (ieq(g_rec[i].from, n) || ieq(g_rec[i].to, n)) return 1;
    }
    return 0;
}

static int add_rec(const char *from, i64 from_qty, const char *to, i64 to_qty) {
    u32 i;
    char f[QTY_UNIT], t[QTY_UNIT];
    i64 g;
    if (from_qty <= 0 || to_qty <= 0) return 0;
    slower(f, QTY_UNIT, from);
    slower(t, QTY_UNIT, to);
    if (!unit_ok(f) || !unit_ok(t) || ieq(f, t)) return 0;
    g = gcd_i64(from_qty, to_qty);
    if (g > 1) { from_qty /= g; to_qty /= g; }
    for (i = 0; i < g_nrec; i++) {
        if (ieq(g_rec[i].from, f) && ieq(g_rec[i].to, t) &&
            g_rec[i].from_qty == from_qty && g_rec[i].to_qty == to_qty)
            return 1;
        if (ieq(g_rec[i].from, f) && ieq(g_rec[i].to, t) &&
            (g_rec[i].from_qty != from_qty || g_rec[i].to_qty != to_qty))
            g_conflict = 1;
        if (ieq(g_rec[i].from, t) && ieq(g_rec[i].to, f) &&
            (g_rec[i].from_qty != to_qty || g_rec[i].to_qty != from_qty))
            g_conflict = 1;
    }
    if (g_nrec >= QTY_MAX) return 0;
    scpy(g_rec[g_nrec].from, QTY_UNIT, f);
    scpy(g_rec[g_nrec].to, QTY_UNIT, t);
    g_rec[g_nrec].from_qty = from_qty;
    g_rec[g_nrec].to_qty = to_qty;
    g_nrec++;
    return 1;
}

int gv3_qty_learn_sentence(const char *sent) {
    char tok[QTY_TOK][QTY_WORD];
    int n, i, eq = -1;
    i64 lq = 1, rq = 1;
    const char *lu = 0, *ru = 0;
    n = tokenize(sent, tok, QTY_TOK);
    if (n < 3) return 0;
    for (i = 0; i < n; i++) if (ieq(tok[i], "equals") || ieq(tok[i], "equal")) { eq = i; break; }
    if (eq < 1 || eq + 1 >= n) return 0;
    if (ieq(tok[eq + 1], "how") || ieq(tok[0], "how") || ieq(tok[0], "convert") ||
        ieq(tok[0], "what") || ieq(tok[n - 1], "how"))
        return 0;
    i = eq - 1;
    if (!unit_ok(tok[i])) return 0;
    lu = tok[i];
    if (i > 0 && parse_qty(tok[i - 1], &lq)) {}
    else lq = 1;
    i = eq + 1;
    if (parse_qty(tok[i], &rq)) {
        if (i + 1 >= n || !unit_ok(tok[i + 1])) return 0;
        ru = tok[i + 1];
    } else if (unit_ok(tok[i])) {
        rq = 1;
        ru = tok[i];
    } else return 0;
    return add_rec(lu, lq, ru, rq);
}

u32 gv3_qty_learn_text(const char *text) {
    const char *p = text;
    u32 wrote = 0;
    if (!text) return 0;
    while (*p) {
        char sent[512];
        u32 n = 0;
        while (*p && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) p++;
        if (!*p) break;
        while (*p && *p != '.' && *p != '\n' && *p != '?' && *p != '!' && n + 1 < sizeof sent)
            sent[n++] = *p++;
        sent[n] = 0;
        if (*p) p++;
        if (gv3_qty_learn_sentence(sent)) wrote++;
    }
    return wrote;
}

static int convert_amount(i64 qty, const char *from, const char *to, i64 *out) {
    char src[QTY_UNIT], dst[QTY_UNIT];
    char q[QTY_MAX][QTY_UNIT];
    i64 amt[QTY_MAX];
    u32 n = 0, i, head = 0;
    slower(src, QTY_UNIT, from);
    slower(dst, QTY_UNIT, to);
    if (qty < 0 || !out) return 0;
    if (ieq(src, dst)) { *out = qty; return 1; }
    scpy(q[0], QTY_UNIT, src);
    amt[0] = qty;
    n = 1;
    while (head < n) {
        u32 r;
        for (r = 0; r < g_nrec; r++) {
            i64 next = 0;
            const char *nu = 0;
            if (ieq(g_rec[r].from, q[head])) {
                if (g_rec[r].from_qty <= 0) continue;
                if (amt[head] % g_rec[r].from_qty) continue;
                if (!mul_ok(amt[head] / g_rec[r].from_qty, g_rec[r].to_qty, &next)) return 0;
                nu = g_rec[r].to;
            } else if (ieq(g_rec[r].to, q[head])) {
                if (g_rec[r].to_qty <= 0) continue;
                if (amt[head] % g_rec[r].to_qty) continue;
                if (!mul_ok(amt[head] / g_rec[r].to_qty, g_rec[r].from_qty, &next)) return 0;
                nu = g_rec[r].from;
            } else continue;
            if (ieq(nu, dst)) { *out = next; return 1; }
            for (i = 0; i < n; i++) if (ieq(q[i], nu)) break;
            if (i < n) continue;
            if (n >= QTY_MAX) return 0;
            scpy(q[n], QTY_UNIT, nu);
            amt[n] = next;
            n++;
        }
        head++;
    }
    return 0;
}

static void title_unit(const char *in, char *out, u32 cap) {
    u32 i = 0;
    if (!out || cap < 2) return;
    if (!in || !in[0]) { out[0] = 0; return; }
    out[i++] = (in[0] >= 'a' && in[0] <= 'z') ? (char)(in[0] - 32) : in[0];
    while (in[i] && i + 1 < cap) { out[i] = lowc(in[i]); i++; }
    out[i] = 0;
}

static void i64_dec(i64 v, char *out, u32 cap) {
    char t[24];
    int i = 24;
    u32 n = 0;
    u64 x;
    if (!out || cap < 2) return;
    if (v < 0) { out[0] = 0; return; }
    x = (u64)v;
    if (!x) { out[0] = '0'; out[1] = 0; return; }
    while (x && i) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    while (i < 24 && n + 1 < cap) out[n++] = t[i++];
    out[n] = 0;
}

static void append(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}

static int conversion_link(const char *s) {
    return ieq(s, "equal") || ieq(s, "equals") || ieq(s, "in") ||
           ieq(s, "to") || ieq(s, "into") || ieq(s, "is");
}

/* Claim only conversion-shaped questions. Ordinary how-many, logic,
   planning, arithmetic, and pronoun queries must return 0. */
static int query_too_broad(const char *q) {
    u32 n = 0;
    int tokens = 0;
    if (!q || !q[0]) return 1;
    while (q[n]) {
        if (q[n] == '\n' || q[n] == '\r') return 1;
        n++;
        if (n > 240) return 1;
    }
    n = 0;
    while (q[n]) {
        while (q[n] && !is_alnum(q[n])) n++;
        if (!q[n]) break;
        tokens++;
        if (tokens > 16) return 1;
        while (q[n] && is_alnum(q[n])) n++;
    }
    return 0;
}

static int looks_conversion(char tok[][QTY_WORD], int n) {
    int i, units = 0, nums = 0, eq = 0, how = 0, many = 0, conv = 0, inn = 0, link = 0;
    i64 tmp;
    for (i = 0; i < n; i++) {
        if (ieq(tok[i], "equals") || ieq(tok[i], "equal")) eq = 1;
        if (ieq(tok[i], "how")) how = 1;
        if (ieq(tok[i], "many")) many = 1;
        if (ieq(tok[i], "convert") || ieq(tok[i], "conversion")) conv = 1;
        if (ieq(tok[i], "in") || ieq(tok[i], "to") || ieq(tok[i], "into")) inn = 1;
        if (conversion_link(tok[i])) link = 1;
        if (parse_qty(tok[i], &tmp)) nums++;
        else if (unit_ok(tok[i])) units++;
    }
    if (n > 16) return 0;
    if (conv && units >= 2) return 1;
    if (how && many && units >= 2 && link && nums >= 1) return 1;
    if (eq && how && many && units >= 2) return 1;
    if (inn && units >= 2 && nums >= 1 && n <= 12) return 1;
    return 0;
}

static int parse_query(char tok[][QTY_WORD], int n, i64 *qty, char *from, char *to) {
    int i, eq = -1;
    i64 qv = 1;
    *qty = 1;
    from[0] = 0;
    to[0] = 0;
    for (i = 0; i < n; i++) if (ieq(tok[i], "equals") || ieq(tok[i], "equal")) { eq = i; break; }

    /* Convert Q FROM to TO */
    if (n >= 4 && ieq(tok[0], "convert")) {
        i = 1;
        if (parse_qty(tok[i], &qv)) i++;
        if (i < n && unit_ok(tok[i])) { scpy(from, QTY_UNIT, tok[i]); i++; }
        if (i < n && (ieq(tok[i], "to") || ieq(tok[i], "into") || ieq(tok[i], "in"))) i++;
        if (i < n && unit_ok(tok[i])) scpy(to, QTY_UNIT, tok[i]);
        *qty = qv;
        return from[0] && to[0];
    }

    /* How many TO equal/equals Q FROM */
    if (n >= 5 && ieq(tok[0], "how") && ieq(tok[1], "many") && unit_ok(tok[2])) {
        scpy(to, QTY_UNIT, tok[2]);
        i = 3;
        if (i < n && conversion_link(tok[i])) i++;
        else return 0;
        if (i < n && parse_qty(tok[i], &qv)) i++;
        if (i < n && unit_ok(tok[i])) scpy(from, QTY_UNIT, tok[i]);
        *qty = qv;
        return from[0] && to[0];
    }

    /* Q FROM equals how many TO  /  One FROM equals how many TO */
    if (eq > 0) {
        i = eq - 1;
        if (i >= 0 && unit_ok(tok[i])) {
            scpy(from, QTY_UNIT, tok[i]);
            if (i > 0 && parse_qty(tok[i - 1], &qv)) *qty = qv;
        }
        i = eq + 1;
        if (i < n && ieq(tok[i], "how")) {
            i++;
            if (i < n && ieq(tok[i], "many")) i++;
            if (i < n && unit_ok(tok[i])) scpy(to, QTY_UNIT, tok[i]);
            return from[0] && to[0];
        }
    }

    /* Q FROM in TO */
    for (i = 0; i + 2 < n; i++) {
        if (unit_ok(tok[i]) && (ieq(tok[i + 1], "in") || ieq(tok[i + 1], "to")) && unit_ok(tok[i + 2])) {
            scpy(from, QTY_UNIT, tok[i]);
            scpy(to, QTY_UNIT, tok[i + 2]);
            if (i > 0 && parse_qty(tok[i - 1], &qv)) *qty = qv;
            else *qty = 1;
            return 1;
        }
        if (parse_qty(tok[i], &qv) && unit_ok(tok[i + 1]) &&
            (ieq(tok[i + 2], "in") || ieq(tok[i + 2], "to")) && i + 3 < n && unit_ok(tok[i + 3])) {
            *qty = qv;
            scpy(from, QTY_UNIT, tok[i + 1]);
            scpy(to, QTY_UNIT, tok[i + 3]);
            return 1;
        }
    }
    return 0;
}

/* 0 = not a conversion query, 1 = answered, -1 = fail closed */
int gv3_qty_query(const char *q, char *out, u32 cap) {
    char tok[QTY_TOK][QTY_WORD];
    char from[QTY_UNIT], to[QTY_UNIT], fu[QTY_UNIT], tu[QTY_UNIT], qs[24], rs[24];
    i64 qty = 1, result = 0;
    u32 n = 0;
    int k;
    if (!out || cap < 8) return -1;
    out[0] = 0;
    if (query_too_broad(q)) return 0;
    k = tokenize(q, tok, QTY_TOK);
    if (k >= QTY_TOK) return 0;
    if (!looks_conversion(tok, k)) return 0;
    if (!parse_query(tok, k, &qty, from, to)) return 0;
    if (g_conflict) {
        scpy(out, cap, "FAIL_CLOSED conflicting conversion records.");
        return -1;
    }
    if (!unit_known(from)) {
        n = 0;
        append(out, cap, &n, "FAIL_CLOSED unknown unit ");
        title_unit(from, fu, QTY_UNIT);
        append(out, cap, &n, fu);
        append(out, cap, &n, ".");
        return -1;
    }
    if (!unit_known(to)) {
        n = 0;
        append(out, cap, &n, "FAIL_CLOSED unknown unit ");
        title_unit(to, tu, QTY_UNIT);
        append(out, cap, &n, tu);
        append(out, cap, &n, ".");
        return -1;
    }
    if (!convert_amount(qty, from, to, &result)) {
        n = 0;
        append(out, cap, &n, "FAIL_CLOSED no conversion path from ");
        title_unit(from, fu, QTY_UNIT);
        title_unit(to, tu, QTY_UNIT);
        append(out, cap, &n, fu);
        append(out, cap, &n, " to ");
        append(out, cap, &n, tu);
        append(out, cap, &n, ".");
        return -1;
    }
    title_unit(from, fu, QTY_UNIT);
    title_unit(to, tu, QTY_UNIT);
    i64_dec(qty, qs, sizeof qs);
    i64_dec(result, rs, sizeof rs);
    n = 0;
    append(out, cap, &n, qs);
    append(out, cap, &n, " ");
    append(out, cap, &n, fu);
    append(out, cap, &n, " equals ");
    append(out, cap, &n, rs);
    append(out, cap, &n, " ");
    append(out, cap, &n, tu);
    append(out, cap, &n, ".");
    return 1;
}

static void qty_path_from_ramf(const wchar_t *ramf, wchar_t *out) {
    u32 n = 0;
    out[0] = 0;
    if (!ramf) return;
    while (ramf[n] && n + 5 < MAX_PATH) { out[n] = ramf[n]; n++; }
    if (n + 4 < MAX_PATH) {
        out[n++] = L'.'; out[n++] = L'q'; out[n++] = L't'; out[n++] = L'y';
    }
    out[n] = 0;
}

static void mind_qty_path(const wchar_t *root, wchar_t *out) {
    u32 n = 0;
    const wchar_t *leaf = L"qty.fact";
    out[0] = 0;
    if (!root) return;
    while (root[n] && n + 1 < MAX_PATH) { out[n] = root[n]; n++; }
    if (n && out[n - 1] != L'\\' && out[n - 1] != L'/' && n + 1 < MAX_PATH) out[n++] = L'\\';
    while (*leaf && n + 1 < MAX_PATH) out[n++] = *leaf++;
    out[n] = 0;
}

static int save_path(const wchar_t *path) {
    char buf[4096];
    u32 n = 0, i;
    const char *hdr = "GV3QTY 1\n";
    if (!path || !path[0]) return 0;
    while (hdr[n]) { buf[n] = hdr[n]; n++; }
    for (i = 0; i < g_nrec; i++) {
        char line[128], qs[24], rs[24];
        u32 k = 0, t;
        const char *p;
        i64_dec(g_rec[i].from_qty, qs, sizeof qs);
        i64_dec(g_rec[i].to_qty, rs, sizeof rs);
        p = "conv ";
        while (*p && k + 1 < sizeof line) line[k++] = *p++;
        p = g_rec[i].from; while (*p && k + 1 < sizeof line) line[k++] = *p++;
        if (k + 1 < sizeof line) line[k++] = ' ';
        p = qs; while (*p && k + 1 < sizeof line) line[k++] = *p++;
        if (k + 1 < sizeof line) line[k++] = ' ';
        p = g_rec[i].to; while (*p && k + 1 < sizeof line) line[k++] = *p++;
        if (k + 1 < sizeof line) line[k++] = ' ';
        p = rs; while (*p && k + 1 < sizeof line) line[k++] = *p++;
        if (k + 1 < sizeof line) line[k++] = '\n';
        line[k] = 0;
        for (t = 0; line[t] && n + 1 < sizeof buf; t++) buf[n++] = line[t];
    }
    return gv_write(path, buf, n);
}

static int load_path(const wchar_t *path, int replace) {
    u32 len = 0;
    char *b;
    char *cur;
    if (!path || !path[0]) return 0;
    b = gv_read(path, 1u << 20, &len);
    if (!b) return 0;
    b[len] = 0;
    if (replace) { g_nrec = 0; g_conflict = 0; }
    cur = b;
    while (cur && *cur) {
        char *line = gv_line(&cur);
        char copy[128], *t[8];
        int k;
        i64 fq, tq;
        if (!line) break;
        scpy(copy, sizeof copy, line);
        k = gv_split(copy, t, 8, "");
        if (k >= 5 && ieq(t[0], "conv") && parse_i64(t[2], &fq) && parse_i64(t[4], &tq))
            add_rec(t[1], fq, t[3], tq);
    }
    gv_free(b);
    return 1;
}

int gv3_qty_bind_mind(const wchar_t *root) {
    mind_qty_path(root, g_mind_qty);
    return gv3_qty_load_mind();
}

int gv3_qty_save_mind(void) {
    if (!g_mind_qty[0]) return 1;
    return save_path(g_mind_qty);
}

int gv3_qty_load_mind(void) {
    DWORD a;
    if (!g_mind_qty[0]) return 1;
    a = GetFileAttributesW(g_mind_qty);
    if (a == INVALID_FILE_ATTRIBUTES) return 1;
    return load_path(g_mind_qty, 0);
}

static int learn_file(const wchar_t *path) {
    u32 n = 0;
    char *b = gv_read(path, QTY_TEXT, &n);
    if (!b) return 0;
    b[n] = 0;
    gv3_qty_learn_text(b);
    gv_free(b);
    return 1;
}

static int ends_txt(const wchar_t *name) {
    u32 n = 0;
    wchar_t a, b, c, d;
    if (!name) return 0;
    while (name[n]) n++;
    if (n < 4) return 0;
    a = name[n - 4]; b = name[n - 3]; c = name[n - 2]; d = name[n - 1];
    if (a == L'.' && (b == L't' || b == L'T') && (c == L'x' || c == L'X') && (d == L't' || d == L'T')) return 1;
    if (n >= 3) {
        a = name[n - 3]; b = name[n - 2]; c = name[n - 1];
        if (a == L'.' && (b == L'm' || b == L'M') && (c == L'd' || c == L'D')) return 1;
    }
    return 0;
}

static int learn_dir(const wchar_t *dir, u32 depth) {
    WIN32_FIND_DATAW fd;
    HANDLE h;
    wchar_t pat[MAX_PATH], child[MAX_PATH];
    u32 n = 0, i;
    if (!dir || depth > QTY_DEPTH) return 1;
    while (dir[n] && n + 3 < MAX_PATH) { pat[n] = dir[n]; n++; }
    if (n && pat[n - 1] != L'\\' && pat[n - 1] != L'/') pat[n++] = L'\\';
    pat[n++] = L'*';
    pat[n] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2])))
            continue;
        n = 0;
        while (dir[n] && n + 1 < MAX_PATH) { child[n] = dir[n]; n++; }
        if (n && child[n - 1] != L'\\' && child[n - 1] != L'/' && n + 1 < MAX_PATH) child[n++] = L'\\';
        i = 0;
        while (fd.cFileName[i] && n + 1 < MAX_PATH) child[n++] = fd.cFileName[i++];
        child[n] = 0;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) learn_dir(child, depth + 1);
        else if (ends_txt(fd.cFileName)) learn_file(child);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 1;
}

int Gv3_QtyLearnW(const wchar_t *path) {
    if (!path) return 1;
    return learn_file(path) ? 0 : 1;
}

int Gv3_QtyLearnSourceW(const wchar_t *path) {
    DWORD a;
    if (!path) return 1;
    a = GetFileAttributesW(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 1;
    if (a & FILE_ATTRIBUTE_DIRECTORY) return learn_dir(path, 0) ? 0 : 1;
    return learn_file(path) ? 0 : 1;
}

int Gv3_QtySaveW(const wchar_t *ramf) {
    wchar_t path[MAX_PATH];
    if (!ramf) return 1;
    qty_path_from_ramf(ramf, path);
    if (g_mind_qty[0]) save_path(g_mind_qty);
    return save_path(path) ? 0 : 1;
}

int Gv3_QtyLoadW(const wchar_t *ramf) {
    wchar_t path[MAX_PATH];
    DWORD a;
    if (!ramf) return 0;
    qty_path_from_ramf(ramf, path);
    a = GetFileAttributesW(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 0;
    return load_path(path, 1) ? 0 : 1;
}

int Gv3_QtyAskW(const wchar_t *query) {
    char *q, ans[QTY_ANS];
    int r;
    if (!query) return 0;
    q = gv_utf8(query);
    if (!q) return 0;
    r = gv3_qty_query(q, ans, sizeof ans);
    gv_free(q);
    if (r == 0) return 0;
    gv_puts(ans);
    gv_puts("\r\n");
    gv_flush();
    return r > 0 ? 1 : 2;
}
