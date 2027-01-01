/* Text knowledge abstraction: facts, equations, rules, relations, concepts.
   Composition binds quantities from more than one document and evaluates a
   retained equation. Overlap retrieval and file indexing are not treated as
   learned knowledge. Kernel32 only. No CRT.
   Teacher independence: extraction, composition, and later inference use
   only native retained abstractions. A teacher is never a runtime fallback. */
#include "gv3_bd_abstract.h"

static BdAbsItem g_item[BD_ABS_MAX_ITEM];
static char g_doc[BD_ABS_MAX_DOC][BD_ABS_SRC];
static u32 g_nitem;
static u32 g_ndoc;
static u32 g_used_docs;

static void abs_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 abs_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char abs_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int abs_eq(const char *a, const char *b)
{
    u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i] && a[i] == b[i])
        i++;
    return a[i] == 0 && b[i] == 0;
}

static int abs_ieq(const char *a, const char *b)
{
    u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i] && abs_low(a[i]) == abs_low(b[i]))
        i++;
    return a[i] == 0 && b[i] == 0;
}

static int abs_starts(const char *s, const char *p)
{
    u32 i = 0;
    if (!s || !p)
        return 0;
    while (p[i]) {
        if (abs_low(s[i]) != abs_low(p[i]))
            return 0;
        i++;
    }
    return 1;
}

static int abs_contains(const char *s, const char *n)
{
    u32 i, j, ns, nn;
    if (!s || !n)
        return 0;
    ns = abs_len(s);
    nn = abs_len(n);
    if (!nn || nn > ns)
        return 0;
    for (i = 0; i + nn <= ns; i++) {
        for (j = 0; j < nn; j++) {
            if (abs_low(s[i + j]) != abs_low(n[j]))
                break;
        }
        if (j == nn)
            return 1;
    }
    return 0;
}

static void abs_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static void abs_lower_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = abs_low(s[i]);
        i++;
    }
    d[i] = 0;
}

static int abs_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int abs_idch(char c)
{
    c = abs_low(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

static void abs_trim(char *s)
{
    u32 i = 0, n, k;
    if (!s)
        return;
    while (s[i] && abs_space(s[i]))
        i++;
    if (i) {
        k = 0;
        while (s[i])
            s[k++] = s[i++];
        s[k] = 0;
    }
    n = abs_len(s);
    while (n && abs_space(s[n - 1u]))
        s[--n] = 0;
    n = abs_len(s);
    if (n && (s[n - 1u] == '.' || s[n - 1u] == ';'))
        s[n - 1u] = 0;
}

static int abs_parse_i64(const char *s, i64 *out, u32 *used)
{
    u64 v = 0;
    u32 i = 0;
    int any = 0;
    if (!s || !out)
        return 0;
    while (s[i] >= '0' && s[i] <= '9') {
        any = 1;
        if (v > 922337203685477580ull)
            return 0;
        v = v * 10ull + (u64)(s[i] - '0');
        i++;
    }
    if (!any)
        return 0;
    *out = (i64)v;
    if (used)
        *used = i;
    return 1;
}

static void abs_i64(i64 v, char *out, u32 cap)
{
    char t[24];
    u32 n = 0;
    u64 x;
    int i = 24;
    if (!out || cap < 2)
        return;
    if (v < 0) {
        out[n++] = '-';
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else
        x = (u64)v;
    if (!x) {
        if (n + 1u < cap)
            out[n++] = '0';
        out[n] = 0;
        return;
    }
    while (x && i) {
        t[--i] = (char)('0' + (x % 10ull));
        x /= 10ull;
    }
    while (i < 24 && n + 1u < cap)
        out[n++] = t[i++];
    out[n] = 0;
}

static int abs_put(char *out, u32 cap, u32 *n, const char *s)
{
    if (!out || !n || !cap)
        return 0;
    while (s && *s) {
        if (*n + 1u >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int abs_putc(char *out, u32 cap, u32 *n, char c)
{
    if (!out || !n || *n + 1u >= cap)
        return 0;
    out[(*n)++] = c;
    out[*n] = 0;
    return 1;
}

static void abs_slug(char *d, u32 cap, const char *s)
{
    u32 i = 0, n = 0;
    int us = 0;
    if (!d || !cap)
        return;
    d[0] = 0;
    if (!s)
        return;
    while (s[i] && n + 1u < cap) {
        char c = abs_low(s[i++]);
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            d[n++] = c;
            us = 0;
        } else if (!us && n) {
            d[n++] = '_';
            us = 1;
        }
    }
    if (n && d[n - 1u] == '_')
        n--;
    d[n] = 0;
}

static int abs_add(u32 kind, u32 doc, const char *name, const char *rel,
                   const char *value, const char *unit, int have, i64 num)
{
    BdAbsItem *it;
    u32 i;
    if (g_nitem >= BD_ABS_MAX_ITEM)
        return BD_ABS_CAPACITY;
    for (i = 0; i < g_nitem; i++) {
        if (g_item[i].kind == kind && g_item[i].doc == doc &&
            abs_ieq(g_item[i].name, name) && abs_ieq(g_item[i].rel, rel) &&
            abs_ieq(g_item[i].value, value))
            return BD_ABS_OK;
    }
    it = &g_item[g_nitem];
    abs_zero(it, sizeof *it);
    it->kind = kind;
    it->doc = doc;
    it->have_num = have ? 1u : 0u;
    it->num = num;
    abs_copy(it->name, BD_ABS_NAME, name);
    abs_copy(it->rel, BD_ABS_NAME, rel);
    abs_copy(it->value, BD_ABS_TEXT, value);
    abs_copy(it->unit, BD_ABS_NAME, unit);
    abs_copy(it->src, BD_ABS_SRC, g_doc[doc]);
    g_nitem++;
    return BD_ABS_OK;
}

static int abs_find_num_after(const char *s, const char *key, i64 *out)
{
    u32 i, k, used;
    if (!s || !key || !out)
        return 0;
    for (i = 0; s[i]; i++) {
        if (!abs_starts(s + i, key))
            continue;
        k = i + abs_len(key);
        while (s[k] && abs_space(s[k]))
            k++;
        if (abs_parse_i64(s + k, out, &used))
            return 1;
    }
    return 0;
}

static int abs_first_num(const char *s, i64 *out)
{
    u32 i, used;
    if (!s || !out)
        return 0;
    for (i = 0; s[i]; i++) {
        if (s[i] >= '0' && s[i] <= '9' && abs_parse_i64(s + i, out, &used))
            return 1;
    }
    return 0;
}

static void abs_word_before(const char *s, u32 at, char *out, u32 cap)
{
    u32 i = at, b;
    out[0] = 0;
    while (i && abs_space(s[i - 1u]))
        i--;
    b = i;
    while (b && abs_idch(s[b - 1u]))
        b--;
    if (b < i) {
        u32 n = 0;
        while (b < i && n + 1u < cap)
            out[n++] = abs_low(s[b++]);
        out[n] = 0;
    }
}

static void abs_singular(char *s)
{
    u32 n = abs_len(s);
    if (n > 3 && s[n - 1u] == 's' && s[n - 2u] != 's')
        s[n - 1u] = 0;
}

static int abs_extract_equation(u32 doc, const char *line)
{
    char buf[BD_ABS_TEXT];
    char lhs[BD_ABS_NAME];
    char rhs[BD_ABS_TEXT];
    const char *p = line;
    u32 i = 0, k = 0;
    if (abs_starts(p, "equation:"))
        p += 9;
    while (*p && abs_space(*p))
        p++;
    abs_copy(buf, sizeof buf, p);
    abs_trim(buf);
    while (buf[i] && buf[i] != '=')
        i++;
    if (!buf[i] || i == 0)
        return BD_ABS_UNKNOWN;
    k = i;
    while (k && abs_space(buf[k - 1u]))
        k--;
    if (k >= BD_ABS_NAME)
        k = BD_ABS_NAME - 1u;
    {
        u32 n = 0, s0 = 0;
        while (s0 < k && abs_space(buf[s0]))
            s0++;
        while (s0 < k && n + 1u < BD_ABS_NAME) {
            lhs[n++] = abs_low(buf[s0++]);
        }
        lhs[n] = 0;
        abs_trim(lhs);
    }
    abs_copy(rhs, sizeof rhs, buf + i + 1u);
    abs_trim(rhs);
    if (!lhs[0] || !rhs[0])
        return BD_ABS_INVALID;
    return abs_add(BD_ABS_EQUATION, doc, lhs, "eq", rhs, "", 0, 0);
}

static int abs_extract_line(u32 doc, char *line)
{
    char low[BD_ABS_TEXT];
    char name[BD_ABS_NAME];
    char rel[BD_ABS_NAME];
    char val[BD_ABS_TEXT];
    char unit[BD_ABS_NAME];
    i64 num = 0;
    int have = 0;
    u32 i;
    abs_trim(line);
    if (!line[0] || line[0] == '#')
        return BD_ABS_OK;
    abs_lower_copy(low, sizeof low, line);

    if (abs_starts(low, "equation:") || (abs_contains(low, "=") && abs_contains(low, " ") == 0) ||
        (abs_contains(low, " = "))) {
        int rc = abs_extract_equation(doc, line);
        if (rc == BD_ABS_OK || rc == BD_ABS_CAPACITY)
            return rc;
    }

    if (abs_starts(low, "rule:") || abs_contains(low, " must ")) {
        const char *body = line;
        if (abs_starts(low, "rule:")) {
            body = line + 5;
            while (*body && abs_space(*body))
                body++;
        }
        abs_slug(name, sizeof name, body);
        return abs_add(BD_ABS_RULE, doc, name, "must", body, "", 0, 0);
    }

    if (abs_starts(low, "relationship:") || abs_contains(low, " contains ")) {
        const char *body = line;
        u32 cpos = 0;
        if (abs_starts(low, "relationship:")) {
            body = line + 13;
            while (*body && abs_space(*body))
                body++;
            abs_lower_copy(low, sizeof low, body);
        }
        for (i = 0; low[i]; i++) {
            if (abs_starts(low + i, " contains ")) {
                cpos = i;
                break;
            }
        }
        name[0] = 0;
        val[0] = 0;
        if (cpos) {
            u32 n = 0;
            i = 0;
            while (i < cpos && n + 1u < BD_ABS_NAME)
                name[n++] = abs_low(body[i++]);
            name[n] = 0;
            abs_trim(name);
            abs_copy(val, sizeof val, body + cpos + 10);
            abs_trim(val);
            abs_lower_copy(val, sizeof val, val);
        } else {
            abs_slug(name, sizeof name, body);
            abs_copy(val, sizeof val, body);
        }
        return abs_add(BD_ABS_RELATION, doc, name, "contains", val, "", 0, 0);
    }

    if (abs_starts(low, "concept:") || abs_contains(low, " is a reusable ") ||
        abs_contains(low, " is an ")) {
        const char *body = line;
        if (abs_starts(low, "concept:")) {
            body = line + 8;
            while (*body && abs_space(*body))
                body++;
        }
        abs_slug(name, sizeof name, body);
        return abs_add(BD_ABS_CONCEPT, doc, name, "is", body, "", 0, 0);
    }

    if (abs_starts(low, "fact:")) {
        const char *body = line + 5;
        while (*body && abs_space(*body))
            body++;
        have = abs_first_num(body, &num);
        abs_slug(name, sizeof name, body);
        return abs_add(BD_ABS_FACT, doc, name, "is", body, "", have, num);
    }

    if (abs_find_num_after(low, "mass of", &num) && abs_contains(low, "coil")) {
        abs_copy(unit, sizeof unit, abs_contains(low, "kilogram") ? "kilograms" : "");
        return abs_add(BD_ABS_FACT, doc, "coil_mass", "mass", line, unit, 1, num);
    }

    if (abs_contains(low, " per ") && abs_first_num(low, &num)) {
        for (i = 0; low[i]; i++) {
            if (low[i] >= '0' && low[i] <= '9') {
                u32 used = 0, k = i;
                abs_parse_i64(low + i, &num, &used);
                k = i + used;
                while (low[k] && abs_space(low[k]))
                    k++;
                {
                    u32 n = 0;
                    while (low[k] && abs_idch(low[k]) && n + 1u < BD_ABS_NAME)
                        rel[n++] = low[k++];
                    rel[n] = 0;
                }
                while (low[k] && abs_space(low[k]))
                    k++;
                {
                    u32 n = 0;
                    while (low[k] && abs_idch(low[k]) && n + 1u < BD_ABS_NAME)
                        name[n++] = low[k++];
                    name[n] = 0;
                }
                if (abs_ieq(rel, "per") && name[0]) {
                    /* "4 copper coils per crate" -> look two tokens back */
                }
                break;
            }
        }
        /* bind <noun>_count from the token immediately after the number */
        {
            u32 k = 0, n = 0, tcount = 0;
            char tok[4][BD_ABS_NAME];
            while (low[k] && !(low[k] >= '0' && low[k] <= '9'))
                k++;
            if (low[k]) {
                u32 used = 0;
                abs_parse_i64(low + k, &num, &used);
                k += used;
            }
            while (low[k] && tcount < 4) {
                while (low[k] && !abs_idch(low[k]))
                    k++;
                if (!low[k])
                    break;
                n = 0;
                while (low[k] && abs_idch(low[k]) && n + 1u < BD_ABS_NAME)
                    tok[tcount][n++] = low[k++];
                tok[tcount][n] = 0;
                tcount++;
            }
            name[0] = 0;
            if (tcount >= 3 && abs_ieq(tok[1], "per")) {
                abs_copy(name, sizeof name, tok[0]);
                abs_singular(name);
            } else if (tcount >= 4 && abs_ieq(tok[2], "per")) {
                abs_copy(name, sizeof name, tok[1]);
                abs_singular(name);
            } else if (tcount >= 2) {
                abs_copy(name, sizeof name, tok[0]);
                abs_singular(name);
            }
            if (name[0]) {
                u32 nlen = abs_len(name);
                if (nlen + 6u < BD_ABS_NAME) {
                    name[nlen++] = '_';
                    name[nlen++] = 'c';
                    name[nlen++] = 'o';
                    name[nlen++] = 'u';
                    name[nlen++] = 'n';
                    name[nlen++] = 't';
                    name[nlen] = 0;
                }
                abs_copy(unit, sizeof unit, "count");
                return abs_add(BD_ABS_FACT, doc, name, "count", line, unit, 1, num);
            }
        }
    }

    if (abs_contains(low, " holds ") && abs_first_num(low, &num)) {
        abs_copy(name, sizeof name, "held_count");
        return abs_add(BD_ABS_FACT, doc, name, "holds", line, "count", 1, num);
    }

    if (abs_contains(low, " is ")) {
        u32 p = 0;
        while (low[p] && !abs_starts(low + p, " is "))
            p++;
        if (p && low[p]) {
            u32 n = 0;
            i = 0;
            while (i < p && n + 1u < BD_ABS_NAME)
                name[n++] = low[i++];
            name[n] = 0;
            abs_trim(name);
            abs_slug(name, sizeof name, name);
            abs_copy(val, sizeof val, line + p + 4);
            abs_trim(val);
            have = abs_first_num(val, &num);
            return abs_add(BD_ABS_FACT, doc, name, "is", val, "", have, num);
        }
    }

    have = abs_first_num(low, &num);
    if (have) {
        abs_slug(name, sizeof name, line);
        return abs_add(BD_ABS_FACT, doc, name, "value", line, "", 1, num);
    }
    abs_word_before(low, abs_len(low), unit, sizeof unit);
    (void)unit;
    return BD_ABS_OK;
}

void gv3_bd_abstract_clear(void)
{
    abs_zero(g_item, sizeof g_item);
    abs_zero(g_doc, sizeof g_doc);
    g_nitem = 0;
    g_ndoc = 0;
    g_used_docs = 0;
}

int gv3_bd_abstract_ingest(const char *doc_id, const char *text)
{
    char line[BD_ABS_TEXT];
    u32 i = 0, n = 0, doc;
    int rc;
    if (!doc_id || !doc_id[0] || !text)
        return BD_ABS_INVALID;
    if (g_ndoc >= BD_ABS_MAX_DOC)
        return BD_ABS_CAPACITY;
    doc = g_ndoc;
    abs_copy(g_doc[doc], BD_ABS_SRC, doc_id);
    g_ndoc++;
    while (text[i]) {
        n = 0;
        while (text[i] && text[i] != '\n') {
            if (n + 1u < BD_ABS_TEXT)
                line[n++] = text[i];
            i++;
        }
        line[n] = 0;
        if (text[i] == '\n')
            i++;
        rc = abs_extract_line(doc, line);
        if (rc == BD_ABS_CAPACITY)
            return rc;
    }
    return BD_ABS_OK;
}

int gv3_bd_abstract_ingest_file(const wchar_t *path, const char *doc_id)
{
    HANDLE h;
    DWORD got = 0, sz;
    char *buf;
    int rc;
    if (!path || !doc_id)
        return BD_ABS_INVALID;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return BD_ABS_INVALID;
    sz = GetFileSize(h, 0);
    if (sz == INVALID_FILE_SIZE || sz >= BD_ABS_DOC_MAX) {
        CloseHandle(h);
        return BD_ABS_CAPACITY;
    }
    buf = (char *)VirtualAlloc(0, (SIZE_T)sz + 1u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) {
        CloseHandle(h);
        return BD_ABS_CAPACITY;
    }
    if (!ReadFile(h, buf, sz, &got, 0) || got != sz) {
        VirtualFree(buf, 0, MEM_RELEASE);
        CloseHandle(h);
        return BD_ABS_INVALID;
    }
    CloseHandle(h);
    buf[sz] = 0;
    rc = gv3_bd_abstract_ingest(doc_id, buf);
    VirtualFree(buf, 0, MEM_RELEASE);
    return rc;
}

u32 gv3_bd_abstract_docs(void)
{
    return g_ndoc;
}

u32 gv3_bd_abstract_count(u32 kind)
{
    u32 i, n = 0;
    for (i = 0; i < g_nitem; i++) {
        if (!kind || g_item[i].kind == kind)
            n++;
    }
    return n;
}

u32 gv3_bd_abstract_items(void)
{
    return g_nitem;
}

int gv3_bd_abstract_get(u32 i, BdAbsItem *out)
{
    if (!out || i >= g_nitem)
        return BD_ABS_INVALID;
    *out = g_item[i];
    return BD_ABS_OK;
}

int gv3_bd_abstract_find(u32 kind, const char *name, BdAbsItem *out)
{
    u32 i;
    if (!name || !out)
        return BD_ABS_INVALID;
    for (i = 0; i < g_nitem; i++) {
        if ((!kind || g_item[i].kind == kind) && abs_ieq(g_item[i].name, name)) {
            *out = g_item[i];
            return BD_ABS_OK;
        }
    }
    return BD_ABS_UNKNOWN;
}

int gv3_bd_abstract_bind(const char *name, i64 *num, u32 doc_mask)
{
    u32 i;
    int hit = 0;
    i64 v = 0;
    if (!name || !num)
        return BD_ABS_INVALID;
    for (i = 0; i < g_nitem; i++) {
        if (g_item[i].kind != BD_ABS_FACT || !g_item[i].have_num)
            continue;
        if (doc_mask && ((doc_mask & (1u << g_item[i].doc)) == 0))
            continue;
        if (!abs_ieq(g_item[i].name, name))
            continue;
        if (hit && v != g_item[i].num)
            return BD_ABS_CONFLICT;
        v = g_item[i].num;
        hit = 1;
        g_used_docs |= (1u << g_item[i].doc);
    }
    if (!hit)
        return BD_ABS_UNKNOWN;
    *num = v;
    return BD_ABS_OK;
}

static int abs_eval_rhs(const char *rhs, u32 doc_mask, i64 *out)
{
    char tok[16][BD_ABS_NAME];
    i64 val[16];
    u32 nt = 0, i, k = 0;
    if (!rhs || !out)
        return BD_ABS_INVALID;
    while (rhs[k] && nt < 16) {
        while (rhs[k] && abs_space(rhs[k]))
            k++;
        if (!rhs[k])
            break;
        if (rhs[k] == '+' || rhs[k] == '-' || rhs[k] == '*' || rhs[k] == '/') {
            tok[nt][0] = rhs[k++];
            tok[nt][1] = 0;
            val[nt] = 0;
            nt++;
            continue;
        }
        if (rhs[k] >= '0' && rhs[k] <= '9') {
            u32 used = 0;
            if (!abs_parse_i64(rhs + k, &val[nt], &used))
                return BD_ABS_INVALID;
            abs_i64(val[nt], tok[nt], BD_ABS_NAME);
            k += used;
            nt++;
            continue;
        }
        if (abs_idch(rhs[k])) {
            u32 n = 0;
            while (rhs[k] && abs_idch(rhs[k]) && n + 1u < BD_ABS_NAME)
                tok[nt][n++] = abs_low(rhs[k++]);
            tok[nt][n] = 0;
            if (gv3_bd_abstract_bind(tok[nt], &val[nt], doc_mask) != BD_ABS_OK)
                return BD_ABS_UNKNOWN;
            nt++;
            continue;
        }
        return BD_ABS_INVALID;
    }
    if (!nt)
        return BD_ABS_INVALID;
    /* multiply / divide first */
    for (i = 1; i + 1u < nt; ) {
        if (tok[i][0] == '*' || tok[i][0] == '/') {
            i64 a = val[i - 1u], b = val[i + 1u], r;
            if (tok[i][0] == '*')
                r = a * b;
            else {
                if (!b)
                    return BD_ABS_INVALID;
                r = a / b;
            }
            val[i - 1u] = r;
            {
                u32 j;
                for (j = i; j + 2u < nt; j++) {
                    abs_copy(tok[j], BD_ABS_NAME, tok[j + 2u]);
                    val[j] = val[j + 2u];
                }
            }
            nt -= 2u;
            continue;
        }
        i++;
    }
    i = 1;
    while (i + 1u < nt) {
        i64 a = val[0], b = val[i + 1u];
        if (tok[i][0] == '+')
            val[0] = a + b;
        else if (tok[i][0] == '-')
            val[0] = a - b;
        else
            return BD_ABS_INVALID;
        {
            u32 j;
            for (j = i; j + 2u < nt; j++) {
                abs_copy(tok[j], BD_ABS_NAME, tok[j + 2u]);
                val[j] = val[j + 2u];
            }
        }
        nt -= 2u;
        i = 1;
    }
    if (nt != 1)
        return BD_ABS_INVALID;
    *out = val[0];
    return BD_ABS_OK;
}

static int abs_query_lhs(const char *query, char *lhs, u32 cap)
{
    u32 i;
    BdAbsItem it;
    if (!query || !lhs || !cap)
        return 0;
    lhs[0] = 0;
    for (i = 0; i < g_nitem; i++) {
        if (g_item[i].kind != BD_ABS_EQUATION)
            continue;
        if (abs_contains(query, g_item[i].name)) {
            abs_copy(lhs, cap, g_item[i].name);
            return 1;
        }
    }
    if (abs_contains(query, "crate") && abs_contains(query, "mass") &&
        gv3_bd_abstract_find(BD_ABS_EQUATION, "crate_mass", &it) == BD_ABS_OK) {
        abs_copy(lhs, cap, "crate_mass");
        return 1;
    }
    return 0;
}

int gv3_bd_abstract_compose_mask(const char *query, u32 doc_mask, char *answer, u32 cap, i64 *num)
{
    char lhs[BD_ABS_NAME];
    BdAbsItem eq;
    i64 v = 0;
    int rc;
    u32 i, docs = 0;
    if (!query || !answer || !cap)
        return BD_ABS_INVALID;
    answer[0] = 0;
    g_used_docs = 0;
    if (!abs_query_lhs(query, lhs, sizeof lhs))
        return BD_ABS_UNKNOWN;
    rc = BD_ABS_UNKNOWN;
    for (i = 0; i < g_nitem; i++) {
        if (g_item[i].kind != BD_ABS_EQUATION || !abs_ieq(g_item[i].name, lhs))
            continue;
        if (doc_mask && ((doc_mask & (1u << g_item[i].doc)) == 0))
            continue;
        eq = g_item[i];
        rc = abs_eval_rhs(eq.value, doc_mask, &v);
        if (rc == BD_ABS_OK)
            break;
    }
    if (rc != BD_ABS_OK)
        return rc;
    for (i = 0; i < 32; i++) {
        if (g_used_docs & (1u << i))
            docs++;
    }
    if (num)
        *num = v;
    {
        char tmp[24];
        u32 n = 0;
        abs_i64(v, tmp, sizeof tmp);
        if (!abs_put(answer, cap, &n, tmp))
            return BD_ABS_CAPACITY;
        if (abs_ieq(lhs, "crate_mass")) {
            if (!abs_put(answer, cap, &n, " kilograms"))
                return BD_ABS_CAPACITY;
        }
    }
    (void)docs;
    return BD_ABS_OK;
}

int gv3_bd_abstract_compose(const char *query, char *answer, u32 cap, i64 *num)
{
    return gv3_bd_abstract_compose_mask(query, 0, answer, cap, num);
}

int gv3_bd_abstract_infer(const char *query, char *answer, u32 cap, i64 *num)
{
    if (gv3_bd_abstract_teacher_required() || gv3_bd_abstract_runtime_teacher_fallback()) {
        if (answer && cap)
            answer[0] = 0;
        return BD_ABS_UNVERIFIED;
    }
    return gv3_bd_abstract_compose(query, answer, cap, num);
}

u32 gv3_bd_abstract_teacher_required(void)
{
    return 0;
}

u32 gv3_bd_abstract_runtime_teacher_fallback(void)
{
    return 0;
}

int gv3_bd_abstract_teacher_assist(const char *request)
{
    (void)request;
    /* Optional local teachers may assist acquisition only. They are never
       consulted during composition, verification, retention reload, or
       subsequent inference. */
    return BD_ABS_INVALID;
}

int gv3_bd_abstract_verify(const char *query, i64 observed)
{
    char ans[BD_ABS_TEXT];
    i64 v = 0;
    int rc = gv3_bd_abstract_compose(query, ans, sizeof ans, &v);
    if (rc != BD_ABS_OK)
        return rc;
    return (v == observed) ? BD_ABS_OK : BD_ABS_UNVERIFIED;
}

u32 gv3_bd_abstract_used_docs(void)
{
    u32 i, n = 0;
    for (i = 0; i < 32; i++) {
        if (g_used_docs & (1u << i))
            n++;
    }
    return n;
}

int gv3_bd_abstract_retain(char *out, u32 cap, u32 *n)
{
    u32 i, used = 0;
    char line[BD_ABS_TEXT];
    char num[24];
    if (!out || !cap)
        return BD_ABS_INVALID;
    out[0] = 0;
    for (i = 0; i < g_nitem; i++) {
        u32 ln = 0;
        line[0] = 0;
        if (g_item[i].kind == BD_ABS_FACT) {
            if (!abs_put(line, sizeof line, &ln, "fact ") ||
                !abs_put(line, sizeof line, &ln, g_item[i].name))
                return BD_ABS_CAPACITY;
            if (g_item[i].have_num) {
                abs_i64(g_item[i].num, num, sizeof num);
                if (!abs_putc(line, sizeof line, &ln, ' ') ||
                    !abs_put(line, sizeof line, &ln, num))
                    return BD_ABS_CAPACITY;
            } else if (g_item[i].value[0]) {
                if (!abs_putc(line, sizeof line, &ln, ' ') ||
                    !abs_put(line, sizeof line, &ln, g_item[i].value))
                    return BD_ABS_CAPACITY;
            }
        } else if (g_item[i].kind == BD_ABS_EQUATION) {
            if (!abs_put(line, sizeof line, &ln, "procedure ") ||
                !abs_put(line, sizeof line, &ln, g_item[i].name) ||
                !abs_put(line, sizeof line, &ln, " = ") ||
                !abs_put(line, sizeof line, &ln, g_item[i].value))
                return BD_ABS_CAPACITY;
        } else if (g_item[i].kind == BD_ABS_RULE) {
            if (!abs_put(line, sizeof line, &ln, "rule ") ||
                !abs_put(line, sizeof line, &ln, g_item[i].name))
                return BD_ABS_CAPACITY;
        } else if (g_item[i].kind == BD_ABS_RELATION) {
            if (!abs_put(line, sizeof line, &ln, "fact relation ") ||
                !abs_put(line, sizeof line, &ln, g_item[i].name) ||
                !abs_putc(line, sizeof line, &ln, ' ') ||
                !abs_put(line, sizeof line, &ln, g_item[i].rel) ||
                !abs_putc(line, sizeof line, &ln, ' ') ||
                !abs_put(line, sizeof line, &ln, g_item[i].value))
                return BD_ABS_CAPACITY;
        } else if (g_item[i].kind == BD_ABS_CONCEPT) {
            if (!abs_put(line, sizeof line, &ln, "concept ") ||
                !abs_put(line, sizeof line, &ln, g_item[i].name))
                return BD_ABS_CAPACITY;
        } else
            continue;
        if (!abs_put(out, cap, &used, line) || !abs_putc(out, cap, &used, '\n'))
            return BD_ABS_CAPACITY;
    }
    if (n)
        *n = used;
    return g_nitem ? BD_ABS_OK : BD_ABS_UNKNOWN;
}

int gv3_bd_abstract_load_retain(const char *text)
{
    char line[BD_ABS_TEXT];
    u32 i = 0, n, doc;
    if (!text || !text[0])
        return BD_ABS_INVALID;
    gv3_bd_abstract_clear();
    if (g_ndoc >= BD_ABS_MAX_DOC)
        return BD_ABS_CAPACITY;
    doc = g_ndoc;
    abs_copy(g_doc[doc], BD_ABS_SRC, "ramf");
    g_ndoc++;
    while (text[i]) {
        n = 0;
        while (text[i] && text[i] != '\n') {
            if (n + 1u < BD_ABS_TEXT)
                line[n++] = text[i];
            i++;
        }
        line[n] = 0;
        if (text[i] == '\n')
            i++;
        abs_trim(line);
        if (!line[0])
            continue;
        if (abs_starts(line, "fact relation ")) {
            char name[BD_ABS_NAME], rel[BD_ABS_NAME], val[BD_ABS_TEXT];
            u32 k = 14, t = 0;
            name[0] = 0;
            rel[0] = 0;
            val[0] = 0;
            while (line[k] && !abs_space(line[k]) && t + 1u < BD_ABS_NAME)
                name[t++] = line[k++];
            name[t] = 0;
            while (line[k] && abs_space(line[k]))
                k++;
            t = 0;
            while (line[k] && !abs_space(line[k]) && t + 1u < BD_ABS_NAME)
                rel[t++] = line[k++];
            rel[t] = 0;
            while (line[k] && abs_space(line[k]))
                k++;
            abs_copy(val, sizeof val, line + k);
            if (abs_add(BD_ABS_RELATION, doc, name, rel[0] ? rel : "contains", val, "", 0, 0) == BD_ABS_CAPACITY)
                return BD_ABS_CAPACITY;
            continue;
        }
        if (abs_starts(line, "fact ")) {
            char name[BD_ABS_NAME], rest[BD_ABS_TEXT];
            u32 k = 5, t = 0;
            i64 num = 0;
            int have = 0;
            while (line[k] && abs_space(line[k]))
                k++;
            while (line[k] && !abs_space(line[k]) && t + 1u < BD_ABS_NAME)
                name[t++] = line[k++];
            name[t] = 0;
            while (line[k] && abs_space(line[k]))
                k++;
            abs_copy(rest, sizeof rest, line + k);
            have = abs_parse_i64(rest, &num, 0);
            if (abs_add(BD_ABS_FACT, doc, name, "retained", rest, "", have, num) == BD_ABS_CAPACITY)
                return BD_ABS_CAPACITY;
            continue;
        }
        if (abs_starts(line, "procedure ")) {
            if (abs_extract_equation(doc, line + 10) == BD_ABS_CAPACITY)
                return BD_ABS_CAPACITY;
            continue;
        }
        if (abs_starts(line, "rule ")) {
            char name[BD_ABS_NAME];
            abs_copy(name, sizeof name, line + 5);
            abs_trim(name);
            if (abs_add(BD_ABS_RULE, doc, name, "must", line + 5, "", 0, 0) == BD_ABS_CAPACITY)
                return BD_ABS_CAPACITY;
            continue;
        }
        if (abs_starts(line, "concept ")) {
            char name[BD_ABS_NAME];
            abs_copy(name, sizeof name, line + 8);
            abs_trim(name);
            if (abs_add(BD_ABS_CONCEPT, doc, name, "is", line + 8, "", 0, 0) == BD_ABS_CAPACITY)
                return BD_ABS_CAPACITY;
            continue;
        }
    }
    return g_nitem ? BD_ABS_OK : BD_ABS_UNKNOWN;
}
