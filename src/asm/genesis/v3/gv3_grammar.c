/* Compositional tokenizer and recursive integer expression evaluation. */
#include "gv3_sem.h"

static int gram_keep(char c) {
    c = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '%' || c == '-' || c == '.';
}

int sem_tokenize(const char *text, SemTok *tok, u32 cap, u32 *n) {
    u32 i = 0, w, k;
    if (!text || !tok || !n || !cap) return SEM_INVALID;
    *n = 0;
    while (text[i]) {
        while (text[i] && !gram_keep(text[i])) i++;
        if (!text[i]) break;
        if (*n >= cap) return SEM_CAPACITY;
        w = *n; k = 0;
        while (text[i] && gram_keep(text[i]) && k + 1 < SEM_WORD) {
            char c = text[i++];
            tok[w].text[k++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        while (text[i] && gram_keep(text[i])) i++;
        while (k && tok[w].text[k - 1] == '.') k--;
        tok[w].text[k] = 0;
        tok[w].num = 0; tok[w].kind = SEM_CONCEPT; tok[w].flags = 0;
        if (sem_word_num(tok[w].text, &tok[w].num)) { tok[w].kind = SEM_VALUE; tok[w].flags = 1; }
        else if (sem_parse_scaled(tok[w].text, &tok[w].num)) { tok[w].kind = SEM_VALUE; tok[w].flags = 5; }
        else if (k && tok[w].text[k - 1] == '%') {
            tok[w].text[k - 1] = 0;
            if (sem_word_num(tok[w].text, &tok[w].num)) { tok[w].kind = SEM_VALUE; tok[w].flags = 2; }
            else if (sem_parse_scaled(tok[w].text, &tok[w].num)) { tok[w].kind = SEM_VALUE; tok[w].flags = 6; }
            else tok[w].text[k - 1] = '%';
        }
        (*n)++;
    }
    for (i = 0; i + 1 < *n; i++) {
        if (tok[i].kind == SEM_VALUE && (sem_ieq(tok[i + 1].text, "percent") || sem_ieq(tok[i + 1].text, "percents")))
            tok[i].flags = (tok[i].flags & 4) ? 6 : 2;
    }
    return SEM_OK;
}

int gv3_grammar_parse(const char *text, SemTok *tok, u32 cap, u32 *n) {
    int rc = sem_tokenize(text, tok, cap, n);
    u32 i, depth = 0;
    if (rc != SEM_OK) return rc;
    for (i = 0; text[i]; i++) {
        if (text[i] == '(') depth++;
        else if (text[i] == ')') {
            if (!depth) return SEM_UNKNOWN;
            depth--;
        }
    }
    if (depth) return SEM_UNKNOWN;
    if (*n) {
        for (i = 0; i < *n; i++) {
            if (sem_ieq(tok[i].text, "if") || sem_ieq(tok[i].text, "then") || sem_ieq(tok[i].text, "because"))
                tok[i].kind = SEM_CONDITION;
            else if (sem_ieq(tok[i].text, "must") || sem_ieq(tok[i].text, "exactly") ||
                     sem_ieq(tok[i].text, "without") || sem_ieq(tok[i].text, "includes") ||
                     sem_ieq(tok[i].text, "excludes"))
                tok[i].kind = SEM_CONSTRAINT;
        }
    }
    return SEM_OK;
}

typedef struct { const char *s; u32 i; int err; } Ev;

static void ev_skip(Ev *e) { while (e->s[e->i] == ' ' || e->s[e->i] == '\t') e->i++; }
static int ev_add(i64 a, i64 b, i64 *o) {
    if (b > 0 && a > 9223372036854775807LL - b) return 0;
    if (b < 0 && a < (-9223372036854775807LL - 1) - b) return 0;
    *o = a + b; return 1;
}
static int ev_sub(i64 a, i64 b, i64 *o) {
    if (b < 0 && a > 9223372036854775807LL + b) return 0;
    if (b > 0 && a < (-9223372036854775807LL - 1) + b) return 0;
    *o = a - b; return 1;
}
static int ev_mul(i64 a, i64 b, i64 *o) {
    if (!a || !b) { *o = 0; return 1; }
    if (a > 0) {
        if (b > 0 && a > 9223372036854775807LL / b) return 0;
        if (b < 0 && b < (-9223372036854775807LL - 1) / a) return 0;
    } else {
        if (b > 0 && a < (-9223372036854775807LL - 1) / b) return 0;
        if (b < 0 && a < 9223372036854775807LL / b) return 0;
    }
    *o = a * b; return 1;
}

static int ev_expr(Ev *e, i64 *out);

static int ev_atom(Ev *e, i64 *out) {
    i64 v = 0; int neg = 0, any = 0;
    ev_skip(e);
    if (e->s[e->i] == '(') {
        e->i++;
        if (!ev_expr(e, out)) return 0;
        ev_skip(e);
        if (e->s[e->i] != ')') { e->err = 1; return 0; }
        e->i++;
        return 1;
    }
    if (e->s[e->i] == '-') { neg = 1; e->i++; ev_skip(e); }
    while (e->s[e->i] >= '0' && e->s[e->i] <= '9') {
        int d = e->s[e->i] - '0';
        if (v > (9223372036854775807LL - d) / 10) { e->err = 1; return 0; }
        v = v * 10 + d; any = 1; e->i++;
    }
    if (!any) { e->err = 1; return 0; }
    *out = neg ? -v : v;
    return 1;
}
static int ev_term(Ev *e, i64 *out) {
    i64 a, b, r;
    if (!ev_atom(e, &a)) return 0;
    for (;;) {
        ev_skip(e);
        if (e->s[e->i] == '*') {
            e->i++;
            if (!ev_atom(e, &b) || !ev_mul(a, b, &r)) { e->err = 1; return 0; }
            a = r;
        } else if (e->s[e->i] == '/') {
            e->i++;
            if (!ev_atom(e, &b) || !b || a % b) { e->err = 1; return 0; }
            a = a / b;
        } else break;
    }
    *out = a;
    return 1;
}
static int ev_expr(Ev *e, i64 *out) {
    i64 a, b, r;
    if (!ev_term(e, &a)) return 0;
    for (;;) {
        ev_skip(e);
        if (e->s[e->i] == '+') {
            e->i++;
            if (!ev_term(e, &b) || !ev_add(a, b, &r)) { e->err = 1; return 0; }
            a = r;
        } else if (e->s[e->i] == '-') {
            e->i++;
            if (!ev_term(e, &b) || !ev_sub(a, b, &r)) { e->err = 1; return 0; }
            a = r;
        } else break;
    }
    *out = a;
    return 1;
}

int gv3_compose_eval(const char *expr, i64 *out) {
    Ev e; i64 v = 0; u32 i, ops = 0, digits = 0;
    if (!expr || !out) return SEM_INVALID;
    for (i = 0; expr[i]; i++) {
        if (expr[i] >= '0' && expr[i] <= '9') digits++;
        if (expr[i] == '+' || expr[i] == '*' || expr[i] == '/' || expr[i] == '(') ops++;
        if (expr[i] == '-' && i && ((expr[i - 1] >= '0' && expr[i - 1] <= '9') || expr[i - 1] == ' ' || expr[i - 1] == ')'))
            ops++;
    }
    if (!digits || !ops) return SEM_UNKNOWN;
    e.s = expr; e.i = 0; e.err = 0;
    while (e.s[e.i] && !(e.s[e.i] == '-' || e.s[e.i] == '(' || (e.s[e.i] >= '0' && e.s[e.i] <= '9'))) e.i++;
    if (!ev_expr(&e, &v) || e.err) return SEM_UNKNOWN;
    ev_skip(&e);
    while (e.s[e.i] && (e.s[e.i] == '?' || e.s[e.i] == '.' || e.s[e.i] == ' ')) e.i++;
    if (e.s[e.i]) return SEM_UNKNOWN;
    *out = v;
    return SEM_OK;
}
