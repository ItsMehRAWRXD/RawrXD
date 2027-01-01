/* Fail-closed instruction-constraint solver. Unsat and unknown are distinct. */
#include "gv3_sem.h"

#define CST_MAX 16
#define CST_WORD 48

enum {
    CST_ONLY_NUM, CST_EXACT_WORDS, CST_MAX_WORDS, CST_MIN_WORDS,
    CST_LOWER, CST_UPPER, CST_START, CST_INCLUDE, CST_EXCLUDE,
    CST_GT, CST_LT, CST_GE, CST_LE, CST_EQ
};

typedef struct {
    u32 kind;
    i64 num;
    char word[CST_WORD];
} Cst;

static u32 words_in(const char *s) {
    u32 n = 0, in = 0;
    if (!s) return 0;
    while (*s) {
        if (*s == ' ' || *s == '\t' || *s == '\n') in = 0;
        else if (!in) { in = 1; n++; }
        s++;
    }
    return n;
}
static int only_number(const char *s) {
    if (!s || !*s) return 0;
    if (*s == '-') s++;
    if (!*s) return 0;
    while (*s) { if (*s < '0' || *s > '9') return 0; s++; }
    return 1;
}
static int parse_answer_i64(const char *s, i64 *out) {
    if (!only_number(s)) return 0;
    return sem_parse_i64(s, out);
}
static int tok_int(const SemTok *t, i64 *out) {
    if (!t || t->kind != SEM_VALUE) return 0;
    if (t->flags == 5 || t->flags == 6) {
        if (t->num % SEM_SCALE) return 0;
        *out = t->num / SEM_SCALE;
        return 1;
    }
    *out = t->num;
    return 1;
}
static int skip_det(const SemTok *tok, u32 n, u32 *i) {
    while (*i < n && (sem_ieq(tok[*i].text, "the") || sem_ieq(tok[*i].text, "a") ||
                      sem_ieq(tok[*i].text, "an"))) (*i)++;
    return *i < n;
}
static int copy_word(char *d, const char *s) {
    u32 n = sem_len(s);
    if (!n || n >= CST_WORD) return 0;
    sem_copy(d, CST_WORD, s);
    return 1;
}
static int add_cst(Cst *c, u32 *n, u32 kind, i64 num, const char *word) {
    if (*n >= CST_MAX) return 0;
    c[*n].kind = kind; c[*n].num = num; c[*n].word[0] = 0;
    if (word && !copy_word(c[*n].word, word)) return 0;
    (*n)++;
    return 1;
}
static int word_eq(const char *a, const char *b) { return sem_ieq(a, b); }
static int answer_has_word(const char *answer, const char *word) {
    SemTok *tok; u32 n = 0, i; int hit = 0;
    tok = (SemTok *)gv_alloc((u64)SEM_TOK_MAX * sizeof(SemTok));
    if (!tok) return -1;
    if (gv3_grammar_parse(answer, tok, SEM_TOK_MAX, &n) != SEM_OK) { gv_free(tok); return -1; }
    for (i = 0; i < n; i++) if (sem_ieq(tok[i].text, word)) { hit = 1; break; }
    gv_free(tok);
    return hit;
}
static int answer_starts(const char *answer, const char *word) {
    SemTok *tok; u32 n = 0; int hit;
    tok = (SemTok *)gv_alloc((u64)SEM_TOK_MAX * sizeof(SemTok));
    if (!tok) return -1;
    if (gv3_grammar_parse(answer, tok, SEM_TOK_MAX, &n) != SEM_OK || !n) { gv_free(tok); return 0; }
    hit = sem_ieq(tok[0].text, word);
    gv_free(tok);
    return hit;
}
static int has_upper(const char *s) {
    while (*s) { if (*s >= 'A' && *s <= 'Z') return 1; s++; }
    return 0;
}
static int has_lower(const char *s) {
    while (*s) { if (*s >= 'a' && *s <= 'z') return 1; s++; }
    return 0;
}

static int collect(const SemTok *tok, u32 n, Cst *c, u32 *nc, int *saw_kw, int *malformed) {
    u32 i;
    *nc = 0; *saw_kw = 0; *malformed = 0;
    for (i = 0; i < n; i++) {
        if (sem_ieq(tok[i].text, "single") || sem_ieq(tok[i].text, "only") || sem_ieq(tok[i].text, "just")) {
            u32 k = i + 1;
            *saw_kw = 1;
            skip_det(tok, n, &k);
            if (k < n && (sem_ieq(tok[k].text, "number") || sem_ieq(tok[k].text, "integer"))) {
                if (!add_cst(c, nc, CST_ONLY_NUM, 0, 0)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
        if (sem_ieq(tok[i].text, "exactly")) {
            i64 v = 0; u32 k = i + 1;
            *saw_kw = 1;
            if (k < n && tok_int(&tok[k], &v) && k + 1 < n &&
                (sem_ieq(tok[k + 1].text, "words") || sem_ieq(tok[k + 1].text, "word"))) {
                if (!add_cst(c, nc, CST_EXACT_WORDS, v, 0)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
        if ((sem_ieq(tok[i].text, "most") || sem_ieq(tok[i].text, "maximum") || sem_ieq(tok[i].text, "max")) ) {
            i64 v = 0; u32 k = i;
            if (i && (sem_ieq(tok[i - 1].text, "at") || sem_ieq(tok[i].text, "maximum") || sem_ieq(tok[i].text, "max"))) {
                *saw_kw = 1;
                if (sem_ieq(tok[i].text, "most")) k = i + 1;
                else if (i + 1 < n && (sem_ieq(tok[i + 1].text, "of") || sem_ieq(tok[i + 1].text, "words"))) k = i + 1;
                if (k < n && sem_ieq(tok[k].text, "of")) k++;
                if (k < n && tok_int(&tok[k], &v)) {
                    if (k + 1 < n && (sem_ieq(tok[k + 1].text, "words") || sem_ieq(tok[k + 1].text, "word") ||
                                      sem_ieq(tok[i].text, "most") || sem_ieq(tok[i].text, "max") ||
                                      sem_ieq(tok[i].text, "maximum"))) {
                        if (!add_cst(c, nc, CST_MAX_WORDS, v, 0)) return SEM_CAPACITY;
                    } else if (sem_ieq(tok[i].text, "most") || sem_ieq(tok[i].text, "max") || sem_ieq(tok[i].text, "maximum"))
                        *malformed = 1;
                } else if (sem_ieq(tok[i].text, "most") || sem_ieq(tok[i].text, "max") || sem_ieq(tok[i].text, "maximum"))
                    *malformed = 1;
            }
        }
        if (sem_ieq(tok[i].text, "least") || sem_ieq(tok[i].text, "minimum") || sem_ieq(tok[i].text, "min")) {
            i64 v = 0; u32 k = i + 1;
            if (sem_ieq(tok[i].text, "least") && !(i && sem_ieq(tok[i - 1].text, "at"))) continue;
            *saw_kw = 1;
            if (k < n && sem_ieq(tok[k].text, "of")) k++;
            if (k < n && tok_int(&tok[k], &v)) {
                if (!add_cst(c, nc, CST_MIN_WORDS, v, 0)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
        if (sem_ieq(tok[i].text, "lowercase")) {
            *saw_kw = 1;
            if (!add_cst(c, nc, CST_LOWER, 0, 0)) return SEM_CAPACITY;
        }
        if (sem_ieq(tok[i].text, "uppercase")) {
            *saw_kw = 1;
            if (!add_cst(c, nc, CST_UPPER, 0, 0)) return SEM_CAPACITY;
        }
        if ((sem_ieq(tok[i].text, "starts") || sem_ieq(tok[i].text, "start") || sem_ieq(tok[i].text, "begin") ||
             sem_ieq(tok[i].text, "begins")) && i + 1 < n && sem_ieq(tok[i + 1].text, "with")) {
            *saw_kw = 1;
            if (i + 2 < n && tok[i + 2].text[0]) {
                if (!add_cst(c, nc, CST_START, 0, tok[i + 2].text)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
        if (sem_ieq(tok[i].text, "includes") || sem_ieq(tok[i].text, "include") ||
            (sem_ieq(tok[i].text, "must") && i + 1 < n && (sem_ieq(tok[i + 1].text, "include") || sem_ieq(tok[i + 1].text, "contain")))) {
            u32 k = i + 1;
            *saw_kw = 1;
            if (sem_ieq(tok[i].text, "must")) k++;
            skip_det(tok, n, &k);
            if (k < n && tok[k].text[0]) {
                if (!add_cst(c, nc, CST_INCLUDE, 0, tok[k].text)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
        if (sem_ieq(tok[i].text, "excludes") || sem_ieq(tok[i].text, "exclude") || sem_ieq(tok[i].text, "without") ||
            (sem_ieq(tok[i].text, "must") && i + 1 < n && sem_ieq(tok[i + 1].text, "not"))) {
            u32 k = i + 1;
            *saw_kw = 1;
            if (sem_ieq(tok[i].text, "must")) {
                k++;
                if (k < n && (sem_ieq(tok[k].text, "include") || sem_ieq(tok[k].text, "contain"))) k++;
            }
            skip_det(tok, n, &k);
            if (k < n && tok[k].text[0]) {
                if (!add_cst(c, nc, CST_EXCLUDE, 0, tok[k].text)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
        if (sem_ieq(tok[i].text, "greater") && i + 1 < n && sem_ieq(tok[i + 1].text, "than")) {
            i64 v = 0; *saw_kw = 1;
            if (i + 2 < n && tok_int(&tok[i + 2], &v)) {
                if (!add_cst(c, nc, CST_GT, v, 0)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
        if (sem_ieq(tok[i].text, "less") && i + 1 < n && sem_ieq(tok[i + 1].text, "than")) {
            i64 v = 0; *saw_kw = 1;
            if (i + 2 < n && tok_int(&tok[i + 2], &v)) {
                if (!add_cst(c, nc, CST_LT, v, 0)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
        if (sem_ieq(tok[i].text, "above")) {
            i64 v = 0; *saw_kw = 1;
            if (i + 1 < n && tok_int(&tok[i + 1], &v)) {
                if (!add_cst(c, nc, CST_GT, v, 0)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
        if (sem_ieq(tok[i].text, "below")) {
            i64 v = 0; *saw_kw = 1;
            if (i + 1 < n && tok_int(&tok[i + 1], &v)) {
                if (!add_cst(c, nc, CST_LT, v, 0)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
        if (sem_ieq(tok[i].text, "equals") || sem_ieq(tok[i].text, "equal")) {
            i64 v = 0; u32 k = i + 1; *saw_kw = 1;
            if (k < n && sem_ieq(tok[k].text, "to")) k++;
            if (k < n && tok_int(&tok[k], &v)) {
                if (!add_cst(c, nc, CST_EQ, v, 0)) return SEM_CAPACITY;
            } else *malformed = 1;
        }
    }
    return SEM_OK;
}

static int contradictory(const Cst *c, u32 n) {
    u32 i, j; i64 exact = 0, maxw = 0, minw = 0; int has_exact = 0, has_max = 0, has_min = 0, lower = 0, upper = 0, only = 0;
    i64 gt = 0, lt = 0, eq = 0; int has_gt = 0, has_lt = 0, has_eq = 0;
    for (i = 0; i < n; i++) {
        if (c[i].kind == CST_EXACT_WORDS) {
            if (has_exact && exact != c[i].num) return 1;
            has_exact = 1; exact = c[i].num;
        }
        if (c[i].kind == CST_MAX_WORDS) {
            if (!has_max || c[i].num < maxw) maxw = c[i].num;
            has_max = 1;
        }
        if (c[i].kind == CST_MIN_WORDS) {
            if (!has_min || c[i].num > minw) minw = c[i].num;
            has_min = 1;
        }
        if (c[i].kind == CST_LOWER) lower = 1;
        if (c[i].kind == CST_UPPER) upper = 1;
        if (c[i].kind == CST_ONLY_NUM) only = 1;
        if (c[i].kind == CST_GT) { if (!has_gt || c[i].num > gt) gt = c[i].num; has_gt = 1; }
        if (c[i].kind == CST_LT) { if (!has_lt || c[i].num < lt) lt = c[i].num; has_lt = 1; }
        if (c[i].kind == CST_EQ) {
            if (has_eq && eq != c[i].num) return 1;
            has_eq = 1; eq = c[i].num;
        }
        for (j = 0; j < n; j++) {
            if (c[i].kind == CST_INCLUDE && c[j].kind == CST_EXCLUDE && word_eq(c[i].word, c[j].word)) return 1;
            if (c[i].kind == CST_START && c[j].kind == CST_EXCLUDE && word_eq(c[i].word, c[j].word)) return 1;
        }
    }
    if (has_exact && has_max && exact > maxw) return 1;
    if (has_exact && has_min && exact < minw) return 1;
    if (has_max && has_min && minw > maxw) return 1;
    if (lower && upper) return 1;
    if (only && has_exact && exact != 1) return 1;
    if (has_gt && has_lt && lt <= gt + 1) return 1;
    if (has_eq && has_gt && eq <= gt) return 1;
    if (has_eq && has_lt && eq >= lt) return 1;
    return 0;
}

static int check_answer(const Cst *c, u32 n, const char *answer) {
    u32 i; i64 v = 0; int numeric = parse_answer_i64(answer, &v);
    for (i = 0; i < n; i++) {
        if (c[i].kind == CST_ONLY_NUM && !only_number(answer)) return SEM_CONFLICT;
        if (c[i].kind == CST_EXACT_WORDS && words_in(answer) != (u32)c[i].num) return SEM_CONFLICT;
        if (c[i].kind == CST_MAX_WORDS && words_in(answer) > (u32)c[i].num) return SEM_CONFLICT;
        if (c[i].kind == CST_MIN_WORDS && words_in(answer) < (u32)c[i].num) return SEM_CONFLICT;
        if (c[i].kind == CST_LOWER && has_upper(answer)) return SEM_CONFLICT;
        if (c[i].kind == CST_UPPER && has_lower(answer)) return SEM_CONFLICT;
        if (c[i].kind == CST_START) {
            int hit = answer_starts(answer, c[i].word);
            if (hit < 0) return SEM_UNKNOWN;
            if (!hit) return SEM_CONFLICT;
        }
        if (c[i].kind == CST_INCLUDE) {
            int hit = answer_has_word(answer, c[i].word);
            if (hit < 0) return SEM_UNKNOWN;
            if (!hit) return SEM_CONFLICT;
        }
        if (c[i].kind == CST_EXCLUDE) {
            int hit = answer_has_word(answer, c[i].word);
            if (hit < 0) return SEM_UNKNOWN;
            if (hit) return SEM_CONFLICT;
        }
        if (c[i].kind == CST_GT || c[i].kind == CST_LT || c[i].kind == CST_EQ ||
            c[i].kind == CST_GE || c[i].kind == CST_LE) {
            if (!numeric) return SEM_UNKNOWN;
            if (c[i].kind == CST_GT && !(v > c[i].num)) return SEM_CONFLICT;
            if (c[i].kind == CST_LT && !(v < c[i].num)) return SEM_CONFLICT;
            if (c[i].kind == CST_EQ && v != c[i].num) return SEM_CONFLICT;
            if (c[i].kind == CST_GE && !(v >= c[i].num)) return SEM_CONFLICT;
            if (c[i].kind == CST_LE && !(v <= c[i].num)) return SEM_CONFLICT;
        }
    }
    return SEM_OK;
}

int gv3_constraint_check(const char *instruction, const char *answer) {
    SemTok *tok; Cst cst[CST_MAX]; u32 n = 0, nc = 0; int saw = 0, malformed = 0, rc;
    if (!instruction || !answer) return SEM_INVALID;
    tok = (SemTok *)gv_alloc((u64)SEM_TOK_MAX * sizeof(SemTok));
    if (!tok) return SEM_CAPACITY;
    if (gv3_grammar_parse(instruction, tok, SEM_TOK_MAX, &n) != SEM_OK) { gv_free(tok); return SEM_UNKNOWN; }
    rc = collect(tok, n, cst, &nc, &saw, &malformed);
    gv_free(tok);
    if (rc != SEM_OK) return rc;
    if (malformed && !nc) return SEM_UNKNOWN;
    if (malformed) return SEM_UNKNOWN;
    if (!nc) {
        if (saw) return SEM_UNKNOWN;
        return SEM_OK;
    }
    if (contradictory(cst, nc)) return SEM_CONFLICT;
    return check_answer(cst, nc, answer);
}
