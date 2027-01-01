/* General semantic understanding of unfamiliar natural-language requests.
   Kernel32 only, no CRT. Tokenizes, classifies intent, extracts entities,
   quantities and relations, and fails closed on leftover unknown content.
*/
#include "gv3_sem_understand.h"

#define SU_TOK_LEN GV3_SU_NAME

enum {
    SU_TK_WORD = 1,
    SU_TK_NUM = 2,
    SU_TK_OP = 3,
    SU_TK_PUNCT = 4
};

typedef struct {
    char t[GV3_SU_MAX_TOK][SU_TOK_LEN];
    u8 used[GV3_SU_MAX_TOK];
    u8 kind[GV3_SU_MAX_TOK];
    i64 num[GV3_SU_MAX_TOK];
    u32 n;
} SuToks;

static void su_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 su_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char su_low(int c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return (char)c;
}

static int su_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && su_low(*a) == su_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void su_copy(char *d, u32 cap, const char *s)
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

static int su_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == ';' || c == '"' ||
           c == '\'';
}

static int su_alpha(int c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int su_digit(int c)
{
    return c >= '0' && c <= '9';
}

static int su_alnum(int c)
{
    return su_alpha(c) || su_digit(c) || c == '_';
}

static int su_opch(int c)
{
    return c == '+' || c == '-' || c == '*' || c == '/' || c == '%' || c == '=' || c == '<' ||
           c == '>' || c == '!' || c == '&' || c == '|';
}

static int su_punctch(int c)
{
    return c == '(' || c == ')' || c == '[' || c == ']' || c == '{' || c == '}' || c == '?' ||
           c == '.' || c == ':';
}

static int su_all_space_or_punct(const char *s)
{
    u32 i, any = 0;
    if (!s)
        return 1;
    for (i = 0; s[i]; i++) {
        if (su_space(s[i]) || su_punctch(s[i]))
            continue;
        if (s[i] == '!' || s[i] == '.')
            continue;
        any = 1;
        break;
    }
    return !any;
}

static int su_parse_i64(const char *s, i64 *out)
{
    u64 v = 0;
    int neg = 0, any = 0;
    if (!s || !out)
        return 0;
    if (*s == '-') {
        neg = 1;
        s++;
    }
    while (*s >= '0' && *s <= '9') {
        any = 1;
        if (v > 922337203685477580ull)
            return 0;
        v = v * 10ull + (u64)(*s - '0');
        s++;
    }
    if (!any || *s)
        return 0;
    if (!neg) {
        if (v > 9223372036854775807ull)
            return 0;
        *out = (i64)v;
        return 1;
    }
    if (v > 9223372036854775808ull)
        return 0;
    *out = v == 9223372036854775808ull ? (-9223372036854775807LL - 1) : -(i64)v;
    return 1;
}

static int su_word_num(const char *s, i64 *out)
{
    static const char *const w[] = {
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
        "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen",
        "nineteen", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
        "hundred", "thousand"};
    static const i64 v[] = {0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                            17, 18, 19, 20, 30, 40, 50, 60, 70, 80, 90, 100, 1000};
    u32 i, n = 0, m = 0;
    char buf[SU_TOK_LEN], left[SU_TOK_LEN], right[SU_TOK_LEN];
    i64 a, b;
    if (su_parse_i64(s, out))
        return 1;
    if (!s || !out)
        return 0;
    for (i = 0; s[i] && i + 1 < SU_TOK_LEN; i++)
        buf[i] = su_low(s[i]);
    buf[i] = 0;
    for (i = 0; i < 30; i++) {
        if (su_ieq(buf, w[i])) {
            *out = v[i];
            return 1;
        }
    }
    while (buf[n] && buf[n] != '-' && n + 1 < SU_TOK_LEN) {
        left[n] = buf[n];
        n++;
    }
    left[n] = 0;
    if (buf[n] == '-' && n) {
        n++;
        while (buf[n] && m + 1 < SU_TOK_LEN)
            right[m++] = buf[n++];
        right[m] = 0;
        if (su_word_num(left, &a) && su_word_num(right, &b) && a >= 20 && a <= 90 && b >= 1 && b <= 9) {
            *out = a + b;
            return 1;
        }
    }
    return 0;
}

static void su_i64(i64 v, char *out, u32 cap)
{
    char t[24];
    u32 n = 0;
    u64 x;
    int i = 24;
    if (!out || cap < 2)
        return;
    if (v < 0) {
        out[n++] = '-';
        x = v == (-9223372036854775807LL - 1) ? 9223372036854775808ull : (u64)(-v);
    } else {
        x = (u64)v;
    }
    if (!x) {
        if (n + 1 < cap)
            out[n++] = '0';
        out[n] = 0;
        return;
    }
    while (x && i) {
        t[--i] = (char)('0' + (x % 10));
        x /= 10;
    }
    while (i < 24 && n + 1 < cap)
        out[n++] = t[i++];
    out[n] = 0;
}

static int su_append(char *d, u32 cap, u32 *n, const char *s)
{
    if (!d || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1 >= cap)
            return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}

static int su_in_list(const char *tok, const char *const *list, u32 n)
{
    u32 i;
    for (i = 0; i < n; i++) {
        if (su_ieq(tok, list[i]))
            return 1;
    }
    return 0;
}

static int su_stopword(const char *s)
{
    static const char *const w[] = {
        "a",     "an",    "the",   "of",    "to",     "for",    "in",     "on",     "at",
        "by",    "with",  "from",  "and",   "or",     "is",     "are",    "was",    "were",
        "be",    "been",  "being", "this",  "that",   "these",  "those",  "it",     "its",
        "my",    "your",  "our",   "their", "please", "can",    "could",  "would",  "should",
        "do",    "does",  "did",   "will",  "just",   "then",   "than",   "as",     "into",
        "onto",  "about", "over",  "after", "before", "between","among",  "each",   "every",
        "all",   "any",   "some",  "more",  "most",   "less",   "least",  "very",   "too",
        "also",  "only",  "not",   "no",    "yes",    "if",     "so",     "there",  "here",
        "me",    "we",    "us",    "i",     "you",    "he",     "she",    "they",   "them",
        "what",  "which", "who",   "whom",  "whose",  "when",   "where",  "why",    "how",
        "many",  "much",  "get",   "give",  "make",   "made",   "using",  "use",    "used",
        "need",  "want",  "like",  "into",  "per",    "via",    "let",    "lets",
        "write", "show",  "find",  "tell",  "work",   "works",  "value",  "values",
        "remain","remaining","left","result","answer"};
    return su_in_list(s, w, (u32)(sizeof w / sizeof w[0]));
}

static int su_arith_cue(const char *s)
{
    static const char *const w[] = {
        "compute",   "calculate", "arithmetic", "sum",      "product",  "difference",
        "quotient",  "remainder", "modulo",     "mod",      "plus",     "minus",
        "remain",    "remaining",
        "times",     "multiplied","multiply",   "divided",  "divide",   "add",
        "subtract",  "percent",   "percentage", "total",    "average",  "mean",
        "half",      "double",    "triple",     "squared",  "square",   "cube",
        "cubed",     "integer",   "numeric",    "equation", "evaluate"};
    return su_in_list(s, w, (u32)(sizeof w / sizeof w[0]));
}

static int su_prog_cue(const char *s)
{
    static const char *const w[] = {
        "compile",  "compiler", "program",   "programming", "function", "procedure",
        "method",   "variable", "parameter", "argument",    "return",   "returns",
        "loop",     "while",    "source",    "implement",   "code",
        "syntax",   "parse",    "parser",    "recursive",   "iterate",  "iteration",
        "bind",     "binds",    "binding",   "i64",         "u32",      "i32",
        "u64",      "int",      "void",      "struct",      "pointer",  "array",
        "index",    "opcode",   "assemble",  "link",        "header",   "module"};
    return su_in_list(s, w, (u32)(sizeof w / sizeof w[0]));
}

static int su_visual_cue(const char *s)
{
    static const char *const w[] = {
        "draw",      "render",    "paint",     "sketch",    "texture",  "canvas",
        "scene",     "circle",    "square",    "rectangle", "triangle", "pixel",
        "pixels",    "image",     "picture",   "bitmap",    "checker",  "checkerboard",
        "stripes",   "stripe",    "gradient",  "noise",     "color",    "colour",
        "colored",   "coloured",  "rgb",       "hue",       "shade",    "left",
        "right",     "above",     "below",     "beside",    "inside",   "centered",
        "centre",    "center",    "radius",    "width",     "height",   "visual"};
    return su_in_list(s, w, (u32)(sizeof w / sizeof w[0]));
}

static int su_chatter_cue(const char *s)
{
    static const char *const w[] = {
        "hello",  "hi",     "hey",     "thanks",  "thank",   "goodbye", "bye",
        "morning","evening","night",   "welcome", "cheers",  "chat",    "chatting",
        "joke",   "weather","greeting","howdy",   "sup",     "yo",      "pleasee",
        "how's",  "whatsup","wassup",  "later",   "cya",     "ok",      "okay",
        "alright","cool",   "nice",    "great",   "sorry",   "excuse"};
    return su_in_list(s, w, (u32)(sizeof w / sizeof w[0]));
}

static int su_chatter_ok(const char *s)
{
    static const char *const w[] = {
        "hello",  "hi",     "hey",     "thanks",  "thank",    "goodbye", "bye",
        "morning","evening","night",   "welcome", "cheers",   "chat",    "chatting",
        "joke",   "weather","greeting","howdy",   "sup",      "yo",      "later",
        "cya",    "ok",     "okay",    "alright", "cool",     "nice",    "great",
        "sorry",  "excuse", "today",   "tonight", "friend",   "there",   "you",
        "your",   "doing",  "going",   "help",    "helping",  "again",   "much",
        "very",   "so",     "just",    "please",  "good",     "fine",    "well",
        "see",    "talk",   "soon",    "day",     "afternoon", "tell",    "me"};
    return su_stopword(s) || su_in_list(s, w, (u32)(sizeof w / sizeof w[0]));
}

static u32 su_shape_id(const char *s)
{
    if (su_ieq(s, "circle") || su_ieq(s, "disk") || su_ieq(s, "disc"))
        return 1;
    if (su_ieq(s, "square"))
        return 2;
    if (su_ieq(s, "rectangle") || su_ieq(s, "rect"))
        return 3;
    if (su_ieq(s, "triangle"))
        return 4;
    if (su_ieq(s, "point"))
        return 5;
    return 0;
}

static int su_color_name(const char *s)
{
    static const char *const w[] = {
        "red",    "green",  "blue",   "yellow", "orange", "purple", "pink",  "black",
        "white",  "gray",   "grey",   "brown",  "teal",   "navy",   "gold",  "crimson",
        "cyan",   "magenta","silver", "maroon", "olive",  "lime",   "aqua",  "violet",
        "indigo", "beige",  "ivory",  "coral",  "salmon", "khaki"};
    return su_in_list(s, w, (u32)(sizeof w / sizeof w[0]));
}

static int su_type_name(const char *s)
{
    static const char *const w[] = {"i64", "u32", "i32", "u64", "int", "void", "char", "bool",
                                    "u8",  "i8",  "u16", "i16", "struct"};
    return su_in_list(s, w, (u32)(sizeof w / sizeof w[0]));
}

static u32 su_rel_word(const char *s)
{
    if (su_ieq(s, "plus") || su_ieq(s, "add") || su_ieq(s, "sum") || su_ieq(s, "+"))
        return GV3_SU_REL_ADD;
    if (su_ieq(s, "minus") || su_ieq(s, "subtract") || su_ieq(s, "difference") || su_ieq(s, "-"))
        return GV3_SU_REL_SUB;
    if (su_ieq(s, "times") || su_ieq(s, "multiply") || su_ieq(s, "multiplied") || su_ieq(s, "product") ||
        su_ieq(s, "*"))
        return GV3_SU_REL_MUL;
    if (su_ieq(s, "divide") || su_ieq(s, "divided") || su_ieq(s, "quotient") || su_ieq(s, "/"))
        return GV3_SU_REL_DIV;
    if (su_ieq(s, "modulo") || su_ieq(s, "mod") || su_ieq(s, "remainder") || su_ieq(s, "%"))
        return GV3_SU_REL_MOD;
    if (su_ieq(s, "equals") || su_ieq(s, "equal") || su_ieq(s, "=") || su_ieq(s, "=="))
        return GV3_SU_REL_EQ;
    if (su_ieq(s, "less") || su_ieq(s, "<"))
        return GV3_SU_REL_LT;
    if (su_ieq(s, "greater") || su_ieq(s, "more") || su_ieq(s, ">"))
        return GV3_SU_REL_GT;
    if (su_ieq(s, "<=") || su_ieq(s, "=<"))
        return GV3_SU_REL_LE;
    if (su_ieq(s, ">=") || su_ieq(s, "=>"))
        return GV3_SU_REL_GE;
    if (su_ieq(s, "!=") || su_ieq(s, "<>"))
        return GV3_SU_REL_NE;
    if (su_ieq(s, "percent") || su_ieq(s, "percentage"))
        return GV3_SU_REL_PERCENT;
    if (su_ieq(s, "returns") || su_ieq(s, "return"))
        return GV3_SU_REL_RETURNS;
    if (su_ieq(s, "binds") || su_ieq(s, "bind") || su_ieq(s, "binding"))
        return GV3_SU_REL_BINDS;
    if (su_ieq(s, "calls") || su_ieq(s, "call") || su_ieq(s, "invoke"))
        return GV3_SU_REL_CALLS;
    if (su_ieq(s, "with"))
        return GV3_SU_REL_WITH;
    if (su_ieq(s, "of"))
        return GV3_SU_REL_OF;
    return 0;
}

static int su_unit_word(const char *s, u32 *kind)
{
    if (su_ieq(s, "percent") || su_ieq(s, "percentage") || su_ieq(s, "%")) {
        *kind = GV3_SU_QTY_PERCENT;
        return 1;
    }
    if (su_ieq(s, "pixel") || su_ieq(s, "pixels") || su_ieq(s, "px")) {
        *kind = GV3_SU_QTY_PIXEL;
        return 1;
    }
    if (su_ieq(s, "wide") || su_ieq(s, "high") || su_ieq(s, "width") || su_ieq(s, "height")) {
        *kind = GV3_SU_QTY_DIM;
        return 1;
    }
    return 0;
}

static int su_balanced(const char *s)
{
    int p = 0, b = 0, c = 0;
    u32 i;
    for (i = 0; s[i]; i++) {
        if (s[i] == '(')
            p++;
        else if (s[i] == ')') {
            if (!p)
                return 0;
            p--;
        } else if (s[i] == '[')
            b++;
        else if (s[i] == ']') {
            if (!b)
                return 0;
            b--;
        } else if (s[i] == '{')
            c++;
        else if (s[i] == '}') {
            if (!c)
                return 0;
            c--;
        }
    }
    return p == 0 && b == 0 && c == 0;
}

static int su_has_alnum(const char *s)
{
    u32 i;
    for (i = 0; s[i]; i++) {
        if (su_alnum(s[i]))
            return 1;
        if (su_opch(s[i]))
            return 1;
    }
    return 0;
}

static int su_push_tok(SuToks *tok, const char *src, u32 n, u32 kind)
{
    u32 i;
    if (tok->n >= GV3_SU_MAX_TOK)
        return GV3_SU_CAPACITY;
    if (n + 1 > SU_TOK_LEN)
        return GV3_SU_CAPACITY;
    for (i = 0; i < n; i++)
        tok->t[tok->n][i] = su_low(src[i]);
    tok->t[tok->n][n] = 0;
    tok->used[tok->n] = 0;
    tok->kind[tok->n] = (u8)kind;
    tok->num[tok->n] = 0;
    if (kind == SU_TK_WORD || kind == SU_TK_NUM) {
        if (su_word_num(tok->t[tok->n], &tok->num[tok->n]))
            tok->kind[tok->n] = SU_TK_NUM;
    }
    tok->n++;
    return GV3_SU_OK;
}

static int su_tokenize(const char *text, SuToks *tok)
{
    u32 i = 0;
    su_zero(tok, sizeof *tok);
    while (text[i]) {
        while (text[i] && su_space(text[i]))
            i++;
        if (!text[i])
            break;
        if (su_punctch(text[i])) {
            char one[2];
            one[0] = text[i++];
            one[1] = 0;
            if (su_push_tok(tok, one, 1, SU_TK_PUNCT) != GV3_SU_OK)
                return GV3_SU_CAPACITY;
            continue;
        }
        if (su_opch(text[i])) {
            char two[3];
            u32 n = 1;
            two[0] = text[i];
            two[1] = 0;
            two[2] = 0;
            if (text[i + 1] &&
                ((text[i] == '=' && text[i + 1] == '=') || (text[i] == '!' && text[i + 1] == '=') ||
                 (text[i] == '<' && (text[i + 1] == '=' || text[i + 1] == '>')) ||
                 (text[i] == '>' && text[i + 1] == '=') || (text[i] == '&' && text[i + 1] == '&') ||
                 (text[i] == '|' && text[i + 1] == '|'))) {
                two[1] = text[i + 1];
                n = 2;
            }
            i += n;
            if (su_push_tok(tok, two, n, SU_TK_OP) != GV3_SU_OK)
                return GV3_SU_CAPACITY;
            continue;
        }
        if (su_digit(text[i]) || (text[i] == '-' && su_digit(text[i + 1]) &&
                                  (tok->n == 0 || tok->kind[tok->n - 1] == SU_TK_OP ||
                                   tok->kind[tok->n - 1] == SU_TK_PUNCT))) {
            u32 start = i;
            if (text[i] == '-')
                i++;
            while (su_digit(text[i]))
                i++;
            if (text[i] == '.' && su_digit(text[i + 1])) {
                i++;
                while (su_digit(text[i]))
                    i++;
            }
            if (su_push_tok(tok, text + start, i - start, SU_TK_NUM) != GV3_SU_OK)
                return GV3_SU_CAPACITY;
            if (!su_parse_i64(tok->t[tok->n - 1], &tok->num[tok->n - 1])) {
                /* Keep dotted quantities as words that fail later if unused. */
                tok->kind[tok->n - 1] = SU_TK_WORD;
            }
            continue;
        }
        if (su_alpha(text[i]) || text[i] == '_') {
            u32 start = i;
            i++;
            while (text[i] && (su_alnum(text[i]) || (text[i] == '-' && su_alpha(text[i + 1]))))
                i++;
            if (su_push_tok(tok, text + start, i - start, SU_TK_WORD) != GV3_SU_OK)
                return GV3_SU_CAPACITY;
            continue;
        }
        return GV3_SU_INVALID;
    }
    return GV3_SU_OK;
}

static void su_mark(SuToks *tok, u32 i)
{
    if (i < tok->n)
        tok->used[i] = 1;
}

static int su_add_ent(Gv3SuParse *out, u32 kind, const char *name)
{
    u32 i;
    if (out->nent >= GV3_SU_MAX_ENT)
        return GV3_SU_CAPACITY;
    for (i = 0; i < out->nent; i++) {
        if (out->ent[i].kind == kind && su_ieq(out->ent[i].name, name))
            return GV3_SU_OK;
    }
    out->ent[out->nent].kind = kind;
    su_copy(out->ent[out->nent].name, GV3_SU_NAME, name);
    out->nent++;
    return GV3_SU_OK;
}

static int su_add_qty(Gv3SuParse *out, i64 value, u32 kind)
{
    if (out->nqty >= GV3_SU_MAX_QTY)
        return GV3_SU_CAPACITY;
    out->qty[out->nqty].kind = kind ? kind : GV3_SU_QTY_COUNT;
    out->qty[out->nqty].flags = 0;
    out->qty[out->nqty].value = value;
    out->nqty++;
    return GV3_SU_OK;
}

static int su_add_rel(Gv3SuParse *out, u32 kind, int a, int b, const char *name)
{
    if (!kind)
        return GV3_SU_OK;
    if (out->nrel >= GV3_SU_MAX_REL)
        return GV3_SU_CAPACITY;
    out->rel[out->nrel].kind = kind;
    out->rel[out->nrel].a = a;
    out->rel[out->nrel].b = b;
    su_copy(out->rel[out->nrel].name, GV3_SU_NAME, name ? name : "");
    out->nrel++;
    return GV3_SU_OK;
}

static u32 su_act_of(const SuToks *tok, u32 intent)
{
    u32 i;
    int qmark = 0, bang = 0;
    if (intent == GV3_SU_INT_CHATTER)
        return GV3_SU_ACT_GREETING;
    for (i = 0; i < tok->n; i++) {
        if (tok->t[i][0] == '?')
            qmark = 1;
        if (tok->t[i][0] == '!')
            bang = 1;
    }
    if (tok->n) {
        if (su_ieq(tok->t[0], "what") || su_ieq(tok->t[0], "how") || su_ieq(tok->t[0], "which") ||
            su_ieq(tok->t[0], "who") || su_ieq(tok->t[0], "when") || su_ieq(tok->t[0], "where") ||
            su_ieq(tok->t[0], "why") || qmark)
            return GV3_SU_ACT_QUERY;
        if (su_ieq(tok->t[0], "compute") || su_ieq(tok->t[0], "calculate") || su_ieq(tok->t[0], "draw") ||
            su_ieq(tok->t[0], "render") || su_ieq(tok->t[0], "paint") || su_ieq(tok->t[0], "write") ||
            su_ieq(tok->t[0], "compile") || su_ieq(tok->t[0], "implement") || su_ieq(tok->t[0], "add") ||
            su_ieq(tok->t[0], "subtract") || su_ieq(tok->t[0], "multiply") ||
            su_ieq(tok->t[0], "divide") || bang)
            return GV3_SU_ACT_COMMAND;
    }
    return GV3_SU_ACT_STATEMENT;
}

static int su_ident_ok(const char *s)
{
    u32 i, n = su_len(s);
    if (!n || n >= SU_TOK_LEN)
        return 0;
    if (!(su_alpha(s[0]) || s[0] == '_'))
        return 0;
    for (i = 1; i < n; i++) {
        if (!su_alnum(s[i]))
            return 0;
    }
    return 1;
}

static int su_bind_slot(const char *prev)
{
    return su_ieq(prev, "variable") || su_ieq(prev, "function") || su_ieq(prev, "named") ||
           su_ieq(prev, "name") || su_ieq(prev, "parameter") || su_ieq(prev, "argument") ||
           su_ieq(prev, "bind") || su_ieq(prev, "binds") || su_ieq(prev, "called") ||
           su_ieq(prev, "procedure") || su_ieq(prev, "method") || su_ieq(prev, "returns") ||
           su_type_name(prev);
}

const char *gv3_sem_understand_intent_name(u32 intent)
{
    if (intent == GV3_SU_INT_ARITH)
        return "arith";
    if (intent == GV3_SU_INT_PROG)
        return "prog";
    if (intent == GV3_SU_INT_VISUAL)
        return "visual";
    if (intent == GV3_SU_INT_CHATTER)
        return "chatter";
    if (intent == GV3_SU_INT_ANALOGY)
        return "analogy";
    if (intent == GV3_SU_INT_CAUSAL)
        return "causal";
    if (intent == GV3_SU_INT_NESTED)
        return "nested";
    return "none";
}

u32 gv3_sem_understand_confidence(const Gv3SuParse *parse)
{
    if (!parse)
        return 0;
    return parse->conf;
}

int gv3_sem_understand_clear(Gv3SuParse *out)
{
    if (!out)
        return GV3_SU_INVALID;
    su_zero(out, sizeof *out);
    return GV3_SU_OK;
}

u64 gv3_sem_understand_fingerprint(const Gv3SuParse *parse)
{
    u64 h = 14695981039346656037ull;
    u32 i, k;
    const u8 *p;
    if (!parse)
        return 0;
    p = (const u8 *)&parse->intent;
    for (k = 0; k < 4; k++) {
        h ^= p[k];
        h *= 1099511628211ull;
    }
    p = (const u8 *)&parse->act;
    for (k = 0; k < 4; k++) {
        h ^= p[k];
        h *= 1099511628211ull;
    }
    p = (const u8 *)&parse->nent;
    for (k = 0; k < 4; k++) {
        h ^= p[k];
        h *= 1099511628211ull;
    }
    p = (const u8 *)&parse->nqty;
    for (k = 0; k < 4; k++) {
        h ^= p[k];
        h *= 1099511628211ull;
    }
    p = (const u8 *)&parse->nrel;
    for (k = 0; k < 4; k++) {
        h ^= p[k];
        h *= 1099511628211ull;
    }
    for (i = 0; i < parse->nent && i < GV3_SU_MAX_ENT; i++) {
        p = (const u8 *)&parse->ent[i].kind;
        for (k = 0; k < 4; k++) {
            h ^= p[k];
            h *= 1099511628211ull;
        }
        for (k = 0; parse->ent[i].name[k]; k++) {
            h ^= (u8)parse->ent[i].name[k];
            h *= 1099511628211ull;
        }
    }
    for (i = 0; i < parse->nqty && i < GV3_SU_MAX_QTY; i++) {
        p = (const u8 *)&parse->qty[i].kind;
        for (k = 0; k < 4; k++) {
            h ^= p[k];
            h *= 1099511628211ull;
        }
        p = (const u8 *)&parse->qty[i].value;
        for (k = 0; k < 8; k++) {
            h ^= p[k];
            h *= 1099511628211ull;
        }
    }
    for (i = 0; i < parse->nrel && i < GV3_SU_MAX_REL; i++) {
        p = (const u8 *)&parse->rel[i].kind;
        for (k = 0; k < 4; k++) {
            h ^= p[k];
            h *= 1099511628211ull;
        }
        p = (const u8 *)&parse->rel[i].a;
        for (k = 0; k < 4; k++) {
            h ^= p[k];
            h *= 1099511628211ull;
        }
        p = (const u8 *)&parse->rel[i].b;
        for (k = 0; k < 4; k++) {
            h ^= p[k];
            h *= 1099511628211ull;
        }
    }
    return h;
}

int gv3_sem_understand_format(const Gv3SuParse *parse, char *out, u32 cap)
{
    u32 n = 0, i;
    char tmp[24];
    if (!parse || !out || cap < 8)
        return GV3_SU_INVALID;
    out[0] = 0;
    if (!su_append(out, cap, &n, "intent="))
        return GV3_SU_CAPACITY;
    if (!su_append(out, cap, &n, gv3_sem_understand_intent_name(parse->intent)))
        return GV3_SU_CAPACITY;
    if (!su_append(out, cap, &n, " act="))
        return GV3_SU_CAPACITY;
    su_i64((i64)parse->act, tmp, sizeof tmp);
    if (!su_append(out, cap, &n, tmp))
        return GV3_SU_CAPACITY;
    if (!su_append(out, cap, &n, " nent="))
        return GV3_SU_CAPACITY;
    su_i64((i64)parse->nent, tmp, sizeof tmp);
    if (!su_append(out, cap, &n, tmp))
        return GV3_SU_CAPACITY;
    if (!su_append(out, cap, &n, " nqty="))
        return GV3_SU_CAPACITY;
    su_i64((i64)parse->nqty, tmp, sizeof tmp);
    if (!su_append(out, cap, &n, tmp))
        return GV3_SU_CAPACITY;
    if (!su_append(out, cap, &n, " nrel="))
        return GV3_SU_CAPACITY;
    su_i64((i64)parse->nrel, tmp, sizeof tmp);
    if (!su_append(out, cap, &n, tmp))
        return GV3_SU_CAPACITY;
    for (i = 0; i < parse->nent && i < GV3_SU_MAX_ENT; i++) {
        if (!su_append(out, cap, &n, " e"))
            return GV3_SU_CAPACITY;
        su_i64((i64)i, tmp, sizeof tmp);
        if (!su_append(out, cap, &n, tmp) || !su_append(out, cap, &n, "=") ||
            !su_append(out, cap, &n, parse->ent[i].name))
            return GV3_SU_CAPACITY;
    }
    for (i = 0; i < parse->nqty && i < GV3_SU_MAX_QTY; i++) {
        if (!su_append(out, cap, &n, " q"))
            return GV3_SU_CAPACITY;
        su_i64((i64)i, tmp, sizeof tmp);
        if (!su_append(out, cap, &n, tmp) || !su_append(out, cap, &n, "="))
            return GV3_SU_CAPACITY;
        su_i64(parse->qty[i].value, tmp, sizeof tmp);
        if (!su_append(out, cap, &n, tmp))
            return GV3_SU_CAPACITY;
    }
    for (i = 0; i < parse->nrel && i < GV3_SU_MAX_REL; i++) {
        if (!su_append(out, cap, &n, " r"))
            return GV3_SU_CAPACITY;
        su_i64((i64)i, tmp, sizeof tmp);
        if (!su_append(out, cap, &n, tmp) || !su_append(out, cap, &n, "="))
            return GV3_SU_CAPACITY;
        su_i64((i64)parse->rel[i].kind, tmp, sizeof tmp);
        if (!su_append(out, cap, &n, tmp))
            return GV3_SU_CAPACITY;
    }
    return GV3_SU_OK;
}

int gv3_sem_understand_equal(const Gv3SuParse *a, const Gv3SuParse *b)
{
    u32 i;
    if (!a || !b)
        return 0;
    if (a->intent != b->intent || a->act != b->act || a->nent != b->nent || a->nqty != b->nqty ||
        a->nrel != b->nrel || a->parsed != b->parsed)
        return 0;
    for (i = 0; i < a->nent; i++) {
        if (a->ent[i].kind != b->ent[i].kind || !su_ieq(a->ent[i].name, b->ent[i].name))
            return 0;
    }
    for (i = 0; i < a->nqty; i++) {
        if (a->qty[i].kind != b->qty[i].kind || a->qty[i].value != b->qty[i].value)
            return 0;
    }
    for (i = 0; i < a->nrel; i++) {
        if (a->rel[i].kind != b->rel[i].kind || a->rel[i].a != b->rel[i].a || a->rel[i].b != b->rel[i].b)
            return 0;
    }
    return 1;
}

static int su_score(const SuToks *tok, u32 *arith, u32 *prog, u32 *visual, u32 *chatter, u32 *ops,
                    u32 *nums)
{
    u32 i;
    *arith = *prog = *visual = *chatter = *ops = *nums = 0;
    for (i = 0; i < tok->n; i++) {
        if (tok->kind[i] == SU_TK_PUNCT)
            continue;
        if (tok->kind[i] == SU_TK_NUM)
            (*nums)++;
        if (tok->kind[i] == SU_TK_OP) {
            (*ops)++;
            if (tok->t[i][0] == '+' || tok->t[i][0] == '*' || tok->t[i][0] == '/' ||
                tok->t[i][0] == '%' || (tok->t[i][0] == '-' && tok->t[i][1] == 0))
                (*arith)++;
        }
        if (tok->kind[i] != SU_TK_WORD)
            continue;
        if (su_arith_cue(tok->t[i]))
            (*arith)++;
        if (su_prog_cue(tok->t[i]))
            (*prog)++;
        if (su_visual_cue(tok->t[i]) || su_shape_id(tok->t[i]) || su_color_name(tok->t[i]))
            (*visual)++;
        if (su_chatter_cue(tok->t[i]))
            (*chatter)++;
    }
    return GV3_SU_OK;
}

static u32 su_pick_intent(u32 arith, u32 prog, u32 visual, u32 chatter, u32 ops, u32 nums)
{
    u32 strong = 0, pick = GV3_SU_INT_NONE;
    if (arith)
        strong++;
    if (prog)
        strong++;
    if (visual)
        strong++;
    if (chatter)
        strong++;
    if (strong >= 2) {
        u32 best = arith, nbest = 0;
        if (arith >= best) {
            best = arith;
            pick = GV3_SU_INT_ARITH;
        }
        if (prog > best) {
            best = prog;
            pick = GV3_SU_INT_PROG;
        }
        if (visual > best) {
            best = visual;
            pick = GV3_SU_INT_VISUAL;
        }
        if (chatter > best) {
            best = chatter;
            pick = GV3_SU_INT_CHATTER;
        }
        if (arith == best)
            nbest++;
        if (prog == best)
            nbest++;
        if (visual == best)
            nbest++;
        if (chatter == best)
            nbest++;
        if (nbest != 1)
            return 0xFFFFFFFFu; /* conflict */
        /* Require a clear winner: runner-up must be strictly smaller. */
        return pick;
    }
    if (arith)
        return GV3_SU_INT_ARITH;
    if (prog)
        return GV3_SU_INT_PROG;
    if (visual)
        return GV3_SU_INT_VISUAL;
    if (chatter)
        return GV3_SU_INT_CHATTER;
    if (ops && nums)
        return GV3_SU_INT_ARITH;
    if (nums >= 2)
        return GV3_SU_INT_ARITH;
    return GV3_SU_INT_NONE;
}

static int su_fail(Gv3SuParse *out, int rc)
{
    gv3_sem_understand_clear(out);
    return rc;
}

static int su_parse_core(const char *text, Gv3SuParse *out);

int gv3_sem_understand_parse(const char *text, Gv3SuParse *out)
{
    int rc = su_parse_core(text, out);
    if (!out)
        return rc;
    if (rc == GV3_SU_OK) {
        out->ambig = 0;
        out->uncertain = 0;
        out->conf = 1000;
    } else {
        out->ambig = (rc == GV3_SU_CONFLICT) ? 1u : 0u;
        out->uncertain = 1;
        out->conf = 0;
    }
    return rc;
}

static int su_parse_core(const char *text, Gv3SuParse *out)
{
    SuToks tok;
    u32 i, arith, prog, visual, chatter, ops, nums, intent, qkind;
    int rc;
    i64 v;

    if (!out)
        return GV3_SU_INVALID;
    gv3_sem_understand_clear(out);
    if (!text)
        return GV3_SU_INVALID;
    if (su_len(text) >= GV3_SU_MAX_TEXT)
        return GV3_SU_CAPACITY;
    if (!text[0] || su_all_space_or_punct(text) || !su_has_alnum(text))
        return GV3_SU_INVALID;
    if (!su_balanced(text))
        return GV3_SU_INVALID;

    rc = su_tokenize(text, &tok);
    if (rc != GV3_SU_OK)
        return su_fail(out, rc);
    if (!tok.n)
        return su_fail(out, GV3_SU_INVALID);

    su_score(&tok, &arith, &prog, &visual, &chatter, &ops, &nums);
    intent = su_pick_intent(arith, prog, visual, chatter, ops, nums);
    if (intent == GV3_SU_INT_NONE) {
        u32 wi, words = 0, chatty = 1;
        for (wi = 0; wi < tok.n; wi++) {
            if (tok.kind[wi] == SU_TK_PUNCT)
                continue;
            if (tok.kind[wi] != SU_TK_WORD || !su_chatter_ok(tok.t[wi])) {
                chatty = 0;
                break;
            }
            words++;
        }
        if (chatty && words)
            intent = GV3_SU_INT_CHATTER;
    }
    if (intent == 0xFFFFFFFFu)
        return su_fail(out, GV3_SU_CONFLICT);
    if (intent == GV3_SU_INT_NONE)
        return su_fail(out, GV3_SU_UNKNOWN);

    /* Square/cube: if visual intent won, treat as shape; if arith won, treat as power cue. */
    if (intent == GV3_SU_INT_ARITH) {
        for (i = 0; i < tok.n; i++) {
            if (su_ieq(tok.t[i], "square") || su_ieq(tok.t[i], "cube"))
                su_mark(&tok, i);
        }
    }

    out->intent = intent;
    out->act = su_act_of(&tok, intent);

    for (i = 0; i < tok.n; i++) {
        if (tok.used[i])
            continue;
        if (tok.kind[i] == SU_TK_PUNCT) {
            su_mark(&tok, i);
            continue;
        }
        if (tok.kind[i] == SU_TK_NUM) {
            qkind = GV3_SU_QTY_COUNT;
            if (i + 1 < tok.n && su_unit_word(tok.t[i + 1], &qkind))
                su_mark(&tok, i + 1);
            rc = su_add_qty(out, tok.num[i], qkind);
            if (rc != GV3_SU_OK)
                return su_fail(out, rc);
            su_mark(&tok, i);
            continue;
        }
        if (tok.kind[i] == SU_TK_OP) {
            u32 rel = su_rel_word(tok.t[i]);
            if (!rel && tok.t[i][0] == '-')
                rel = GV3_SU_REL_SUB;
            if (!rel)
                return su_fail(out, GV3_SU_UNSUPPORTED);
            rc = su_add_rel(out, rel, out->nqty >= 2 ? (int)out->nqty - 2 : 0,
                            out->nqty >= 1 ? (int)out->nqty - 1 : 0, tok.t[i]);
            if (rc != GV3_SU_OK)
                return su_fail(out, rc);
            su_mark(&tok, i);
            continue;
        }

        /* WORD */
        if (intent == GV3_SU_INT_CHATTER) {
            if (su_chatter_ok(tok.t[i])) {
                if (su_ieq(tok.t[i], "you") || su_ieq(tok.t[i], "friend")) {
                    rc = su_add_ent(out, GV3_SU_ENT_PARTY, tok.t[i]);
                    if (rc != GV3_SU_OK)
                        return su_fail(out, rc);
                }
                su_mark(&tok, i);
                continue;
            }
            return su_fail(out, GV3_SU_UNSUPPORTED);
        }

        if (intent == GV3_SU_INT_VISUAL) {
            if (su_shape_id(tok.t[i])) {
                rc = su_add_ent(out, GV3_SU_ENT_SHAPE, tok.t[i]);
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
                su_mark(&tok, i);
                continue;
            }
            if (su_color_name(tok.t[i])) {
                rc = su_add_ent(out, GV3_SU_ENT_COLOR, tok.t[i]);
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
                su_mark(&tok, i);
                continue;
            }
            if (su_ieq(tok.t[i], "left") && i + 1 < tok.n && su_ieq(tok.t[i + 1], "of")) {
                rc = su_add_rel(out, GV3_SU_REL_LEFT_OF, 0, out->nent > 1 ? 1 : 0, "left_of");
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
                su_mark(&tok, i);
                su_mark(&tok, i + 1);
                continue;
            }
            if (su_ieq(tok.t[i], "right") && i + 1 < tok.n && su_ieq(tok.t[i + 1], "of")) {
                rc = su_add_rel(out, GV3_SU_REL_RIGHT_OF, 0, out->nent > 1 ? 1 : 0, "right_of");
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
                su_mark(&tok, i);
                su_mark(&tok, i + 1);
                continue;
            }
            if (su_ieq(tok.t[i], "above") || su_ieq(tok.t[i], "over")) {
                rc = su_add_rel(out, GV3_SU_REL_ABOVE, 0, out->nent > 1 ? 1 : 0, "above");
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
                su_mark(&tok, i);
                continue;
            }
            if (su_ieq(tok.t[i], "below") || su_ieq(tok.t[i], "under")) {
                rc = su_add_rel(out, GV3_SU_REL_BELOW, 0, out->nent > 1 ? 1 : 0, "below");
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
                su_mark(&tok, i);
                continue;
            }
            if (su_ieq(tok.t[i], "inside") || su_ieq(tok.t[i], "within")) {
                rc = su_add_rel(out, GV3_SU_REL_INSIDE, 0, out->nent > 1 ? 1 : 0, "inside");
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
                su_mark(&tok, i);
                continue;
            }
        }

        if (su_arith_cue(tok.t[i]) || su_prog_cue(tok.t[i]) || su_visual_cue(tok.t[i]) ||
            su_chatter_cue(tok.t[i])) {
            u32 rel = su_rel_word(tok.t[i]);
            if (rel) {
                rc = su_add_rel(out, rel, out->nqty >= 2 ? (int)out->nqty - 2 : 0,
                                out->nqty >= 1 ? (int)out->nqty - 1 : 0, tok.t[i]);
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
            }
            if (su_type_name(tok.t[i])) {
                rc = su_add_ent(out, GV3_SU_ENT_TYPE, tok.t[i]);
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
            }
            if (su_ieq(tok.t[i], "function") || su_ieq(tok.t[i], "procedure") ||
                su_ieq(tok.t[i], "method")) {
                rc = su_add_ent(out, GV3_SU_ENT_FUNC, tok.t[i]);
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
            }
            su_mark(&tok, i);
            continue;
        }

        if (su_rel_word(tok.t[i])) {
            u32 rel = su_rel_word(tok.t[i]);
            rc = su_add_rel(out, rel, 0, 0, tok.t[i]);
            if (rc != GV3_SU_OK)
                return su_fail(out, rc);
            su_mark(&tok, i);
            continue;
        }

        if ((su_ieq(tok.t[i], "less") || su_ieq(tok.t[i], "greater")) && i + 1 < tok.n &&
            su_ieq(tok.t[i + 1], "than")) {
            rc = su_add_rel(out, su_ieq(tok.t[i], "less") ? GV3_SU_REL_LT : GV3_SU_REL_GT, 0, 0,
                            tok.t[i]);
            if (rc != GV3_SU_OK)
                return su_fail(out, rc);
            su_mark(&tok, i);
            su_mark(&tok, i + 1);
            continue;
        }

        if (su_ieq(tok.t[i], "many") || su_ieq(tok.t[i], "count")) {
            su_mark(&tok, i);
            continue;
        }

        /* Counted noun: "how many apples" / "three boxes" */
        if (intent == GV3_SU_INT_ARITH && su_ident_ok(tok.t[i]) && !su_stopword(tok.t[i])) {
            int counted = 0;
            if (i && tok.kind[i - 1] == SU_TK_NUM)
                counted = 1;
            if (i && (su_ieq(tok.t[i - 1], "many") || su_ieq(tok.t[i - 1], "count")))
                counted = 1;
            if (counted) {
                rc = su_add_ent(out, GV3_SU_ENT_NOUN, tok.t[i]);
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
                su_mark(&tok, i);
                continue;
            }
        }

        if (intent == GV3_SU_INT_PROG && su_ident_ok(tok.t[i]) &&
            (!su_stopword(tok.t[i]) || su_ieq(tok.t[i], "i"))) {
            int bound = 0;
            if (i && su_bind_slot(tok.t[i - 1]))
                bound = 1;
            if (su_len(tok.t[i]) <= 2)
                bound = 1;
            if (i + 1 < tok.n && tok.kind[i + 1] == SU_TK_OP && tok.t[i + 1][0] == '=')
                bound = 1;
            if (bound) {
                rc = su_add_ent(out, su_type_name(tok.t[i]) ? GV3_SU_ENT_TYPE : GV3_SU_ENT_IDENT,
                                tok.t[i]);
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
                su_mark(&tok, i);
                continue;
            }
        }

        if (su_stopword(tok.t[i])) {
            if (su_ieq(tok.t[i], "of") && intent != GV3_SU_INT_CHATTER) {
                rc = su_add_rel(out, GV3_SU_REL_OF, 0, 0, "of");
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
            }
            if (su_ieq(tok.t[i], "with") && intent != GV3_SU_INT_CHATTER) {
                rc = su_add_rel(out, GV3_SU_REL_WITH, 0, 0, "with");
                if (rc != GV3_SU_OK)
                    return su_fail(out, rc);
            }
            su_mark(&tok, i);
            continue;
        }

        if (su_unit_word(tok.t[i], &qkind)) {
            su_mark(&tok, i);
            continue;
        }

        /* Word numbers already handled if tokenizer classified them. Recheck. */
        if (su_word_num(tok.t[i], &v)) {
            rc = su_add_qty(out, v, GV3_SU_QTY_COUNT);
            if (rc != GV3_SU_OK)
                return su_fail(out, rc);
            su_mark(&tok, i);
            continue;
        }

        return su_fail(out, GV3_SU_UNSUPPORTED);
    }

    /* Trailing operator without a following quantity is malformed arithmetic. */
    if (intent == GV3_SU_INT_ARITH && tok.n) {
        u32 last = tok.n - 1;
        while (last && tok.kind[last] == SU_TK_PUNCT)
            last--;
        if (tok.kind[last] == SU_TK_OP)
            return su_fail(out, GV3_SU_INVALID);
        if (!out->nqty && !ops)
            return su_fail(out, GV3_SU_UNKNOWN);
    }

    if (intent == GV3_SU_INT_VISUAL && !out->nent && !out->nqty)
        return su_fail(out, GV3_SU_UNKNOWN);
    if (intent == GV3_SU_INT_PROG && !out->nent && !out->nqty && !prog)
        return su_fail(out, GV3_SU_UNKNOWN);
    if (intent == GV3_SU_INT_CHATTER && !chatter) {
        u32 wi, words = 0;
        for (wi = 0; wi < tok.n; wi++) {
            if (tok.kind[wi] == SU_TK_WORD)
                words++;
        }
        if (!words)
            return su_fail(out, GV3_SU_UNKNOWN);
    }

    for (i = 0; i < tok.n; i++) {
        if (!tok.used[i]) {
            out->leftover++;
            return su_fail(out, GV3_SU_UNSUPPORTED);
        }
    }

    out->leftover = 0;
    out->parsed = 1;
    out->fingerprint = gv3_sem_understand_fingerprint(out);
    if (gv3_sem_understand_format(out, out->canon, GV3_SU_CANON) != GV3_SU_OK)
        out->canon[0] = 0;
    return GV3_SU_OK;
}

static int su_find_or_split(const char *text, u32 *at, u32 *skip)
{
    u32 i, n;
    if (!text || !at || !skip)
        return 0;
    n = su_len(text);
    for (i = 0; i + 3 < n; i++) {
        char a = su_low(text[i]);
        char b = su_low(text[i + 1]);
        char c = su_low(text[i + 2]);
        int left_ok = (i == 0) || su_space(text[i - 1]) || su_punctch(text[i - 1]);
        int right_ok = su_space(text[i + 3]) || text[i + 3] == 0 || su_punctch(text[i + 3]);
        if (left_ok && a == ' ' && b == 'o' && c == 'r' && right_ok) {
            *at = i;
            *skip = 4;
            return 1;
        }
        if (left_ok && a == 'o' && b == 'r' && (su_space(text[i + 2]) || text[i + 2] == 0) &&
            (i == 0 || su_space(text[i - 1]))) {
            *at = i;
            *skip = 2;
            return 1;
        }
    }
    return 0;
}

static void su_copy_range(char *d, u32 cap, const char *s, u32 a, u32 b)
{
    u32 n = 0;
    if (!d || !cap)
        return;
    d[0] = 0;
    if (!s)
        return;
    while (a < b && s[a] && n + 1 < cap)
        d[n++] = s[a++];
    d[n] = 0;
}

static int su_is_analogy_text(const char *text)
{
    SuToks tok;
    u32 i, isto = 0, as = 0;
    if (su_tokenize(text, &tok) != GV3_SU_OK)
        return 0;
    for (i = 0; i + 1 < tok.n; i++) {
        if (su_ieq(tok.t[i], "is") && su_ieq(tok.t[i + 1], "to"))
            isto++;
    }
    for (i = 0; i < tok.n; i++) {
        if (su_ieq(tok.t[i], "as"))
            as++;
    }
    return isto >= 1 && as >= 1;
}

static int su_is_causal_text(const char *text)
{
    SuToks tok;
    u32 i;
    if (su_tokenize(text, &tok) != GV3_SU_OK)
        return 0;
    for (i = 0; i < tok.n; i++) {
        if (su_ieq(tok.t[i], "causes") || su_ieq(tok.t[i], "cause") || su_ieq(tok.t[i], "because") ||
            su_ieq(tok.t[i], "counterfactual") || su_ieq(tok.t[i], "occurred"))
            return 1;
        if (su_ieq(tok.t[i], "had") && i + 1 < tok.n && su_ieq(tok.t[i + 1], "not"))
            return 1;
    }
    return 0;
}

static int su_is_nested_text(const char *text)
{
    SuToks tok;
    u32 i, ops = 0, of = 0;
    if (su_tokenize(text, &tok) != GV3_SU_OK)
        return 0;
    for (i = 0; i < tok.n; i++) {
        if (su_ieq(tok.t[i], "sum") || su_ieq(tok.t[i], "product") || su_ieq(tok.t[i], "difference") ||
            su_ieq(tok.t[i], "quotient"))
            ops++;
        if (su_ieq(tok.t[i], "of"))
            of++;
    }
    return ops >= 2 && of >= 1;
}

static int su_fill_struct_intent(const char *text, Gv3SuParse *out, u32 intent)
{
    SuToks tok;
    u32 i;
    int rc;
    i64 v;
    gv3_sem_understand_clear(out);
    rc = su_tokenize(text, &tok);
    if (rc != GV3_SU_OK)
        return rc;
    out->intent = intent;
    out->act = GV3_SU_ACT_QUERY;
    for (i = 0; i < tok.n; i++) {
        if (tok.kind[i] == SU_TK_PUNCT)
            continue;
        if (tok.kind[i] == SU_TK_NUM || su_word_num(tok.t[i], &v)) {
            if (tok.kind[i] != SU_TK_NUM)
                su_word_num(tok.t[i], &v);
            else
                v = tok.num[i];
            rc = su_add_qty(out, v, GV3_SU_QTY_COUNT);
            if (rc != GV3_SU_OK)
                return su_fail(out, rc);
            continue;
        }
        if (tok.kind[i] != SU_TK_WORD)
            continue;
        if (su_stopword(tok.t[i]) || su_ieq(tok.t[i], "is") || su_ieq(tok.t[i], "to") ||
            su_ieq(tok.t[i], "as") || su_ieq(tok.t[i], "causes") || su_ieq(tok.t[i], "cause") ||
            su_ieq(tok.t[i], "because") || su_ieq(tok.t[i], "had") || su_ieq(tok.t[i], "not") ||
            su_ieq(tok.t[i], "occurred") || su_ieq(tok.t[i], "still") || su_ieq(tok.t[i], "hold") ||
            su_ieq(tok.t[i], "holds") || su_ieq(tok.t[i], "would") || su_ieq(tok.t[i], "true") ||
            su_ieq(tok.t[i], "false") || su_ieq(tok.t[i], "observed") || su_ieq(tok.t[i], "what") ||
            su_ieq(tok.t[i], "sum") || su_ieq(tok.t[i], "product") || su_ieq(tok.t[i], "difference") ||
            su_ieq(tok.t[i], "quotient"))
            continue;
        if (su_ident_ok(tok.t[i])) {
            rc = su_add_ent(out, GV3_SU_ENT_NOUN, tok.t[i]);
            if (rc != GV3_SU_OK)
                return su_fail(out, rc);
        }
    }
    if (intent == GV3_SU_INT_ANALOGY && out->nent < 3 && out->nqty < 3)
        return su_fail(out, GV3_SU_UNKNOWN);
    if (intent == GV3_SU_INT_CAUSAL && out->nent < 1)
        return su_fail(out, GV3_SU_UNKNOWN);
    out->parsed = 1;
    out->leftover = 0;
    out->ambig = 0;
    out->uncertain = 0;
    out->conf = 850;
    out->fingerprint = gv3_sem_understand_fingerprint(out);
    if (gv3_sem_understand_format(out, out->canon, GV3_SU_CANON) != GV3_SU_OK)
        out->canon[0] = 0;
    return GV3_SU_OK;
}

int gv3_sem_understand_parse_calibrated(const char *text, Gv3SuParse *out)
{
    char left[GV3_SU_MAX_TEXT];
    char right[GV3_SU_MAX_TEXT];
    Gv3SuParse a, b;
    u32 at = 0, skip = 0, n;
    int rca, rcb, rc;

    if (!out)
        return GV3_SU_INVALID;
    gv3_sem_understand_clear(out);
    if (!text)
        return GV3_SU_INVALID;

    if (su_find_or_split(text, &at, &skip)) {
        n = su_len(text);
        su_copy_range(left, sizeof left, text, 0, at);
        su_copy_range(right, sizeof right, text, at + skip, n);
        rca = su_parse_core(left, &a);
        rcb = su_parse_core(right, &b);
        if (rca != GV3_SU_OK) {
            if (su_is_analogy_text(left))
                rca = su_fill_struct_intent(left, &a, GV3_SU_INT_ANALOGY);
            else if (su_is_causal_text(left))
                rca = su_fill_struct_intent(left, &a, GV3_SU_INT_CAUSAL);
            else if (su_is_nested_text(left))
                rca = su_fill_struct_intent(left, &a, GV3_SU_INT_NESTED);
        }
        if (rcb != GV3_SU_OK) {
            if (su_is_analogy_text(right))
                rcb = su_fill_struct_intent(right, &b, GV3_SU_INT_ANALOGY);
            else if (su_is_causal_text(right))
                rcb = su_fill_struct_intent(right, &b, GV3_SU_INT_CAUSAL);
            else if (su_is_nested_text(right))
                rcb = su_fill_struct_intent(right, &b, GV3_SU_INT_NESTED);
        }
        if (rca == GV3_SU_OK && rcb == GV3_SU_OK && !gv3_sem_understand_equal(&a, &b)) {
            out->ambig = 1;
            out->uncertain = 1;
            out->conf = 250;
            out->intent = GV3_SU_INT_NONE;
            return GV3_SU_AMBIGUOUS;
        }
        if (rca == GV3_SU_OK && rcb != GV3_SU_OK) {
            out->ambig = 1;
            out->uncertain = 1;
            out->conf = 200;
            return GV3_SU_AMBIGUOUS;
        }
        if (rcb == GV3_SU_OK && rca != GV3_SU_OK) {
            out->ambig = 1;
            out->uncertain = 1;
            out->conf = 200;
            return GV3_SU_AMBIGUOUS;
        }
    }

    rc = su_parse_core(text, out);
    if (rc == GV3_SU_OK) {
        if (su_is_nested_text(text)) {
            out->intent = GV3_SU_INT_NESTED;
            out->conf = 800;
        } else if (su_is_analogy_text(text)) {
            out->intent = GV3_SU_INT_ANALOGY;
            out->conf = 800;
        } else if (su_is_causal_text(text) && out->intent == GV3_SU_INT_NONE) {
            out->intent = GV3_SU_INT_CAUSAL;
            out->conf = 800;
        } else {
            out->conf = 1000;
        }
        out->ambig = 0;
        out->uncertain = 0;
        out->fingerprint = gv3_sem_understand_fingerprint(out);
        return GV3_SU_OK;
    }
    if (rc == GV3_SU_CONFLICT) {
        out->ambig = 1;
        out->uncertain = 1;
        out->conf = 0;
        return GV3_SU_AMBIGUOUS;
    }
    if (su_is_analogy_text(text))
        return su_fill_struct_intent(text, out, GV3_SU_INT_ANALOGY);
    if (su_is_causal_text(text))
        return su_fill_struct_intent(text, out, GV3_SU_INT_CAUSAL);
    if (su_is_nested_text(text))
        return su_fill_struct_intent(text, out, GV3_SU_INT_NESTED);

    out->uncertain = 1;
    out->conf = 0;
    return rc;
}
