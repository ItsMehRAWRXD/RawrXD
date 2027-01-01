/* Independent BigDaddyG2 BD12 held-out scorer. Kernel32 only, no CRT. */
#include "gv3_bd_eval.h"

u32 gv3_bd_eval_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

char gv3_bd_eval_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

int gv3_bd_eval_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

int gv3_bd_eval_contains(const char *hay, const char *needle)
{
    u32 i, j;
    if (!hay || !needle || !needle[0])
        return 0;
    for (i = 0; hay[i]; i++) {
        for (j = 0; needle[j] && hay[i + j] == needle[j]; j++) {
        }
        if (!needle[j])
            return 1;
    }
    return 0;
}

int gv3_bd_eval_contains_i(const char *hay, const char *needle)
{
    u32 i, j;
    if (!hay || !needle || !needle[0])
        return 0;
    for (i = 0; hay[i]; i++) {
        for (j = 0; needle[j] && gv3_bd_eval_low(hay[i + j]) == gv3_bd_eval_low(needle[j]); j++) {
        }
        if (!needle[j])
            return 1;
    }
    return 0;
}

static int copy_tok(const char *s, char *out, u32 cap)
{
    u32 n = 0;
    if (!s || !out || cap < 2)
        return 0;
    while (*s == ' ' || *s == '\t')
        s++;
    while (*s && *s != '\r' && *s != '\n' && *s != ' ' && n + 1 < cap)
        out[n++] = *s++;
    out[n] = 0;
    return n != 0;
}

int gv3_bd_eval_line_value(const char *text, const char *key, char *out, u32 cap)
{
    u32 klen, i;
    if (out && cap)
        out[0] = 0;
    if (!text || !key || !out || cap < 2)
        return GV3_BD_EVAL_INVALID;
    klen = gv3_bd_eval_len(key);
    for (i = 0; text[i]; i++) {
        u32 k;
        if (i && text[i - 1] != '\n')
            continue;
        for (k = 0; k < klen && text[i + k] == key[k]; k++) {
        }
        if (k == klen && copy_tok(text + i + klen, out, cap))
            return GV3_BD_EVAL_OK;
    }
    return GV3_BD_EVAL_MISS;
}

int gv3_bd_eval_decision_accept(const char *text)
{
    char v[32];
    if (gv3_bd_eval_line_value(text, "decision ", v, sizeof v) != GV3_BD_EVAL_OK)
        return 0;
    return gv3_bd_eval_eq(v, "accept");
}

int gv3_bd_eval_decision_abstain(const char *text)
{
    char v[32];
    if (gv3_bd_eval_line_value(text, "decision ", v, sizeof v) != GV3_BD_EVAL_OK)
        return 0;
    return gv3_bd_eval_eq(v, "abstain");
}

int gv3_bd_eval_answer_token(const char *text, char *out, u32 cap)
{
    if (out && cap)
        out[0] = 0;
    if (!text || !out || cap < 2)
        return GV3_BD_EVAL_INVALID;
    if (gv3_bd_eval_line_value(text, "final_answer ", out, cap) == GV3_BD_EVAL_OK)
        return GV3_BD_EVAL_OK;
    if (gv3_bd_eval_line_value(text, "answer ", out, cap) == GV3_BD_EVAL_OK)
        return GV3_BD_EVAL_OK;
    if (gv3_bd_eval_line_value(text, "RESULT=", out, cap) == GV3_BD_EVAL_OK)
        return GV3_BD_EVAL_OK;
    if (gv3_bd_eval_line_value(text, "value ", out, cap) == GV3_BD_EVAL_OK)
        return GV3_BD_EVAL_OK;
    return GV3_BD_EVAL_MISS;
}

int gv3_bd_eval_exact_answer(const char *text, const char *expect)
{
    char got[64];
    if (!text || !expect)
        return 0;
    if (gv3_bd_eval_answer_token(text, got, sizeof got) != GV3_BD_EVAL_OK)
        return 0;
    return gv3_bd_eval_eq(got, expect);
}

int gv3_bd_eval_u64_line(const char *text, const char *key, u64 *out)
{
    char v[32];
    u32 i;
    u64 n = 0;
    if (out)
        *out = 0;
    if (!text || !key || !out)
        return GV3_BD_EVAL_INVALID;
    if (gv3_bd_eval_line_value(text, key, v, sizeof v) != GV3_BD_EVAL_OK)
        return GV3_BD_EVAL_MISS;
    for (i = 0; v[i]; i++) {
        if (v[i] < '0' || v[i] > '9')
            return GV3_BD_EVAL_MISS;
        n = n * 10ull + (u64)(v[i] - '0');
    }
    *out = n;
    return GV3_BD_EVAL_OK;
}

u64 gv3_bd_eval_fnv1a64(const void *p, u64 n)
{
    const unsigned char *b = (const unsigned char *)p;
    u64 h = 0xCBF29CE484222325ull;
    if (!p && n)
        return 0;
    while (n--) {
        h ^= *b++;
        h *= 0x100000001B3ull;
    }
    return h;
}
