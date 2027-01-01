/* Classify reasoning failures from expected and observed results. */
#include "gv3_correct.h"
#include "gv3_sem.h"

static int hasi(const char *s, const char *p) {
    u32 i, j;
    if (!s || !p) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j]; j++) {
            char a = s[i + j], b = p[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
        }
        if (!p[j]) return 1;
        if (!s[i + j]) break;
    }
    return 0;
}

int gv3_error_classify(i64 expected, i64 observed, const char *question, char *cls, u32 cap) {
    const char *name = "incorrect-calculation";
    if (!cls || cap < 8) return 0;
    if (expected == observed) name = "none";
    else if (observed == 0 && expected != 0) name = "incomplete-answer";
    else if (expected && observed == expected * 100) name = "incorrect-interpretation";
    else if (hasi(question, "percent") && observed == expected * 100) name = "incorrect-interpretation";
    else if (hasi(question, "spend") || hasi(question, "require")) name = "incomplete-answer";
    else if (hasi(question, "missing") || hasi(question, "unknown")) name = "missing-knowledge";
    {
        u32 i = 0;
        while (name[i] && i + 1 < cap) { cls[i] = name[i]; i++; }
        cls[i] = 0;
    }
    return 1;
}
