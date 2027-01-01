/* Localize the reasoning operation that produced a classified failure. */
#include "gv3_correct.h"

int gv3_credit_localize(const char *cls, const char *question, char *op, u32 cap) {
    const char *name = "compose";
    u32 i = 0;
    if (!op || cap < 8) return 0;
    if (cls && gv_eq(cls, "incorrect-interpretation")) name = "percent-normalize";
    else if (cls && gv_eq(cls, "incomplete-answer")) name = "dependent-aggregate";
    else if (question) {
        const char *p = question;
        while (*p) {
            if ((*p == 'p' || *p == 'P') && (p[1] == 'e' || p[1] == 'E')) { name = "percent-normalize"; break; }
            p++;
        }
    }
    while (name[i] && i + 1 < cap) { op[i] = name[i]; i++; }
    op[i] = 0;
    return 1;
}
