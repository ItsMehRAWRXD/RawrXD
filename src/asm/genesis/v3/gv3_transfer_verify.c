/* Independently evaluate a candidate rule on supplied examples. */
#include "gv3_correct.h"
#include "gv3_sem.h"

static int parse_i(const char **p, i64 *out) {
    i64 v = 0; int any = 0, neg = 0;
    while (**p == ' ' || **p == '=' || **p == ':' || **p == ',') (*p)++;
    if (**p == '-') { neg = 1; (*p)++; }
    while (**p >= '0' && **p <= '9') { any = 1; v = v * 10 + (**p - '0'); (*p)++; }
    if (!any) return 0;
    *out = neg ? -v : v;
    return 1;
}

int gv3_transfer_verify(const char *rule, const char *examples, u32 *ok, u32 *bad) {
    const char *p = examples; u32 good = 0, fail = 0;
    int percent = rule && rule[0] == 'p';
    if (ok) *ok = 0;
    if (bad) *bad = 0;
    if (!examples) return 0;
    while (*p) {
        i64 x = 0, pct = 0, expect = 0, got = 0;
        while (*p == ' ' || *p == '|' || *p == ';') p++;
        if (!*p) break;
        if (!parse_i(&p, &x) || !parse_i(&p, &pct) || !parse_i(&p, &expect)) { fail++; break; }
        if (percent) {
            if ((x * pct) % 100) fail++;
            else {
                got = (x * pct) / 100;
                if (got == expect) good++; else fail++;
            }
        } else fail++;
    }
    if (ok) *ok = good;
    if (bad) *bad = fail;
    return good >= 2 && fail == 0;
}
