/* Propose a declarative correction from a classified failure. */
#include "gv3_correct.h"

int gv3_rule_propose(const char *cls, char *rule, u32 cap) {
    const char *r = "none";
    u32 i = 0;
    if (!rule || cap < 8) return 0;
    if (cls && gv_eq(cls, "incorrect-interpretation")) r = "percent(x,p)=(x*p)/100";
    else if (cls && gv_eq(cls, "incomplete-answer")) r = "aggregate=sum(qty*rate)*unit_cost";
    else if (cls && gv_eq(cls, "missing-knowledge")) r = "acquire-missing-relation";
    while (r[i] && i + 1 < cap) { rule[i] = r[i]; i++; }
    rule[i] = 0;
    return r[0] != 'n';
}
