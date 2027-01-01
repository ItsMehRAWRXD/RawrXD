/* Re-evaluate a previously answered question after a correction. */
#include "gv3_correct.h"
#include "gv3_sem.h"

int gv3_regression_check(const char *question, i64 expect, i64 *got) {
    i64 value = 0; char trace[64];
    if (got) *got = 0;
    if (!question) return 0;
    if (gv3_compose_question(question, &value, trace, sizeof trace) != SEM_OK) return 0;
    if (got) *got = value;
    return value == expect;
}
