/* Report architectural gaps that existing primitives cannot close. */
#include "gv3_correct.h"
#include "gv3_domain.h"

u32 gv3_gap_report(const char *question, char *out, u32 cap) {
    GvDomain d; u32 n = 0;
    if (!out || cap < 16) return 0;
    out[0] = 0;
    if (!gv3_domain_identify(question, &d)) return 0;
    {
        const char *p = "DOMAIN=";
        while (*p && n + 1 < cap) out[n++] = *p++;
        p = d.id; while (*p && n + 1 < cap) out[n++] = *p++;
        p = "\nMISSING_FOUNDATIONS="; while (*p && n + 1 < cap) out[n++] = *p++;
        p = d.missing; while (*p && n + 1 < cap) out[n++] = *p++;
        p = "\nDIGEST_COORDINATOR=OUTSTANDING\n1111X=NOT_DEMONSTRATED\nFRONTIER_PERFORMANCE=UNMEASURED\n";
        while (*p && n + 1 < cap) out[n++] = *p++;
        out[n] = 0;
    }
    return n;
}
