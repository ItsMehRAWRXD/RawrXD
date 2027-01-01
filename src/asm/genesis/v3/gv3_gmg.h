/* Genesis Manifestation Generator. Kernel32 only, no CRT.
   Orchestrates existing subsystem interfaces through the capability
   lifecycle. Does not implement GSR, ULANG, 1111X, VSELF, CUSE, or MINIMAP.
   Fail closed on missing knowledge, unverified results, and disabled
   providers. Isolated PASS is not Mind completion. */
#ifndef GV3_GMG_H
#define GV3_GMG_H
#include "gv3.h"

enum {
    GMG_OK = 1,
    GMG_GAP = 0,
    GMG_INVALID = -1,
    GMG_CAPACITY = -2,
    GMG_REJECT = -3,
    GMG_MISSING = -4,
    GMG_UNVERIFIED = -5
};

enum {
    GMG_DOM_NONE = 0,
    GMG_DOM_PROG = 1,
    GMG_DOM_MATH = 2,
    GMG_DOM_VISUAL = 3
};

enum {
    GMG_NAME = 32,
    GMG_SPEC = 2048,
    GMG_WHY = 160,
    GMG_REPLY = 4096,
    GMG_PATH = 260,
    GMG_HOLD = 16,
    GMG_OBS = 16
};

typedef struct {
    int status;
    u32 accepted;
    u32 verified;
    u32 retained;
    u32 reloaded;
    u32 missing;
    u32 acquired;
    u32 composed;
    u32 reconstructed;
    u32 rejected;
    u32 providers_off;
    u32 domain;
    i64 result;
    u32 have_result;
    char name[GMG_NAME];
    char principle[GMG_NAME];
    char why[GMG_WHY];
    char program[GMG_SPEC];
    char sha256[65];
} GmgResult;

int gv3_gmg_bind(const wchar_t *root);
int gv3_gmg_run(const char *spec, GmgResult *out);
int gv3_gmg_reload(const char *name, GmgResult *out);
int gv3_gmg_ask(const char *name, const char *query, GmgResult *out);
int gv3_gmg_status(char *out, u32 cap);
int gv3_gmg_format(const GmgResult *r, char *out, u32 cap);
int gv3_gmg_mind(const wchar_t *root, const char *args, char *reply, u32 cap);

#endif
