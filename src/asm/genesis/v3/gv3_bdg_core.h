/* Isolated native six-primitive intelligence loop.
   UNDERSTAND -> ACTIVATE -> OBTAIN/KNOW/CREATE -> VERIFY fail->RELAY
   -> RETAIN -> RESPOND.

   Kernel32 only, no CRT. This module is a dispatcher over bound Genesis
   surfaces. It does not store a second knowledge system and does not
   evaluate arithmetic, retrieve facts, or parse language by itself.

   A compact dispatcher cannot claim language intelligence. Missing or
   unbound capabilities abstain. Teachers stay disabled. Isolated PASS is
   not Mind completion, CMake wiring, or a frontier score.
*/
#ifndef GV3_BDG_CORE_H
#define GV3_BDG_CORE_H
#include "gv3.h"

enum {
    BDG_OK = 1,
    BDG_ABSTAIN = 0,
    BDG_INVALID = -1,
    BDG_CAPACITY = -2,
    BDG_MISSING = -3,
    BDG_UNVERIFIED = -4,
    BDG_CONFLICT = -5,
    BDG_NOT_WIRED = -6,
    BDG_RELAY = -7
};

enum {
    BDG_REQ = 384,
    BDG_ANS = 256,
    BDG_WHY = 160,
    BDG_CANON = 512,
    BDG_TRACE = 1024,
    BDG_NAME = 32
};

enum {
    BDG_INT_NONE = 0,
    BDG_INT_ARITH = 1,
    BDG_INT_FACT = 2,
    BDG_INT_PROG = 3,
    BDG_INT_VISUAL = 4,
    BDG_INT_CHATTER = 5,
    BDG_INT_OTHER = 6
};

enum {
    BDG_ACT_NONE = 0,
    BDG_ACT_CREATE = 1,
    BDG_ACT_OBTAIN = 2,
    BDG_ACT_ABSTAIN = 3
};

typedef struct {
    int rc;
    u32 intent;
    u32 conf;
    char canon[BDG_CANON];
} BdgUnderstand;

typedef struct {
    int understand_rc;
    int activate_rc;
    int obtain_rc;
    int know_rc;
    int create_rc;
    int verify_rc;
    int relay_rc;
    int retain_rc;
    int respond_rc;
    int accepted;
    int retained;
    u32 intent;
    u32 activated;
    char understand[BDG_CANON];
    char obtained[BDG_ANS];
    char created[BDG_ANS];
    char answer[BDG_ANS];
    char why[BDG_WHY];
    char stages[BDG_TRACE];
} BdgTrace;

typedef int (*BdgUnderstandFn)(const char *req, BdgUnderstand *out);
typedef int (*BdgObtainFn)(const char *req, char *out, u32 cap);
typedef int (*BdgKnowFn)(const char *req, char *out, u32 cap);
typedef int (*BdgCreateFn)(const char *req, const BdgUnderstand *u, char *out, u32 cap);
typedef int (*BdgVerifyFn)(const char *req, const char *ans, u32 intent);
typedef int (*BdgRetainFn)(const char *req, const char *ans, u32 intent);
typedef int (*BdgRelayFn)(const char *req, const char *why);
typedef int (*BdgGsrLookupFn)(const char *name);
typedef int (*BdgTeacherFn)(const char *prompt, char *out, u32 cap);

int gv3_bdg_core_init(void);
int gv3_bdg_core_reset(void);
int gv3_bdg_core_unbind(void);

int gv3_bdg_core_bind_understand(BdgUnderstandFn fn);
int gv3_bdg_core_bind_obtain(BdgObtainFn fn);
int gv3_bdg_core_bind_know(BdgKnowFn fn);
int gv3_bdg_core_bind_create(BdgCreateFn fn);
int gv3_bdg_core_bind_verify(BdgVerifyFn fn);
int gv3_bdg_core_bind_retain(BdgRetainFn fn);
int gv3_bdg_core_bind_relay(BdgRelayFn fn);
int gv3_bdg_core_bind_gsr(BdgGsrLookupFn fn);
int gv3_bdg_core_bind_teacher(BdgTeacherFn fn);

int gv3_bdg_core_teachers_disable(void);
int gv3_bdg_core_teachers_available(void);
u32 gv3_bdg_core_teacher_calls(void);
u32 gv3_bdg_core_teacher_calls_during_inference(void);

int gv3_bdg_core_run(const char *req, BdgTrace *tr);
int gv3_bdg_core_ask(const char *req, char *answer, u32 cap);
int gv3_bdg_core_verify(const char *req, const char *answer, u32 intent);

u32 gv3_bdg_core_retain_count(void);
int gv3_bdg_core_language_intelligence_claimed(void);
int gv3_bdg_core_ollama_used(void);
int gv3_bdg_core_cloud_used(void);
int gv3_bdg_core_mind_wired(void);
u32 gv3_bdg_core_bind_report(char *out, u32 cap);

#endif
