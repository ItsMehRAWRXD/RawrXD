/* Genesis-side HexMag orchestration adapter.
 * Kernel32-only. HexMag MASM remains the orchestration authority.
 * This module does not schedule, spawn threads, or own a second work queue.
 * Mind / CLI are not wired; parent CMake must list these sources before
 * rawrxd_genesis_v3 can link them.
 */
#ifndef GV3_HEXMAG_ORCH_H
#define GV3_HEXMAG_ORCH_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long ghx_u64;
typedef unsigned int ghx_u32;

enum {
    GHX_OK = 0,
    GHX_ERR_ALLOC = 1,
    GHX_ERR_NOT_INIT = 2,
    GHX_ERR_ALREADY_INIT = 3,
    GHX_ERR_BAD_ARG = 4,
    GHX_ERR_DEPTH = 5,
    GHX_ERR_REPEAT = 6,
    GHX_ERR_QUEUE_FULL = 7,
    GHX_ERR_IDLE_FAIL = 8,
    GHX_ERR_TIMEOUT = 9,
    GHX_ERR_NEED_INPUT = 10,
    GHX_ERR_BUDGET = 11
};

enum {
    GHX_ROLE_ARCHITECT = 0,
    GHX_ROLE_CODEGEN = 1,
    GHX_ROLE_VERIFICATION = 2,
    GHX_ROLE_COUNT = 3
};

enum {
    GHX_EVT_NONE = 0,
    GHX_EVT_GOAL_REQUESTED = 1,
    GHX_EVT_PARTIAL = 2,
    GHX_EVT_HANDOFF = 3,
    GHX_EVT_ROLE_REQUESTED = 4,
    GHX_EVT_ANSWER = 5,
    GHX_EVT_GOAL_SATISFIED = 6,
    GHX_EVT_FAILED = 7,
    GHX_EVT_CONTACT = 8,
    GHX_EVT_PLAN = 9,
    GHX_EVT_RESPONDER_SPAWN = 10,
    GHX_EVT_ANSWER_CANDIDATE = 11,
    GHX_EVT_REVERSE = 12,
    GHX_EVT_CRITIQUE = 13,
    GHX_EVT_NEED_INPUT = 14,
    GHX_EVT_VERIFY = 15,
    GHX_EVT_ANSWER_FINAL = 16,
    GHX_EVT_DEFLATE = 17,
    GHX_EVT_TUNER_ADJUST = 18
};

/* HexMag parallel_agents clamp is 1..8. Adapter fails closed outside that range. */
enum { GHX_MIN_WORKERS = 1, GHX_MAX_WORKERS = 8 };

#pragma pack(push, 1)
typedef struct {
    ghx_u32 kind;
    ghx_u32 role;
    ghx_u32 target_role;
    ghx_u32 depth;
    ghx_u64 goal_id;
    ghx_u32 payload_len;
    ghx_u32 _pad0;
    char payload[480];
} GhxEvent;
#pragma pack(pop)

int gv3_hexmag_orch_init(void);
void gv3_hexmag_orch_shutdown(void);
int gv3_hexmag_orch_ready(void);

/* Fail closed: values outside 1..8 are rejected and the live budget is unchanged. */
int gv3_hexmag_set_workers(ghx_u32 count);
ghx_u32 gv3_hexmag_workers(void);
ghx_u32 gv3_hexmag_bot_count(void);
ghx_u32 gv3_hexmag_work_count(void);
ghx_u64 gv3_hexmag_agents_spawned(void);

ghx_u64 gv3_hexmag_submit(const char *goal);
ghx_u32 gv3_hexmag_step(void);
int gv3_hexmag_poll(GhxEvent *out);
ghx_u64 gv3_hexmag_run(ghx_u32 max_steps);

/* Successor / duplicate surface: forwards to HexMag_TryHandoff. */
ghx_u64 gv3_hexmag_try_handoff(ghx_u32 target_role);

#endif
