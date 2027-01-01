/* Thin Genesis adapter over the existing HexMag MASM control plane.
 * No independent scheduler. Every submit/step/handoff is HexMag_*.
 */
#include "gv3_hexmag_orch.h"

extern ghx_u64 HexMag_Init(void);
extern ghx_u64 HexMag_Shutdown(void);
extern ghx_u64 HexMag_SubmitGoal(const char *goal, ghx_u32 length);
extern ghx_u32 HexMag_Step(void);
extern ghx_u32 HexMag_PollEvent(GhxEvent *out_event);
extern ghx_u64 HexMag_RunToSatisfied(ghx_u32 max_steps);
extern ghx_u32 HexMag_BotCount(void);
extern ghx_u64 HexMag_AgentsSpawned(void);
extern ghx_u32 HexMag_IsInitialized(void);
extern ghx_u32 HexMag_SetParallelAgents(ghx_u32 count);
extern ghx_u32 HexMag_GetParallelAgents(void);
extern ghx_u64 HexMag_TryHandoff(ghx_u32 target_role);
extern ghx_u32 HexMag_WorkCount(void);

static int s_ready;

int gv3_hexmag_orch_init(void) {
    ghx_u64 rc;
    if (s_ready) return GHX_ERR_ALREADY_INIT;
    rc = HexMag_Init();
    if (rc != 0) return (int)rc;
    s_ready = 1;
    return GHX_OK;
}

void gv3_hexmag_orch_shutdown(void) {
    if (!s_ready) return;
    HexMag_Shutdown();
    s_ready = 0;
}

int gv3_hexmag_orch_ready(void) {
    return s_ready && HexMag_IsInitialized() ? 1 : 0;
}

int gv3_hexmag_set_workers(ghx_u32 count) {
    if (!gv3_hexmag_orch_ready()) return GHX_ERR_NOT_INIT;
    if (count < (ghx_u32)GHX_MIN_WORKERS || count > (ghx_u32)GHX_MAX_WORKERS)
        return GHX_ERR_BUDGET;
    HexMag_SetParallelAgents(count);
    if (HexMag_GetParallelAgents() != count) return GHX_ERR_BUDGET;
    return GHX_OK;
}

ghx_u32 gv3_hexmag_workers(void) {
    if (!gv3_hexmag_orch_ready()) return 0;
    return HexMag_GetParallelAgents();
}

ghx_u32 gv3_hexmag_bot_count(void) {
    return HexMag_BotCount();
}

ghx_u32 gv3_hexmag_work_count(void) {
    if (!gv3_hexmag_orch_ready()) return 0;
    return HexMag_WorkCount();
}

ghx_u64 gv3_hexmag_agents_spawned(void) {
    if (!gv3_hexmag_orch_ready()) return 0;
    return HexMag_AgentsSpawned();
}

ghx_u64 gv3_hexmag_submit(const char *goal) {
    if (!gv3_hexmag_orch_ready()) return 0;
    if (!goal || !goal[0]) return 0;
    return HexMag_SubmitGoal(goal, 0);
}

ghx_u32 gv3_hexmag_step(void) {
    if (!gv3_hexmag_orch_ready()) return GHX_EVT_FAILED;
    return HexMag_Step();
}

int gv3_hexmag_poll(GhxEvent *out) {
    if (!gv3_hexmag_orch_ready() || !out) return 0;
    return HexMag_PollEvent(out) ? 1 : 0;
}

ghx_u64 gv3_hexmag_run(ghx_u32 max_steps) {
    if (!gv3_hexmag_orch_ready()) return GHX_ERR_NOT_INIT;
    return HexMag_RunToSatisfied(max_steps);
}

ghx_u64 gv3_hexmag_try_handoff(ghx_u32 target_role) {
    if (!gv3_hexmag_orch_ready()) return GHX_ERR_NOT_INIT;
    if (target_role >= (ghx_u32)GHX_ROLE_COUNT) return GHX_ERR_BAD_ARG;
    return HexMag_TryHandoff(target_role);
}
