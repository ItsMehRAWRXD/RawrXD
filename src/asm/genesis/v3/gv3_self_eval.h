/* Closed-loop visual self-evaluation. Kernel32 only, no CRT.
   Combines original specification, generated candidate, compiler feedback,
   runtime tests, source-structure checks, and visual/layout observations
   reused from gv3_visual_eval.

   A generated completion claim is never evidence.
   Missing required observations refuse certification.
   A correction proposal is not retained until an independent re-check
   of a new observation passes.

   This is bounded layout/compiler self-evaluation, not general visual
   intelligence, not Sunshine, and not CS2 Skin Studio.
   Parent Mind wiring is not part of this package.

   Fail closed:
     Null or unparsed spec -> GV3_SE_INVALID
     Missing required observation -> GV3_SE_MISSING
     Spec/observation mismatch after compare -> GV3_SE_REJECT
     Proposal without independent re-check -> GV3_SE_PENDING
*/
#ifndef GV3_SELF_EVAL_H
#define GV3_SELF_EVAL_H
#include "gv3.h"
#include "gv3_visual_eval.h"

enum {
    GV3_SE_OK = 1,
    GV3_SE_UNKNOWN = 0,
    GV3_SE_INVALID = -1,
    GV3_SE_CAPACITY = -2,
    GV3_SE_UNSUPPORTED = -4,
    GV3_SE_OOM = -5,
    GV3_SE_MISSING = -6,
    GV3_SE_MISMATCH = -7,
    GV3_SE_REJECT = -9,
    GV3_SE_PENDING = -10,
    GV3_SE_COMPILE = -11,
    GV3_SE_IO = -12
};

enum {
    GV3_SE_SRC_MAX = 4096,
    GV3_SE_LOG_MAX = 2048,
    GV3_SE_FIND_MAX = 512,
    GV3_SE_PROP_MAX = 512,
    GV3_SE_CLAIM_MAX = 128,
    GV3_SE_NEED_MAX = 4,
    GV3_SE_TOK = 24,
    GV3_SE_NAME = 32,
    GV3_SE_PATH = 260,
    GV3_SE_WORKDIR = 260
};

typedef struct {
    u32 parsed;
    u32 w;
    u32 h;
    u32 bg_r, bg_g, bg_b;
    u32 editor_r, editor_g, editor_b;
    u32 map_r, map_g, map_b;
    u32 ghost_r, ghost_g, ghost_b;
    u32 editor_x;
    u32 editor_w;
    u32 map_x;
    u32 map_w;
    u32 ghost_y;
    u32 ghost_h;
    u32 require_visual;
    u32 require_compile;
    u32 require_runtime;
    u32 require_source;
    i64 runtime_expect;
    char fn[GV3_SE_NAME];
    char need[GV3_SE_NEED_MAX][GV3_SE_TOK];
    u32 nneed;
} Gv3SeSpec;

typedef struct {
    u32 have_visual;
    u32 have_compile;
    u32 have_runtime;
    u32 have_source;
    u32 have_claim;
    u32 obs_id;
    Gv3VeBuf visual;
    int compile_ok;
    int compile_exit;
    char compile_log[GV3_SE_LOG_MAX];
    i64 runtime_out;
    char source[GV3_SE_SRC_MAX];
    u32 source_len;
    char claim[GV3_SE_CLAIM_MAX];
    u64 visual_fnv;
} Gv3SeObs;

typedef struct {
    int status;
    u32 certified;
    u32 retained;
    u32 proposed;
    u32 rechecked;
    u32 visual_ok;
    u32 compile_ok;
    u32 runtime_ok;
    u32 source_ok;
    u32 missing;
    u32 claim_ignored;
    u32 first_obs_id;
    u32 recheck_obs_id;
    u64 first_fnv;
    u64 recheck_fnv;
    Gv3VeScore vis;
    char findings[GV3_SE_FIND_MAX];
    char proposal[GV3_SE_PROP_MAX];
    char retained_text[GV3_SE_FIND_MAX];
    char reason[96];
} Gv3SeResult;

int gv3_se_spec_clear(Gv3SeSpec *s);
int gv3_se_spec_parse(const char *text, Gv3SeSpec *s);
int gv3_se_spec_validate(Gv3SeSpec *s);
int gv3_se_understand(const char *text, Gv3SeSpec *s);

int gv3_se_obs_clear(Gv3SeObs *o);
int gv3_se_obs_bind_visual(Gv3SeObs *o, u8 *px, u32 w, u32 h, u32 nbytes);
int gv3_se_obs_set_source(Gv3SeObs *o, const char *src, u32 len);
int gv3_se_obs_set_claim(Gv3SeObs *o, const char *claim);
int gv3_se_obs_set_compile(Gv3SeObs *o, int compile_ok, int exit_code, const char *log);
int gv3_se_obs_set_runtime(Gv3SeObs *o, i64 value);

int gv3_se_generate_layout(const Gv3SeSpec *s, Gv3VeBuf *out);
int gv3_se_generate_source(const Gv3SeSpec *s, char *out, u32 cap, u32 *len_out);

int gv3_se_execute_source(const char *src, u32 srclen, const char *fn, const char *workdir,
                          Gv3SeObs *obs);

int gv3_se_compare(const Gv3SeSpec *s, const Gv3SeObs *obs, Gv3SeResult *out);
int gv3_se_propose(const Gv3SeSpec *s, Gv3SeResult *io);
int gv3_se_accept_proposal(Gv3SeResult *io);
int gv3_se_recheck(const Gv3SeSpec *s, const Gv3SeObs *first, const Gv3SeObs *again, Gv3SeResult *io);
int gv3_se_retain(Gv3SeResult *io);
int gv3_se_certify(const Gv3SeResult *r);

#endif
