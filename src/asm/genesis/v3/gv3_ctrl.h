/* Configurable inference controls for Genesis V3. Kernel32-only callers.
   Parse CLI controls, named reasoning profiles, seedable RNG, and budgets
   that bound real loops. Temperature / top-k / top-p apply only to generative
   candidate lists. Deterministic math, logic and planning ignore sampling.
   Product --ask wiring is a separate owner; this module is the control plane.
*/
#ifndef GV3_CTRL_H
#define GV3_CTRL_H

typedef unsigned int gv3c_u32;
typedef unsigned long long gv3c_u64;
typedef long long gv3c_i64;
typedef int gv3c_i32;

enum {
    GV3C_OK = 0,
    GV3C_ARGS = 1,
    GV3C_FAIL = 9
};

enum {
    GV3C_REASON_FLASH = 0,
    GV3C_REASON_STANDARD = 1,
    GV3C_REASON_DEEP = 2,
    GV3C_REASON_FRONTIER = 3,
    GV3C_REASON_ADAPTIVE = 4
};

enum {
    GV3C_HOP_MAX = 16,
    GV3C_STEP_MAX = 256,
    GV3C_CTX_MAX = 65536,
    GV3C_OUT_MAX = 4096,
    GV3C_K_MAX = 64,
    GV3C_CAND_MAX = 64,
    GV3C_NODE_MAX = 64
};

typedef struct {
    gv3c_u32 reasoning;
    gv3c_u32 adaptive;
    gv3c_u32 max_hops;
    gv3c_u32 max_steps;
    gv3c_u32 max_alts;
    gv3c_u32 max_verify;
    gv3c_u32 max_context;
    gv3c_u32 max_output;
    gv3c_u32 retrieval_k;
    gv3c_u32 temperature_milli;
    gv3c_u32 top_k;
    gv3c_u32 top_p_milli;
    gv3c_u64 seed;
    gv3c_u32 verify;
    gv3c_u32 hops_set;
    gv3c_u32 steps_set;
    gv3c_u32 context_set;
    gv3c_u32 output_set;
    gv3c_u32 k_set;
    gv3c_u32 temp_set;
    gv3c_u32 topk_set;
    gv3c_u32 topp_set;
    gv3c_u32 seed_set;
    gv3c_u32 verify_set;
    gv3c_u32 reasoning_set;
} Gv3Ctrl;

typedef struct {
    gv3c_u64 state;
} Gv3CtrlRng;

typedef struct {
    gv3c_i32 id;
    gv3c_i32 score;
} Gv3CtrlCand;

typedef struct {
    gv3c_u32 found;
    gv3c_u32 hops_used;
    gv3c_u32 steps_used;
    gv3c_u32 ceiling_hops;
    gv3c_u32 ceiling_steps;
    gv3c_u32 alloc_hops;
    gv3c_u32 alloc_steps;
    gv3c_u32 exhausted;
    gv3c_u32 nodes_visited;
} Gv3CtrlWalk;

void gv3_ctrl_defaults(Gv3Ctrl *c);
int gv3_ctrl_parse_argv(int argc, char **argv, Gv3Ctrl *c, const char **err);
const char *gv3_ctrl_reason_name(gv3c_u32 id);
int gv3_ctrl_apply_reason(Gv3Ctrl *c, const char *name, const char **err);

void gv3_ctrl_rng_seed(Gv3CtrlRng *r, gv3c_u64 seed);
gv3c_u64 gv3_ctrl_rng_next(Gv3CtrlRng *r);

/* Deterministic integer math. Sampling knobs are ignored. */
int gv3_ctrl_eval_mul(const Gv3Ctrl *c, gv3c_i64 a, gv3c_i64 b, gv3c_i64 *out);
int gv3_ctrl_eval_add(const Gv3Ctrl *c, gv3c_i64 a, gv3c_i64 b, gv3c_i64 *out);

/* Generative candidate selection. temperature/top-k/top-p/seed apply here. */
int gv3_ctrl_select(const Gv3Ctrl *c, const Gv3CtrlCand *cands, gv3c_u32 n, gv3c_u32 *picked);

void gv3_ctrl_adaptive_alloc(const Gv3Ctrl *c, gv3c_u32 fact_count, gv3c_u32 text_len,
    gv3c_u32 *alloc_hops, gv3c_u32 *alloc_steps);

int gv3_ctrl_walk(const Gv3Ctrl *c, gv3c_u32 n_nodes, const gv3c_u32 *off, const gv3c_u32 *edge,
    gv3c_u32 start, gv3c_u32 goal, Gv3CtrlWalk *out);

gv3c_u32 gv3_ctrl_clip_context(const Gv3Ctrl *c, gv3c_u32 nbytes);
gv3c_u32 gv3_ctrl_clip_output(const Gv3Ctrl *c, gv3c_u32 ntok);
gv3c_u32 gv3_ctrl_clip_k(const Gv3Ctrl *c, gv3c_u32 available);

gv3c_u32 gv3_ctrl_retrieve(const Gv3Ctrl *c, const gv3c_i32 *scores, gv3c_u32 n,
    gv3c_u32 *hits, gv3c_u32 cap);

gv3c_u32 gv3_ctrl_generate(const Gv3Ctrl *c, const Gv3CtrlCand *vocab, gv3c_u32 vocab_n,
    gv3c_u32 *tokens, gv3c_u32 cap);

gv3c_u32 gv3_ctrl_copy_clip(const Gv3Ctrl *c, const char *src, gv3c_u32 src_n,
    char *dst, gv3c_u32 dst_cap);

int Gv3_CtrlTryW(const unsigned short *flag, const unsigned short *next, int has_next);
int Gv3_CtrlHopLimit(void);
void Gv3_CtrlPrint(void);
const Gv3Ctrl *Gv3_CtrlState(void);

#endif
