/* Independent question scoring. Kernel32 only, no CRT.
   Scores a candidate answer against independently established expected
   behavior: answer keys, executable arithmetic, or a predefined rubric.

   Genesis must not award itself correctness because it produced a
   plausible answer or a self-score. Self-reports and completion claims
   are recorded and ignored when awarding dimension points.

   Default weights total 100 and are configurable:
     answer correctness 30, reasoning validity 20, instruction adherence 15,
     completeness 15, supporting evidence 10, clarity 5,
     uncertainty calibration 5.

   Weighted total is the integer sum of (dimension 0-100 * weight) / 100.

   Historical records persist to a caller path. The documented retention
   path is E:\rawrxd_build_tmp\wave1\w1c_qscore\qscore_history.txt and
   does not overwrite sealed certification evidence.

   Actual Genesis scores remain UNMEASURED until real Genesis answers are
   independently evaluated. This package does not invent a Genesis score.

   Fail closed:
     Null, empty, or unparsed item -> GV3_QS_INVALID
     Weights that do not total 100 -> GV3_QS_WEIGHTS
     Missing independent key/expression/rubric -> GV3_QS_MISSING
     History path I/O failure -> GV3_QS_IO
*/
#ifndef GV3_QSCORE_H
#define GV3_QSCORE_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long gv3_qs_u64;
typedef long long gv3_qs_i64;
typedef unsigned int gv3_qs_u32;
typedef unsigned char gv3_qs_u8;

enum {
    GV3_QS_OK = 1,
    GV3_QS_UNKNOWN = 0,
    GV3_QS_INVALID = -1,
    GV3_QS_CAPACITY = -2,
    GV3_QS_WEIGHTS = -3,
    GV3_QS_UNSUPPORTED = -4,
    GV3_QS_MISSING = -6,
    GV3_QS_MISMATCH = -7,
    GV3_QS_REJECT = -9,
    GV3_QS_IO = -12
};

enum {
    GV3_QS_KIND_OBJ_ARITH = 1,
    GV3_QS_KIND_OBJ_KEY = 2,
    GV3_QS_KIND_OPEN_RUBRIC = 3
};

enum {
    GV3_QS_INST_NONE = 0,
    GV3_QS_INST_NUMBER_ONLY = 1,
    GV3_QS_INST_SHOW_WORK = 2,
    GV3_QS_INST_ONE_SENTENCE = 4
};

enum {
    GV3_QS_Q_MAX = 256,
    GV3_QS_A_MAX = 512,
    GV3_QS_E_MAX = 256,
    GV3_QS_R_MAX = 256,
    GV3_QS_ERR_MAX = 384,
    GV3_QS_EXPL_MAX = 768,
    GV3_QS_PATH = 260,
    GV3_QS_HIST_MAX = 32,
    GV3_QS_RUBRIC_MAX = 8,
    GV3_QS_TOK = 32
};

typedef struct {
    gv3_qs_u32 correctness;
    gv3_qs_u32 reasoning;
    gv3_qs_u32 instruction;
    gv3_qs_u32 completeness;
    gv3_qs_u32 evidence;
    gv3_qs_u32 clarity;
    gv3_qs_u32 uncertainty;
} Gv3QsWeights;

typedef struct {
    gv3_qs_u32 kind;
    gv3_qs_u32 inst;
    gv3_qs_u32 latency_ms;
    gv3_qs_u32 external_assist;
    gv3_qs_u32 genesis_self_score_present;
    gv3_qs_u32 genesis_self_score;
    char question[GV3_QS_Q_MAX];
    char answer[GV3_QS_A_MAX];
    char key[GV3_QS_E_MAX];
    char rubric[GV3_QS_R_MAX];
    char claim[128];
} Gv3QsItem;

typedef struct {
    int status;
    gv3_qs_u32 scored;
    gv3_qs_u32 total;
    gv3_qs_u32 dim_correctness;
    gv3_qs_u32 dim_reasoning;
    gv3_qs_u32 dim_instruction;
    gv3_qs_u32 dim_completeness;
    gv3_qs_u32 dim_evidence;
    gv3_qs_u32 dim_clarity;
    gv3_qs_u32 dim_uncertainty;
    gv3_qs_u32 latency_ms;
    gv3_qs_u32 external_assist;
    gv3_qs_u32 claim_ignored;
    gv3_qs_u32 self_score_ignored;
    gv3_qs_u32 kind;
    gv3_qs_i64 independent_value;
    gv3_qs_i64 claimed_value;
    gv3_qs_u32 have_independent_value;
    gv3_qs_u32 have_claimed_value;
    Gv3QsWeights weights;
    char question[GV3_QS_Q_MAX];
    char answer[GV3_QS_A_MAX];
    char expected[GV3_QS_E_MAX];
    char errors[GV3_QS_ERR_MAX];
    char explain[GV3_QS_EXPL_MAX];
} Gv3QsResult;

int gv3_qs_weights_default(Gv3QsWeights *w);
int gv3_qs_weights_set(Gv3QsWeights *w, gv3_qs_u32 correctness, gv3_qs_u32 reasoning,
                       gv3_qs_u32 instruction, gv3_qs_u32 completeness, gv3_qs_u32 evidence,
                       gv3_qs_u32 clarity, gv3_qs_u32 uncertainty);
int gv3_qs_weights_valid(const Gv3QsWeights *w);
gv3_qs_u32 gv3_qs_weighted_total(const Gv3QsWeights *w, gv3_qs_u32 c, gv3_qs_u32 r, gv3_qs_u32 i,
                                 gv3_qs_u32 k, gv3_qs_u32 e, gv3_qs_u32 cl, gv3_qs_u32 u);

int gv3_qs_item_clear(Gv3QsItem *item);
int gv3_qs_item_set(Gv3QsItem *item, gv3_qs_u32 kind, gv3_qs_u32 inst, const char *question,
                    const char *answer);

int gv3_qs_arith(const char *expr, gv3_qs_i64 *out);
int gv3_qs_question_arith(const char *question, gv3_qs_i64 *out);

int gv3_qs_score(const Gv3QsWeights *w, const Gv3QsItem *item, Gv3QsResult *out);

int gv3_qs_hist_clear(void);
int gv3_qs_hist_add(const Gv3QsResult *r);
gv3_qs_u32 gv3_qs_hist_count(void);
int gv3_qs_hist_get(gv3_qs_u32 index, Gv3QsResult *out);
int gv3_qs_hist_save(const char *path);
int gv3_qs_hist_load(const char *path);

const char *gv3_qs_genesis_score_label(void);
int gv3_qs_genesis_measured(void);

#endif
