/* Native task interpretation and evidence-grounded reporting. */
#ifndef GV3_TASK_H
#define GV3_TASK_H
#include "gv3.h"

#define GT_TEXT_MAX 4096
#define GT_WORD_MAX 96
#define GT_WORDS_MAX 128
#define GT_TASKS_MAX 32
#define GT_FINDINGS_MAX 128
#define GT_EVIDENCE_MAX 512
#define GT_REPORT_MAX 65536

enum {
    GT_UNKNOWN, GT_INVENTORY, GT_EXPLAIN, GT_FIND_SYMBOL, GT_FIND_REFERENCE,
    GT_REVIEW_DOCUMENTATION, GT_REVIEW_ARCHITECTURE, GT_SPECIFY_IMPLEMENTATION,
    GT_SPECIFY_TESTS, GT_SUMMARIZE
};
enum { GT_UNVERIFIED, GT_OBSERVED, GT_INFERRED, GT_VERIFIED };
enum { GT_INFO, GT_LOW, GT_MEDIUM, GT_HIGH };
enum { GT_OK = 1, GT_INCOMPLETE = 0, GT_INVALID = -1, GT_CAPACITY = -2, GT_AMBIGUOUS = -3 };

typedef struct { char text[GT_WORD_MAX]; u32 start, end; } GT_Word;
typedef struct {
    u32 kind, dependency, evidence_required, status;
    char subject[GT_WORD_MAX], scope[GT_EVIDENCE_MAX], objective[GT_EVIDENCE_MAX];
} GT_Task;
typedef struct {
    GT_Task tasks[GT_TASKS_MAX];
    u32 count, ambiguous, truncated;
    char request[GT_TEXT_MAX];
} GT_Plan;
typedef struct {
    u32 severity, certainty, line_first, line_last;
    char title[GT_WORD_MAX], file[GT_EVIDENCE_MAX], evidence[GT_EVIDENCE_MAX];
    char explanation[GT_EVIDENCE_MAX], recommendation[GT_EVIDENCE_MAX];
} GT_Finding;
typedef struct {
    GT_Finding findings[GT_FINDINGS_MAX];
    u32 count, files_examined, files_total, symbols_examined, limitations;
    char revision[GT_WORD_MAX], scope[GT_EVIDENCE_MAX];
} GT_Audit;

int gt_plan_request(const char *request, const char *workspace, GT_Plan *plan);
int gt_audit_initialize(GT_Audit *audit, const char *scope, const char *revision);
int gt_audit_add(GT_Audit *audit, const GT_Finding *finding);
int gt_render_audit(const GT_Audit *audit, char *output, u32 capacity, u32 *written);
const char *gt_kind_name(u32 kind);
u32 gt_plan_bytes(void);
u32 gt_audit_bytes(void);
#endif
