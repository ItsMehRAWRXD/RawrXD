/* In-process parallel reasoning pool. Shared intelligence view, isolated tasks. */
#ifndef GV3_PARALLEL_H
#define GV3_PARALLEL_H
#include "gv3.h"

#define GP_MAX_WORKERS 16
#define GP_MAX_TASKS 16
#define GP_EXPR 160
#define GP_REPLY 64

enum {
    GP_PENDING = 0,
    GP_OK = 1,
    GP_FAIL = 2,
    GP_BLOCKED = 3
};

typedef struct {
    char expr[GP_EXPR];
    char session[32];
    u32 depend;
    u32 state;
    i64 value;
    i64 again;
    u64 start_us;
    u64 end_us;
    u32 worker;
} GpTask;

typedef struct {
    u32 workers;
    u32 tasks;
    u32 completed;
    u32 failed;
    u32 blocked;
    u32 overlap;
    u32 consensus;
    i64 agreed;
    u64 wall_us;
    u64 work_us;
    u64 shared_bytes;
    u32 shared_records;
    u32 processors;
    u32 worker_cap;
    u32 hyp;
    u32 matched;
    i64 target;
    i64 agg_sum;
    GpTask task[GP_MAX_TASKS];
} GpResult;

int gv3_parallel_eval(const char *spec, GpResult *out);
int gv3_parallel_eval_workers(const char *spec, u32 workers, GpResult *out);
int gv3_parallel_depend(const char *spec, GpResult *out);
int gv3_parallel_know(const wchar_t *root, const char *query, GpResult *out);
int gv3_parallel_hyp(const char *spec, GpResult *out);
u32 gv3_parallel_report(const GpResult *r, char *out, u32 cap);
void gv3_parallel_shutdown(void);
#endif
