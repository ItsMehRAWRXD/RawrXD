/* Genesis in-process worker pool.
 * Independent arithmetic and retained-knowledge lookups run on Kernel32 threads.
 * One shared read-only intelligence view is bound once; tasks keep session-local
 * results. gv3_mind itself remains serialized by its process lock; this pool
 * executes reentrant evaluators concurrently against the shared view.
 *
 * Worker threads are created once and parked on Kernel32 events between pool
 * invocations. Worker count is chosen from measured task cost, batch size and
 * processor count unless the caller requests an explicit width. Tiny arithmetic
 * is batched onto fewer workers so scheduling overhead stays off the critical path.
 */
#include "gv3_parallel.h"
#include "gv3_intel.h"

#define GP_STACK 262144
#define GP_TINY_US 8
#define GP_MEDIUM_US 150

typedef struct {
    GpResult *res;
    const char *view;
    u32 view_n;
    volatile long next;
    volatile long remaining;
    volatile long arrived;
    volatile u32 nworkers;
    u32 batch;
    u32 depend;
    volatile long claim[GP_MAX_TASKS];
    HANDLE done;
    HANDLE ready;
    HANDLE go;
} GpJob;

typedef struct {
    HANDLE thread;
    HANDLE wake;
    u32 id;
} GpSlot;

static GpSlot s_slot[GP_MAX_WORKERS];
static u32 s_nlive;
static volatile long s_stop;
static volatile long s_busy;
static GpJob *s_job;
static u64 s_cost_plain;
static u64 s_cost_call;
static u32 s_seen_plain;
static u32 s_seen_call;

static u64 now_us(void) {
    LARGE_INTEGER f, c;
    if (!QueryPerformanceFrequency(&f) || !QueryPerformanceCounter(&c) || !f.QuadPart) return 0;
    return (u64)((c.QuadPart * 1000000ll) / f.QuadPart);
}

static void copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    while (s && s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static int is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

static void trim_copy(char *d, u32 cap, const char *s, u32 n) {
    u32 a = 0, b = n, i = 0;
    while (a < b && is_space(s[a])) a++;
    while (b > a && is_space(s[b - 1])) b--;
    while (a < b && i + 1 < cap) d[i++] = s[a++];
    d[i] = 0;
}

static int split_bars(const char *spec, GpResult *r) {
    u32 i = 0, start = 0, n;
    if (!spec || !r) return 0;
    gv_zero(r, sizeof *r);
    n = gv_len(spec);
    while (i <= n && r->tasks < GP_MAX_TASKS) {
        if (spec[i] == '|' || spec[i] == 0) {
            if (i > start) {
                trim_copy(r->task[r->tasks].expr, GP_EXPR, spec + start, i - start);
                if (r->task[r->tasks].expr[0]) {
                    r->task[r->tasks].depend = 0xffffffffu;
                    r->task[r->tasks].state = GP_PENDING;
                    {
                        char sid[8]; u32 v = r->tasks, k = 0, z;
                        sid[0] = 's';
                        if (v >= 10) sid[++k] = (char)('0' + v / 10);
                        sid[++k] = (char)('0' + v % 10);
                        sid[++k] = 0;
                        for (z = 0; sid[z]; z++) r->task[r->tasks].session[z] = sid[z];
                        r->task[r->tasks].session[z] = 0;
                    }
                    r->tasks++;
                }
            }
            start = i + 1;
        }
        i++;
    }
    return r->tasks != 0;
}

static i64 indep_eval(const char **s, int *err);

static void ie_sp(const char **s) { while (**s == ' ' || **s == '\t') (*s)++; }

static i64 ie_unary(const char **s, int *err) {
    i64 r = 0;
    ie_sp(s);
    if (**s == '+') { (*s)++; return ie_unary(s, err); }
    if (**s == '-') { (*s)++; return -ie_unary(s, err); }
    if (**s == '(') {
        (*s)++; r = indep_eval(s, err); ie_sp(s);
        if (**s != ')') *err = 1; else (*s)++;
        return r;
    }
    if (**s >= '0' && **s <= '9') {
        while (**s >= '0' && **s <= '9') r = r * 10 + (*(*s)++ - '0');
        return r;
    }
    if ((**s >= 'a' && **s <= 'z') || (**s >= 'A' && **s <= 'Z')) {
        char name[16]; u32 n = 0; i64 a = 0;
        while (((**s >= 'a' && **s <= 'z') || (**s >= 'A' && **s <= 'Z')) && n + 1 < sizeof name)
            name[n++] = *(*s)++;
        name[n] = 0;
        ie_sp(s);
        if (**s != '(') { *err = 1; return 0; }
        (*s)++;
        a = indep_eval(s, err);
        ie_sp(s);
        if (*err || **s != ')') { *err = 1; return 0; }
        (*s)++;
        if (name[0] == 'p' && name[1] == 'r' && name[2] == 'i' && name[3] == 'm' && name[4] == 'e' && !name[5]) {
            i64 d;
            if (a < 2) return 0;
            if (a == 2) return 1;
            if ((a & 1) == 0) return 0;
            for (d = 3; d <= a / d; d += 2) if (a % d == 0) return 0;
            return 1;
        }
        *err = 1; return 0;
    }
    *err = 1; return 0;
}

static i64 ie_term(const char **s, int *err) {
    i64 r = ie_unary(s, err);
    for (;;) {
        char c; i64 b;
        ie_sp(s); c = **s;
        if (c != '*' && c != '/' && c != '%') break;
        (*s)++; b = ie_unary(s, err);
        if (*err) return 0;
        if ((c == '/' || c == '%') && !b) { *err = 1; return 0; }
        r = c == '*' ? r * b : (c == '/' ? r / b : r % b);
    }
    return r;
}

static i64 indep_eval(const char **s, int *err) {
    i64 r = ie_term(s, err);
    for (;;) {
        char c; i64 b;
        ie_sp(s); c = **s;
        if (c != '+' && c != '-') break;
        (*s)++; b = ie_term(s, err);
        if (*err) return 0;
        r = c == '+' ? r + b : r - b;
    }
    return r;
}

static int eval_checked(const char *expr, i64 *out, i64 *again) {
    i64 ev = 0, ind = 0; int err = 0; const char *p = expr;
    if (!expr || !out || !again) return 0;
    if (gv3_eval(expr, 0, &ev) != EV_OK) return 0;
    ind = indep_eval(&p, &err);
    ie_sp(&p);
    if (err || *p || ind != ev) return 0;
    *out = ev; *again = ind;
    return 1;
}

static int subst_dep(GpTask *t, const GpResult *r) {
    char out[GP_EXPR]; u32 n = 0, i = 0;
    i64 v;
    if (t->depend == 0xffffffffu) return 1;
    if (t->depend >= r->tasks || r->task[t->depend].state != GP_OK) return 0;
    v = r->task[t->depend].value;
    while (t->expr[i]) {
        if (t->expr[i] == '$') {
            char tmp[24]; int k = 23; u64 x; u32 z;
            tmp[23] = 0;
            if (v < 0) {
                if (n + 1 >= GP_EXPR) return 0;
                out[n++] = '-';
                x = (u64)(-v);
            } else x = (u64)v;
            do { tmp[--k] = (char)('0' + x % 10); x /= 10; } while (x);
            for (z = (u32)k; tmp[z]; z++) {
                if (n + 1 >= GP_EXPR) return 0;
                out[n++] = tmp[z];
            }
            i++;
            continue;
        }
        if (n + 1 >= GP_EXPR) return 0;
        out[n++] = t->expr[i++];
    }
    out[n] = 0;
    copy(t->expr, GP_EXPR, out);
    return 1;
}

static int know_lookup(const char *view, u32 view_n, const char *query, i64 *out) {
    const char *p = view, *end;
    i64 found = 0; int hits = 0;
    if (!view || !query || !query[0] || !out) return 0;
    end = view + view_n;
    while (p < end) {
        const char *line = p;
        u32 n = 0;
        while (p < end && *p != '\n') { p++; n++; }
        if (p < end && *p == '\n') p++;
        if (n >= 5 && line[0] == 'f' && line[1] == 'a' && line[2] == 'c' && line[3] == 't' && line[4] == ' ') {
            const char *q = query;
            u32 i;
            for (i = 0; i + gv_len(q) <= n; i++) {
                u32 k = 0;
                while (q[k] && line[5 + i + k] == q[k]) k++;
                if (!q[k] && (i == 0 || line[4 + i] == ' ') &&
                    (5 + i + k == n || line[5 + i + k] == ' ' || line[5 + i + k] == '\r')) {
                    u32 j = 5 + i + k;
                    while (j < n && line[j] == ' ') j++;
                    if (j < n && ((line[j] >= '0' && line[j] <= '9') || line[j] == '-')) {
                        i64 v = 0; int neg = 0;
                        if (line[j] == '-') { neg = 1; j++; }
                        if (j >= n || line[j] < '0' || line[j] > '9') break;
                        while (j < n && line[j] >= '0' && line[j] <= '9') v = v * 10 + (line[j++] - '0');
                        found = neg ? -v : v; hits++;
                    }
                    break;
                }
            }
        }
    }
    if (hits != 1) return 0;
    *out = found;
    return 1;
}

static int task_ready(const GpResult *r, u32 i) {
    u32 d = r->task[i].depend;
    if (r->task[i].state != GP_PENDING) return 0;
    if (d == 0xffffffffu) return 1;
    return d < r->tasks && r->task[d].state == GP_OK;
}

static int task_done(const GpTask *t) {
    return t->state == GP_OK || t->state == GP_FAIL || t->state == GP_BLOCKED;
}

static void run_task(GpJob *p, u32 i, u32 worker) {
    GpTask *t = &p->res->task[i];
    t->worker = worker;
    t->start_us = now_us();
    if (!subst_dep(t, p->res)) {
        t->state = GP_BLOCKED;
        t->end_us = now_us();
        return;
    }
    if (p->view) {
        if (know_lookup(p->view, p->view_n, t->expr, &t->value)) {
            t->again = t->value;
            t->state = GP_OK;
        } else t->state = GP_FAIL;
    } else if (eval_checked(t->expr, &t->value, &t->again)) t->state = GP_OK;
    else t->state = GP_FAIL;
    t->end_us = now_us();
}

static int job_has_depend(const GpResult *r) {
    u32 i;
    for (i = 0; i < r->tasks; i++) if (r->task[i].depend != 0xffffffffu) return 1;
    return 0;
}

static int job_has_call(const GpResult *r) {
    u32 i, j;
    for (i = 0; i < r->tasks; i++) {
        for (j = 0; r->task[i].expr[j]; j++) if (r->task[i].expr[j] == '(') return 1;
    }
    return 0;
}

static void mark_blocked(GpJob *p) {
    u32 i;
    for (i = 0; i < p->res->tasks; i++) {
        u32 d = p->res->task[i].depend;
        if (p->res->task[i].state == GP_PENDING && d < p->res->tasks &&
            p->res->task[d].state == GP_FAIL)
            p->res->task[i].state = GP_BLOCKED;
    }
}

static void job_gate(GpJob *p) {
    if (!p->go || p->nworkers <= 1) return;
    if (InterlockedIncrement(&p->arrived) == (long)p->nworkers) SetEvent(p->ready);
    WaitForSingleObject(p->go, INFINITE);
}

static void job_drain_depend(GpJob *p, u32 worker) {
    job_gate(p);
    for (;;) {
        u32 i, ran = 0, pending = 0, failed_dep = 0;
        if (s_stop) break;
        for (i = 0; i < p->res->tasks; i++) {
            if (!task_ready(p->res, i)) continue;
            if (InterlockedCompareExchange(&p->claim[i], 1, 0) != 0) continue;
            run_task(p, i, worker);
            ran = 1;
        }
        if (ran) continue;
        for (i = 0; i < p->res->tasks; i++) {
            if (!task_done(&p->res->task[i])) pending++;
            if (p->res->task[i].depend != 0xffffffffu &&
                p->res->task[i].depend < p->res->tasks &&
                p->res->task[p->res->task[i].depend].state == GP_FAIL)
                failed_dep++;
        }
        if (!pending) break;
        if (failed_dep) mark_blocked(p);
        else SwitchToThread();
    }
}

static void job_drain_batch(GpJob *p, u32 worker) {
    u32 batch = p->batch ? p->batch : 1;
    job_gate(p);
    if (worker < p->res->tasks && InterlockedCompareExchange(&p->claim[worker], 1, 0) == 0) {
        if (p->res->task[worker].state == GP_PENDING) run_task(p, worker, worker);
    }
    for (;;) {
        long start;
        u32 i, end;
        if (s_stop) break;
        start = InterlockedExchangeAdd(&p->next, (long)batch);
        if (start < 0 || (u32)start >= p->res->tasks) break;
        end = (u32)start + batch;
        if (end > p->res->tasks) end = p->res->tasks;
        for (i = (u32)start; i < end; i++) {
            if (InterlockedCompareExchange(&p->claim[i], 1, 0) != 0) continue;
            if (!task_ready(p->res, i) && p->res->task[i].state == GP_PENDING) {
                /* Independent jobs should already be ready; fail closed. */
                p->res->task[i].state = GP_FAIL;
                p->res->task[i].worker = worker;
                continue;
            }
            if (p->res->task[i].state == GP_PENDING) run_task(p, i, worker);
        }
    }
}

static void job_drain(GpJob *p, u32 worker) {
    if (p->depend) job_drain_depend(p, worker);
    else job_drain_batch(p, worker);
}

static DWORD WINAPI worker_main(LPVOID arg) {
    GpSlot *slot = (GpSlot *)arg;
    for (;;) {
        GpJob *job;
        WaitForSingleObject(slot->wake, INFINITE);
        if (s_stop) break;
        job = s_job;
        if (job) {
            job_drain(job, slot->id);
            if (InterlockedDecrement(&job->remaining) == 0) SetEvent(job->done);
        }
    }
    return 0;
}

static void pool_lock(void) {
    while (InterlockedCompareExchange(&s_busy, 1, 0) != 0) SwitchToThread();
}

static void pool_unlock(void) { InterlockedExchange(&s_busy, 0); }

static int pool_grow(u32 n) {
    while (s_nlive < n && s_nlive < GP_MAX_WORKERS) {
        u32 i = s_nlive;
        gv_zero(&s_slot[i], sizeof s_slot[i]);
        s_slot[i].id = i;
        s_slot[i].wake = CreateEventW(0, 0, 0, 0);
        if (!s_slot[i].wake) return 0;
        s_slot[i].thread = CreateThread(0, GP_STACK, worker_main, &s_slot[i], 0, 0);
        if (!s_slot[i].thread) {
            CloseHandle(s_slot[i].wake);
            s_slot[i].wake = 0;
            return 0;
        }
        s_nlive++;
    }
    return s_nlive >= n;
}

void gv3_parallel_shutdown(void) {
    u32 i;
    HANDLE th[GP_MAX_WORKERS];
    pool_lock();
    if (!s_nlive) { pool_unlock(); return; }
    s_stop = 1;
    for (i = 0; i < s_nlive; i++) if (s_slot[i].wake) SetEvent(s_slot[i].wake);
    for (i = 0; i < s_nlive; i++) th[i] = s_slot[i].thread;
    WaitForMultipleObjects(s_nlive, th, 1, INFINITE);
    for (i = 0; i < s_nlive; i++) {
        if (s_slot[i].thread) CloseHandle(s_slot[i].thread);
        if (s_slot[i].wake) CloseHandle(s_slot[i].wake);
        s_slot[i].thread = 0;
        s_slot[i].wake = 0;
    }
    s_nlive = 0;
    s_stop = 0;
    s_job = 0;
    pool_unlock();
}

static u32 clamp_workers(u32 n, u32 tasks, u32 cpus) {
    if (n > tasks) n = tasks;
    if (n > GP_MAX_WORKERS) n = GP_MAX_WORKERS;
    if (n > cpus) n = cpus;
    if (!n) n = 1;
    return n;
}

static u32 choose_workers(u32 tasks, u32 cpus, u32 want, u64 cost, u32 cost_known, int depend) {
    u32 n, cap;
    cap = clamp_workers(tasks, tasks, cpus);
    if (want) return clamp_workers(want, tasks, cpus);
    if (depend) {
        n = tasks < 2 ? 1 : 2;
        return clamp_workers(n, tasks, cpus);
    }
    if (!cost_known) {
        n = cap < 4 ? cap : 4;
        return n;
    }
    if (cost < GP_TINY_US) return 1;
    n = cap;
    if (cost < GP_MEDIUM_US) {
        u32 medium = cpus / 8;
        if (medium < 2) medium = 2;
        if (medium > 4) medium = 4;
        if (n > medium) n = medium;
    } else if (cost < 800) {
        u32 heavy = cpus / 4;
        if (heavy < 4) heavy = 4;
        if (n > heavy) n = heavy;
    }
    return clamp_workers(n, tasks, cpus);
}

static u32 choose_batch(u32 tasks, u32 nworkers, u64 cost, u32 cost_known, int depend) {
    u32 batch;
    if (depend || nworkers <= 1) return tasks ? tasks : 1;
    if (cost_known && cost < GP_TINY_US) {
        batch = (tasks + nworkers - 1) / nworkers;
        if (batch < 2) batch = 2;
        return batch;
    }
    if (!cost_known) return 1;
    if (cost < GP_TINY_US) return (tasks + nworkers - 1) / nworkers;
    return 1;
}

static void note_cost(int has_call, u64 work, u32 completed) {
    u64 avg;
    if (!completed) return;
    avg = work / completed;
    if (has_call) {
        if (!s_seen_call) s_cost_call = avg;
        else s_cost_call = (s_cost_call * 3 + avg) / 4;
        s_seen_call = 1;
    } else {
        if (!s_seen_plain) s_cost_plain = avg;
        else s_cost_plain = (s_cost_plain * 3 + avg) / 4;
        s_seen_plain = 1;
    }
}

static int dispatch_workers(GpJob *job, u32 n) {
    u32 i;
    if (!pool_grow(n)) return 0;
    job->nworkers = n;
    job->remaining = (long)n;
    job->arrived = 0;
    s_job = job;
    ResetEvent(job->done);
    ResetEvent(job->ready);
    ResetEvent(job->go);
    for (i = 0; i < n; i++) SetEvent(s_slot[i].wake);
    WaitForSingleObject(job->ready, INFINITE);
    SetEvent(job->go);
    WaitForSingleObject(job->done, INFINITE);
    s_job = 0;
    return 1;
}

static void finish_stats(GpResult *r, u32 n, u64 t0, u64 t1) {
    u32 i, seen[GP_MAX_WORKERS], ns = 0, w;
    u64 work = 0;
    r->workers = n;
    gv_zero(seen, sizeof seen);
    for (i = 0; i < r->tasks; i++) {
        if (!task_done(&r->task[i])) continue;
        for (w = 0; w < ns; w++) if (seen[w] == r->task[i].worker) break;
        if (w == ns && ns < GP_MAX_WORKERS) seen[ns++] = r->task[i].worker;
    }
    if (ns) r->workers = ns;
    r->wall_us = t1 > t0 ? t1 - t0 : 0;
    for (i = 0; i < r->tasks; i++) {
        if (r->task[i].state == GP_OK) r->completed++;
        else if (r->task[i].state == GP_BLOCKED) r->blocked++;
        else r->failed++;
        if (r->task[i].end_us > r->task[i].start_us) work += r->task[i].end_us - r->task[i].start_us;
    }
    r->work_us = work;
    r->overlap = 0;
    for (i = 0; i < r->tasks; i++) {
        u32 j;
        if (!r->task[i].start_us || r->task[i].end_us <= r->task[i].start_us) continue;
        for (j = i + 1; j < r->tasks; j++) {
            if (!r->task[j].start_us || r->task[j].end_us <= r->task[j].start_us) continue;
            if (r->task[i].start_us < r->task[j].end_us && r->task[j].start_us < r->task[i].end_us)
                r->overlap = 1;
        }
    }
    r->agg_sum = 0;
    if (r->completed == r->tasks && r->tasks) {
        r->agreed = r->task[0].value;
        r->consensus = 1;
        for (i = 0; i < r->tasks; i++) {
            r->agg_sum += r->task[i].value;
            if (r->task[i].value != r->agreed) r->consensus = 0;
        }
    } else {
        for (i = 0; i < r->tasks; i++) if (r->task[i].state == GP_OK) r->agg_sum += r->task[i].value;
        r->consensus = 0;
    }
}

static int pool_run(GpResult *r, const char *view, u32 view_n, u32 want_workers) {
    GpJob job;
    SYSTEM_INFO si;
    u32 i, n, cpus, cost_known, batch;
    u64 t0, t1, cost, sample0, sample1;
    int depend, has_call, sampled = 0;
    gv_zero(&job, sizeof job);
    job.res = r;
    job.view = view;
    job.view_n = view_n;
    GetSystemInfo(&si);
    cpus = si.dwNumberOfProcessors;
    if (!cpus) cpus = 1;
    r->processors = cpus;
    depend = job_has_depend(r);
    has_call = job_has_call(r);
    job.depend = depend ? 1u : 0u;
    cost_known = has_call ? s_seen_call : s_seen_plain;
    cost = has_call ? s_cost_call : s_cost_plain;
    pool_lock();
    t0 = now_us();
    if (!want_workers && !depend && !cost_known && r->tasks && task_ready(r, 0)) {
        sample0 = now_us();
        job.claim[0] = 1;
        run_task(&job, 0, 0);
        sample1 = now_us();
        cost = sample1 > sample0 ? sample1 - sample0 : 0;
        cost_known = 1;
        sampled = 1;
        job.next = 1;
        note_cost(has_call, cost, 1);
    }
    n = choose_workers(r->tasks, cpus, want_workers, cost, cost_known, depend);
    if (sampled) {
        u32 pending = 0;
        for (i = 0; i < r->tasks; i++) if (!task_done(&r->task[i])) pending++;
        if (!pending) n = 1;
        else if (n > pending) n = pending;
        if (!n) n = 1;
    }
    r->worker_cap = n;
    batch = choose_batch(r->tasks, n, cost, cost_known, depend);
    job.batch = batch;
    /* Keep the first n tasks for the n dispatched workers. Steal starts at n. */
    if (!depend && n > 1) job.next = (long)n;
    if (n == 1) {
        job.nworkers = 1;
        job_drain(&job, 0);
    } else {
        job.done = CreateEventW(0, 1, 0, 0);
        job.ready = CreateEventW(0, 1, 0, 0);
        job.go = CreateEventW(0, 1, 0, 0);
        if (!job.done || !job.ready || !job.go) {
            if (job.done) CloseHandle(job.done);
            if (job.ready) CloseHandle(job.ready);
            if (job.go) CloseHandle(job.go);
            pool_unlock();
            return 0;
        }
        if (!dispatch_workers(&job, n)) {
            CloseHandle(job.done);
            CloseHandle(job.ready);
            CloseHandle(job.go);
            pool_unlock();
            return 0;
        }
        CloseHandle(job.done);
        CloseHandle(job.ready);
        CloseHandle(job.go);
        job.done = 0;
        job.ready = 0;
        job.go = 0;
    }
    t1 = now_us();
    finish_stats(r, n, t0, t1);
    note_cost(has_call, r->work_us, r->completed);
    pool_unlock();
    if (r->hyp) {
        r->matched = 0;
        r->consensus = 0;
        for (i = 0; i < r->tasks; i++) {
            if (r->task[i].state == GP_OK && r->task[i].value == r->target) r->matched++;
        }
        if (r->matched && r->failed == 0 && r->blocked == 0) {
            r->consensus = 1;
            r->agreed = r->target;
        }
        return r->failed == 0 && r->blocked == 0 && r->matched != 0;
    }
    return r->failed == 0 && r->blocked == 0;
}

int gv3_parallel_eval(const char *spec, GpResult *out) {
    if (!out || !split_bars(spec, out) || out->tasks < 2) return 0;
    return pool_run(out, 0, 0, 0);
}

int gv3_parallel_eval_workers(const char *spec, u32 workers, GpResult *out) {
    if (!out || !workers || !split_bars(spec, out) || out->tasks < 2) return 0;
    return pool_run(out, 0, 0, workers);
}

int gv3_parallel_depend(const char *spec, GpResult *out) {
    u32 i;
    if (!out || !split_bars(spec, out) || out->tasks < 2) return 0;
    for (i = 0; i < out->tasks; i++) {
        char *e = out->task[i].expr;
        if (e[0] >= '0' && e[0] <= '9' && e[1] == ':') {
            u32 dep = (u32)(e[0] - '0');
            u32 k = 2;
            while (e[k] == ' ') k++;
            if (dep >= i) return 0;
            /* Dependency indices are zero-based earlier tasks. */
            copy(e, GP_EXPR, e + k);
            out->task[i].depend = dep;
        }
    }
    return pool_run(out, 0, 0, 0);
}

int gv3_parallel_hyp(const char *spec, GpResult *out) {
    i64 target = 0, again = 0;
    u32 i;
    if (!out || !split_bars(spec, out) || out->tasks < 2) return 0;
    if (!eval_checked(out->task[0].expr, &target, &again)) return 0;
    out->hyp = 1;
    out->target = target;
    for (i = 1; i < out->tasks; i++) out->task[i - 1] = out->task[i];
    out->tasks--;
    gv_zero(&out->task[out->tasks], sizeof out->task[0]);
    return pool_run(out, 0, 0, 0);
}

int gv3_parallel_know(const wchar_t *root, const char *query, GpResult *out) {
    char *view; u32 n = 0;
    if (!root || !query || !out) return 0;
    gv3_intel_bind(root);
    view = gv3_intel_load(&n);
    if (!view) return 0;
    if (!split_bars(query, out) || out->tasks < 1) { gv_free(view); return 0; }
    out->shared_bytes = n;
    out->shared_records = gv3_intel_records();
    if (!pool_run(out, view, n, 0)) { gv_free(view); return 0; }
    gv_free(view);
    return 1;
}

static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}
static void putu(char *out, u32 cap, u32 *n, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    put(out, cap, n, t + i);
}
static void puti(char *out, u32 cap, u32 *n, i64 v) {
    if (v < 0) { put(out, cap, n, "-"); putu(out, cap, n, (u64)(-v)); }
    else putu(out, cap, n, (u64)v);
}

u32 gv3_parallel_report(const GpResult *r, char *out, u32 cap) {
    u32 n = 0, i;
    if (!r || !out || cap < 32) return 0;
    out[0] = 0;
    put(out, cap, &n, "PARALLEL_ENGINE=INPROCESS_POOL\n");
    put(out, cap, &n, "SHARED_INTELLIGENCE_VIEW="); putu(out, cap, &n, r->shared_bytes ? 1 : 0); put(out, cap, &n, "\n");
    put(out, cap, &n, "WORKERS="); putu(out, cap, &n, r->workers); put(out, cap, &n, "\n");
    put(out, cap, &n, "TASKS="); putu(out, cap, &n, r->tasks); put(out, cap, &n, "\n");
    put(out, cap, &n, "COMPLETED="); putu(out, cap, &n, r->completed); put(out, cap, &n, "\n");
    put(out, cap, &n, "FAILED="); putu(out, cap, &n, r->failed); put(out, cap, &n, "\n");
    put(out, cap, &n, "BLOCKED="); putu(out, cap, &n, r->blocked); put(out, cap, &n, "\n");
    put(out, cap, &n, "OVERLAP_MEASURED="); putu(out, cap, &n, r->overlap); put(out, cap, &n, "\n");
    put(out, cap, &n, "WALL_US="); putu(out, cap, &n, r->wall_us); put(out, cap, &n, "\n");
    put(out, cap, &n, "WORK_US="); putu(out, cap, &n, r->work_us); put(out, cap, &n, "\n");
    put(out, cap, &n, "CONSENSUS="); putu(out, cap, &n, r->consensus); put(out, cap, &n, "\n");
    put(out, cap, &n, "SHARED_BYTES="); putu(out, cap, &n, r->shared_bytes); put(out, cap, &n, "\n");
    put(out, cap, &n, "SHARED_RECORDS="); putu(out, cap, &n, r->shared_records); put(out, cap, &n, "\n");
    put(out, cap, &n, "PROCESSORS="); putu(out, cap, &n, r->processors); put(out, cap, &n, "\n");
    put(out, cap, &n, "WORKER_CAP="); putu(out, cap, &n, r->worker_cap); put(out, cap, &n, "\n");
    put(out, cap, &n, "AGG_SUM="); puti(out, cap, &n, r->agg_sum); put(out, cap, &n, "\n");
    put(out, cap, &n, "HYPOTHESIS_EVAL="); putu(out, cap, &n, r->hyp); put(out, cap, &n, "\n");
    put(out, cap, &n, "HYP_TARGET="); puti(out, cap, &n, r->target); put(out, cap, &n, "\n");
    put(out, cap, &n, "HYP_MATCHED="); putu(out, cap, &n, r->matched); put(out, cap, &n, "\n");
    put(out, cap, &n, "MIND_INPROCESS_CONCURRENT=0\n");
    put(out, cap, &n, "COLLECTIVE_INTELLIGENCE=UNPROVEN\n");
    for (i = 0; i < r->tasks; i++) {
        put(out, cap, &n, "task "); putu(out, cap, &n, i);
        put(out, cap, &n, " session "); put(out, cap, &n, r->task[i].session);
        put(out, cap, &n, " worker "); putu(out, cap, &n, r->task[i].worker);
        put(out, cap, &n, " state "); putu(out, cap, &n, r->task[i].state);
        put(out, cap, &n, " value "); puti(out, cap, &n, r->task[i].value);
        put(out, cap, &n, " expr "); put(out, cap, &n, r->task[i].expr); put(out, cap, &n, "\n");
    }
    return n;
}
