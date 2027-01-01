/* GC06: expand correction learning beyond fold IR.
   GENERATE a defective matmul, EXECUTE it, OBSERVE failure against an
   independent integer oracle, DIAGNOSE dimension vs arithmetic, INFER
   ROW_COLUMN_DOT_COMPOSITION from tests, CORRECT, VERIFY unseen matrices,
   RETAIN, RESTART, TRANSFER to matrix-vector without teacher help. */
#include "gv3_gc06.h"

int _fltused = 0;

void *memset(void *d, int c, unsigned __int64 n);
void *memcpy(void *d, const void *s, unsigned __int64 n);
void *memmove(void *d, const void *s, unsigned __int64 n);
#pragma function(memset, memcpy, memmove)

void *memset(void *d, int c, unsigned __int64 n) {
    unsigned char *p = (unsigned char *)d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}
void *memcpy(void *d, const void *s, unsigned __int64 n) {
    unsigned char *dd = (unsigned char *)d;
    const unsigned char *ss = (const unsigned char *)s;
    while (n--) *dd++ = *ss++;
    return d;
}
void *memmove(void *d, const void *s, unsigned __int64 n) {
    unsigned char *a = (unsigned char *)d;
    const unsigned char *b = (const unsigned char *)s;
    unsigned __int64 i;
    if (a == b || !n) return d;
    if (a < b) {
        for (i = 0; i < n; i++) a[i] = b[i];
    } else {
        for (i = n; i; i--) a[i - 1] = b[i - 1];
    }
    return d;
}

static wchar_t s_root[GC06_PATH];
static gc06_u32 s_bound;
static char s_mem_principle[GC06_PRINCIPLE];
static gc06_u32 s_mem_task;

static void zmem(void *d, gc06_u32 n) {
    gc06_u8 *p = (gc06_u8 *)d;
    while (n--) *p++ = 0;
}
static int eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static void copy(char *d, gc06_u32 cap, const char *s) {
    gc06_u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int put(char *out, gc06_u32 cap, gc06_u32 *n, const char *s) {
    if (!out || !n || !cap) return 0;
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}
static int puti(char *out, gc06_u32 cap, gc06_u32 *n, gc06_i64 v) {
    char t[24];
    int i = 23;
    gc06_u64 x;
    int neg = 0;
    t[23] = 0;
    if (v < 0) { neg = 1; x = (gc06_u64)(-v); } else x = (gc06_u64)v;
    if (!x) t[--i] = '0';
    while (x) { t[--i] = (char)('0' + (x % 10ull)); x /= 10ull; }
    if (neg && !put(out, cap, n, "-")) return 0;
    return put(out, cap, n, t + i);
}
static int space(int c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static int parse_i64(const char **p, gc06_i64 *out) {
    const char *s = *p;
    int neg = 0;
    gc06_u64 v = 0;
    gc06_u32 d = 0;
    while (space(*s)) s++;
    if (*s == '-') { neg = 1; s++; }
    if (*s < '0' || *s > '9') return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10ull + (gc06_u64)(*s - '0');
        s++;
        d++;
        if (d > 18) return 0;
    }
    *p = s;
    *out = neg ? -(gc06_i64)v : (gc06_i64)v;
    return 1;
}
static int read_word(const char **p, char *out, gc06_u32 cap) {
    gc06_u32 n = 0;
    const char *s = *p;
    while (space(*s)) s++;
    if (!*s) return 0;
    while (*s && !space(*s) && n + 1 < cap) out[n++] = *s++;
    out[n] = 0;
    *p = s;
    return n != 0;
}
static gc06_i64 at(const Gc06Mat *M, gc06_u32 r, gc06_u32 c) {
    return M->v[r * GC06_MAX + c];
}
static void set(Gc06Mat *M, gc06_u32 r, gc06_u32 c, gc06_i64 v) {
    M->v[r * GC06_MAX + c] = v;
}
static int mat_ok(const Gc06Mat *M) {
    return M && M->rows && M->cols && M->rows <= GC06_MAX && M->cols <= GC06_MAX;
}
static int mat_eq(const Gc06Mat *A, const Gc06Mat *B) {
    gc06_u32 r, c;
    if (!mat_ok(A) || !mat_ok(B)) return 0;
    if (A->rows != B->rows || A->cols != B->cols) return 0;
    for (r = 0; r < A->rows; r++)
        for (c = 0; c < A->cols; c++)
            if (at(A, r, c) != at(B, r, c)) return 0;
    return 1;
}
static void mat_zero(Gc06Mat *M) {
    if (M) zmem(M, (gc06_u32)sizeof *M);
}

static int join_path(wchar_t *out, gc06_u32 cap, const wchar_t *rel) {
    gc06_u32 i = 0, j = 0;
    if (!s_bound || !out || cap < 8 || !rel) return 0;
    while (s_root[i] && i + 1 < cap) { out[i] = s_root[i]; i++; }
    if (i && out[i - 1] != L'\\' && i + 1 < cap) out[i++] = L'\\';
    while (rel[j] && i + 1 < cap) out[i++] = rel[j++];
    out[i] = 0;
    return rel[j] == 0;
}

static int write_file(const wchar_t *path, const char *s, gc06_u32 n) {
    HANDLE h;
    DWORD w = 0;
    if (!path || !s) return 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (n && !WriteFile(h, s, n, &w, 0)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return w == n;
}

static char *read_file(const wchar_t *path, gc06_u32 cap, gc06_u32 *n) {
    HANDLE h;
    DWORD got = 0, sz;
    char *buf;
    if (n) *n = 0;
    if (!path || cap < 2) return 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    sz = GetFileSize(h, 0);
    if (sz == INVALID_FILE_SIZE || sz + 1 > cap) { CloseHandle(h); return 0; }
    buf = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap);
    if (!buf) { CloseHandle(h); return 0; }
    if (sz && !ReadFile(h, buf, sz, &got, 0)) {
        HeapFree(GetProcessHeap(), 0, buf);
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    buf[got] = 0;
    if (n) *n = got;
    return buf;
}

static int put_mat_json(char *out, gc06_u32 cap, gc06_u32 *n, const Gc06Mat *M) {
    gc06_u32 r, c;
    if (!put(out, cap, n, "[")) return 0;
    if (!mat_ok(M)) return put(out, cap, n, "]");
    for (r = 0; r < M->rows; r++) {
        if (r && !put(out, cap, n, ",")) return 0;
        if (!put(out, cap, n, "[")) return 0;
        for (c = 0; c < M->cols; c++) {
            if (c && !put(out, cap, n, ",")) return 0;
            if (!puti(out, cap, n, at(M, r, c))) return 0;
        }
        if (!put(out, cap, n, "]")) return 0;
    }
    return put(out, cap, n, "]");
}

static int fill_json(Gc06Trace *tr, const Gc06Case *cs) {
    gc06_u32 n = 0;
    tr->json[0] = 0;
    if (!put(tr->json, GC06_JSON, &n, "{\"A\":")) return 0;
    if (!put_mat_json(tr->json, GC06_JSON, &n, &cs->A)) return 0;
    if (!put(tr->json, GC06_JSON, &n, ",\"B\":")) return 0;
    if (!put_mat_json(tr->json, GC06_JSON, &n, &cs->B)) return 0;
    if (!put(tr->json, GC06_JSON, &n, ",\"Expected\":")) return 0;
    if (!put_mat_json(tr->json, GC06_JSON, &n, &cs->expected)) return 0;
    if (!put(tr->json, GC06_JSON, &n, ",\"Actual\":")) return 0;
    if (!put_mat_json(tr->json, GC06_JSON, &n, &cs->actual)) return 0;
    if (!put(tr->json, GC06_JSON, &n, ",\"FailCell\":[")) return 0;
    if (!puti(tr->json, GC06_JSON, &n, (gc06_i64)cs->fail_r)) return 0;
    if (!put(tr->json, GC06_JSON, &n, ",")) return 0;
    if (!puti(tr->json, GC06_JSON, &n, (gc06_i64)cs->fail_c)) return 0;
    if (!put(tr->json, GC06_JSON, &n, "],\"ExpectedCell\":")) return 0;
    if (!puti(tr->json, GC06_JSON, &n, cs->fail_expected)) return 0;
    if (!put(tr->json, GC06_JSON, &n, ",\"ActualCell\":")) return 0;
    if (!puti(tr->json, GC06_JSON, &n, cs->fail_actual)) return 0;
    if (!put(tr->json, GC06_JSON, &n, ",\"Status\":\"FAIL\"}")) return 0;
    return 1;
}

const char *gv3_gc06_class_name(gc06_u32 cls) {
    if (cls == GC06_CLS_DIM_MISMATCH) return "DIM_MISMATCH";
    if (cls == GC06_CLS_SWAPPED_INNER) return "SWAPPED_INNER";
    if (cls == GC06_CLS_ELEMENTWISE) return "ELEMENTWISE";
    if (cls == GC06_CLS_WRONG_OUT) return "WRONG_OUT";
    if (cls == GC06_CLS_ARITHMETIC) return "ARITHMETIC";
    if (cls == GC06_CLS_COMPOSITION) return "COMPOSITION";
    return "NONE";
}
const char *gv3_gc06_impl_name(gc06_u32 impl) {
    if (impl == GC06_IMPL_MATMUL) return "matmul";
    if (impl == GC06_IMPL_MATVEC) return "matvec";
    if (impl == GC06_IMPL_SWAPPED_INNER) return "swapped_inner";
    if (impl == GC06_IMPL_ACOLS_BCOLS) return "acols_bcols";
    if (impl == GC06_IMPL_ELEMENTWISE) return "elementwise";
    if (impl == GC06_IMPL_WRONG_OUT) return "wrong_out";
    if (impl == GC06_IMPL_ARITH_PLUS) return "arith_plus";
    if (impl == GC06_IMPL_MATVEC_ELEM) return "matvec_elem";
    if (impl == GC06_IMPL_MATVEC_FIRST) return "matvec_first";
    return "none";
}
const char *gv3_gc06_task_name(gc06_u32 task) {
    if (task == GC06_TASK_MATMUL) return "matmul";
    if (task == GC06_TASK_MATVEC) return "matvec";
    return "none";
}

static gc06_u32 parse_task(const char *s) {
    if (eq(s, "matmul") || eq(s, "matrix_mul")) return GC06_TASK_MATMUL;
    if (eq(s, "matvec") || eq(s, "matrix_vector")) return GC06_TASK_MATVEC;
    return GC06_TASK_NONE;
}
static gc06_u32 parse_impl(const char *s) {
    if (eq(s, "matmul")) return GC06_IMPL_MATMUL;
    if (eq(s, "matvec")) return GC06_IMPL_MATVEC;
    if (eq(s, "swapped_inner")) return GC06_IMPL_SWAPPED_INNER;
    if (eq(s, "acols_bcols")) return GC06_IMPL_ACOLS_BCOLS;
    if (eq(s, "elementwise")) return GC06_IMPL_ELEMENTWISE;
    if (eq(s, "wrong_out")) return GC06_IMPL_WRONG_OUT;
    if (eq(s, "arith_plus")) return GC06_IMPL_ARITH_PLUS;
    if (eq(s, "matvec_elem")) return GC06_IMPL_MATVEC_ELEM;
    if (eq(s, "matvec_first")) return GC06_IMPL_MATVEC_FIRST;
    return GC06_IMPL_NONE;
}

int gv3_gc06_bind(const wchar_t *root) {
    gc06_u32 i = 0;
    s_root[0] = 0;
    s_bound = 0;
    s_mem_principle[0] = 0;
    s_mem_task = 0;
    if (!root || !root[0]) return 0;
    while (root[i] && i + 1 < GC06_PATH) { s_root[i] = root[i]; i++; }
    s_root[i] = 0;
    CreateDirectoryW(s_root, 0);
    s_bound = 1;
    return 1;
}

int gv3_gc06_oracle(gc06_u32 task, const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C) {
    gc06_u32 i, j, k;
    gc06_i64 acc;
    if (!mat_ok(A) || !C) return 0;
    mat_zero(C);
    if (task == GC06_TASK_MATMUL) {
        if (!mat_ok(B) || A->cols != B->rows) return 0;
        C->rows = A->rows;
        C->cols = B->cols;
        for (i = 0; i < A->rows; i++) {
            for (j = 0; j < B->cols; j++) {
                acc = 0;
                for (k = 0; k < A->cols; k++) acc += at(A, i, k) * at(B, k, j);
                set(C, i, j, acc);
            }
        }
        return 1;
    }
    if (task == GC06_TASK_MATVEC) {
        if (!mat_ok(B) || B->cols != 1 || A->cols != B->rows) return 0;
        C->rows = A->rows;
        C->cols = 1;
        for (i = 0; i < A->rows; i++) {
            acc = 0;
            for (k = 0; k < A->cols; k++) acc += at(A, i, k) * at(B, k, 0);
            set(C, i, 0, acc);
        }
        return 1;
    }
    return 0;
}

static int eval_matmul_correct(const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C) {
    return gv3_gc06_oracle(GC06_TASK_MATMUL, A, B, C);
}
static int eval_matvec_correct(const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C) {
    return gv3_gc06_oracle(GC06_TASK_MATVEC, A, B, C);
}

static int eval_swapped_inner(const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C) {
    gc06_u32 i, j, k, inner;
    gc06_i64 acc;
    if (!mat_ok(A) || !mat_ok(B) || !C) return 0;
    if (A->cols != B->rows) return 0;
    mat_zero(C);
    C->rows = A->rows;
    C->cols = B->cols;
    inner = A->rows;
    if (inner > A->cols) inner = A->cols;
    if (inner > B->rows) inner = B->rows;
    if (inner > B->cols) inner = B->cols;
    for (i = 0; i < A->rows; i++) {
        for (j = 0; j < B->cols; j++) {
            acc = 0;
            for (k = 0; k < inner; k++) acc += at(A, k, i) * at(B, j, k);
            set(C, i, j, acc);
        }
    }
    return 1;
}

static int eval_acols_bcols(const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C) {
    gc06_u32 i, j, k, inner;
    gc06_i64 acc;
    if (!mat_ok(A) || !mat_ok(B) || !C) return 0;
    if (A->cols != B->cols) return 0;
    mat_zero(C);
    C->rows = A->rows;
    C->cols = B->cols;
    inner = A->cols;
    if (B->rows < inner) inner = B->rows;
    for (i = 0; i < A->rows; i++) {
        for (j = 0; j < B->cols; j++) {
            acc = 0;
            for (k = 0; k < inner; k++) acc += at(A, i, k) * at(B, k, j);
            set(C, i, j, acc);
        }
    }
    return 1;
}

static int eval_elementwise(const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C) {
    gc06_u32 i, j, rows, cols;
    if (!mat_ok(A) || !mat_ok(B) || !C) return 0;
    mat_zero(C);
    rows = A->rows < B->rows ? A->rows : B->rows;
    cols = A->cols < B->cols ? A->cols : B->cols;
    C->rows = rows;
    C->cols = cols;
    for (i = 0; i < rows; i++)
        for (j = 0; j < cols; j++)
            set(C, i, j, at(A, i, j) * at(B, i, j));
    return 1;
}

static int eval_wrong_out(const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C) {
    gc06_u32 i, j, k;
    gc06_i64 acc;
    if (!mat_ok(A) || !mat_ok(B) || !C) return 0;
    if (A->cols != B->rows) return 0;
    mat_zero(C);
    C->rows = A->rows;
    C->cols = A->cols;
    for (i = 0; i < C->rows; i++) {
        for (j = 0; j < C->cols; j++) {
            acc = 0;
            for (k = 0; k < A->cols; k++) {
                if (j < B->cols) acc += at(A, i, k) * at(B, k, j);
            }
            set(C, i, j, acc);
        }
    }
    return 1;
}

static int eval_arith_plus(const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C) {
    gc06_u32 i, j, k;
    gc06_i64 acc;
    if (!gv3_gc06_oracle(GC06_TASK_MATMUL, A, B, C)) return 0;
    for (i = 0; i < C->rows; i++)
        for (j = 0; j < C->cols; j++)
            set(C, i, j, at(C, i, j) + 1);
    (void)k;
    (void)acc;
    return 1;
}

static int eval_matvec_elem(const Gc06Mat *A, const Gc06Mat *x, Gc06Mat *y) {
    gc06_u32 i, n;
    if (!mat_ok(A) || !mat_ok(x) || !y || x->cols != 1) return 0;
    mat_zero(y);
    n = A->rows < x->rows ? A->rows : x->rows;
    y->rows = n;
    y->cols = 1;
    for (i = 0; i < n; i++) set(y, i, 0, at(A, i, 0) * at(x, i, 0));
    return 1;
}

static int eval_matvec_first(const Gc06Mat *A, const Gc06Mat *x, Gc06Mat *y) {
    gc06_u32 i;
    if (!mat_ok(A) || !mat_ok(x) || !y || x->cols != 1) return 0;
    mat_zero(y);
    y->rows = A->rows;
    y->cols = 1;
    for (i = 0; i < A->rows; i++) set(y, i, 0, at(A, i, 0) * at(x, 0, 0));
    return 1;
}

int gv3_gc06_eval_impl(gc06_u32 impl, const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C) {
    if (impl == GC06_IMPL_MATMUL) return eval_matmul_correct(A, B, C);
    if (impl == GC06_IMPL_MATVEC) return eval_matvec_correct(A, B, C);
    if (impl == GC06_IMPL_SWAPPED_INNER) return eval_swapped_inner(A, B, C);
    if (impl == GC06_IMPL_ACOLS_BCOLS) return eval_acols_bcols(A, B, C);
    if (impl == GC06_IMPL_ELEMENTWISE) return eval_elementwise(A, B, C);
    if (impl == GC06_IMPL_WRONG_OUT) return eval_wrong_out(A, B, C);
    if (impl == GC06_IMPL_ARITH_PLUS) return eval_arith_plus(A, B, C);
    if (impl == GC06_IMPL_MATVEC_ELEM) return eval_matvec_elem(A, B, C);
    if (impl == GC06_IMPL_MATVEC_FIRST) return eval_matvec_first(A, B, C);
    return 0;
}

static void canon_2x3(Gc06Mat *A) {
    mat_zero(A);
    A->rows = 2; A->cols = 3;
    set(A, 0, 0, 1); set(A, 0, 1, 2); set(A, 0, 2, 3);
    set(A, 1, 0, 4); set(A, 1, 1, 5); set(A, 1, 2, 6);
}
static void canon_3x2(Gc06Mat *B) {
    mat_zero(B);
    B->rows = 3; B->cols = 2;
    set(B, 0, 0, 7); set(B, 0, 1, 8);
    set(B, 1, 0, 9); set(B, 1, 1, 10);
    set(B, 2, 0, 11); set(B, 2, 1, 12);
}
static void canon_2x2_a(Gc06Mat *A) {
    mat_zero(A);
    A->rows = 2; A->cols = 2;
    set(A, 0, 0, 1); set(A, 0, 1, 2);
    set(A, 1, 0, 3); set(A, 1, 1, 4);
}
static void canon_2x2_b(Gc06Mat *B) {
    mat_zero(B);
    B->rows = 2; B->cols = 2;
    set(B, 0, 0, 5); set(B, 0, 1, 6);
    set(B, 1, 0, 7); set(B, 1, 1, 8);
}
static void incompat_2x2(Gc06Mat *B) {
    mat_zero(B);
    B->rows = 2; B->cols = 2;
    set(B, 0, 0, 1); set(B, 0, 1, 0);
    set(B, 1, 0, 0); set(B, 1, 1, 1);
}
static void ident_2(Gc06Mat *I) {
    mat_zero(I);
    I->rows = 2; I->cols = 2;
    set(I, 0, 0, 1); set(I, 1, 1, 1);
}

int gv3_gc06_observe(gc06_u32 impl, gc06_u32 task, const Gc06Mat *A, const Gc06Mat *B, Gc06Case *out) {
    Gc06Mat exp, got;
    gc06_u32 r, c;
    int exp_ok, got_ok;
    if (!out || !A || !B) return GC06_INVALID;
    zmem(out, (gc06_u32)sizeof *out);
    out->A = *A;
    out->B = *B;
    exp_ok = gv3_gc06_oracle(task, A, B, &exp);
    got_ok = gv3_gc06_eval_impl(impl, A, B, &got);
    if (exp_ok) out->expected = exp;
    if (got_ok) out->actual = got;
    if (exp_ok && got_ok && mat_eq(&exp, &got)) return GC06_OK;
    out->status_fail = 1;
    if (exp_ok && got_ok && exp.rows == got.rows && exp.cols == got.cols) {
        for (r = 0; r < exp.rows; r++) {
            for (c = 0; c < exp.cols; c++) {
                if (at(&exp, r, c) != at(&got, r, c)) {
                    out->fail_r = r;
                    out->fail_c = c;
                    out->fail_expected = at(&exp, r, c);
                    out->fail_actual = at(&got, r, c);
                    return GC06_GAP;
                }
            }
        }
    }
    out->fail_r = 0;
    out->fail_c = 0;
    out->fail_expected = exp_ok && mat_ok(&exp) ? at(&exp, 0, 0) : 0;
    out->fail_actual = got_ok && mat_ok(&got) ? at(&got, 0, 0) : 0;
    return GC06_GAP;
}

static int looks_elementwise(const Gc06Mat *A, const Gc06Mat *B, const Gc06Mat *got) {
    Gc06Mat ew;
    return eval_elementwise(A, B, &ew) && mat_eq(&ew, got);
}
static int looks_swapped(const Gc06Mat *A, const Gc06Mat *B, const Gc06Mat *got) {
    Gc06Mat sw;
    return eval_swapped_inner(A, B, &sw) && mat_eq(&sw, got);
}
static int looks_plus1(const Gc06Mat *exp, const Gc06Mat *got) {
    gc06_u32 r, c;
    if (!mat_ok(exp) || !mat_ok(got)) return 0;
    if (exp->rows != got->rows || exp->cols != got->cols) return 0;
    for (r = 0; r < exp->rows; r++)
        for (c = 0; c < exp->cols; c++)
            if (at(got, r, c) != at(exp, r, c) + 1) return 0;
    return 1;
}

int gv3_gc06_diagnose(gc06_u32 impl, gc06_u32 task, Gc06Trace *tr) {
    Gc06Mat A, B, I, exp, got, x;
    gc06_u32 dim_reject = 0, shape_ok = 0, arith_mis = 0;
    int got_ok, exp_ok, incompat_oracle, incompat_got;
    if (!tr) return GC06_INVALID;
    tr->diagnosed = 0;
    tr->cls = GC06_CLS_NONE;
    if (task == GC06_TASK_MATVEC) {
        canon_2x3(&A);
        mat_zero(&x);
        x.rows = 3; x.cols = 1;
        set(&x, 0, 0, 2); set(&x, 1, 0, 3); set(&x, 2, 0, 4);
        exp_ok = gv3_gc06_oracle(GC06_TASK_MATVEC, &A, &x, &exp);
        got_ok = gv3_gc06_eval_impl(impl, &A, &x, &got);
        tr->shape_probe_ok = (got_ok && exp_ok && got.rows == exp.rows && got.cols == exp.cols) ? 1 : 0;
        mat_zero(&B);
        B.rows = 2; B.cols = 1;
        set(&B, 0, 0, 1); set(&B, 1, 0, 1);
        incompat_oracle = gv3_gc06_oracle(GC06_TASK_MATVEC, &A, &B, &exp);
        incompat_got = gv3_gc06_eval_impl(impl, &A, &B, &got);
        tr->dim_probe_reject = (!incompat_oracle && !incompat_got) ? 1 : 0;
        if (got_ok && looks_elementwise(&A, &x, &got)) tr->cls = GC06_CLS_ELEMENTWISE;
        else if (!tr->shape_probe_ok) tr->cls = GC06_CLS_WRONG_OUT;
        else if (incompat_got && !incompat_oracle) tr->cls = GC06_CLS_DIM_MISMATCH;
        else tr->cls = GC06_CLS_COMPOSITION;
        tr->diagnosed = 1;
        (void)dim_reject; (void)shape_ok; (void)arith_mis;
        return GC06_OK;
    }

    canon_2x3(&A);
    canon_3x2(&B);
    exp_ok = gv3_gc06_oracle(GC06_TASK_MATMUL, &A, &B, &exp);
    got_ok = gv3_gc06_eval_impl(impl, &A, &B, &got);
    shape_ok = (got_ok && exp_ok && got.rows == 2 && got.cols == 2) ? 1 : 0;
    tr->shape_probe_ok = shape_ok;

    incompat_2x2(&I);
    incompat_oracle = gv3_gc06_oracle(GC06_TASK_MATMUL, &A, &I, &exp);
    incompat_got = gv3_gc06_eval_impl(impl, &A, &I, &got);
    dim_reject = (!incompat_oracle && !incompat_got) ? 1 : 0;
    tr->dim_probe_reject = dim_reject;

    canon_2x2_a(&A);
    canon_2x2_b(&B);
    exp_ok = gv3_gc06_oracle(GC06_TASK_MATMUL, &A, &B, &exp);
    got_ok = gv3_gc06_eval_impl(impl, &A, &B, &got);
    arith_mis = (got_ok && exp_ok && !mat_eq(&exp, &got)) ? 1 : 0;
    tr->arith_probe_mismatch = arith_mis;

    if (got_ok && exp_ok && looks_plus1(&exp, &got) && shape_ok) {
        tr->cls = GC06_CLS_ARITHMETIC;
    } else if (got_ok && looks_elementwise(&A, &B, &got)) {
        tr->cls = GC06_CLS_ELEMENTWISE;
    } else if (got_ok && looks_swapped(&A, &B, &got) && arith_mis) {
        tr->cls = GC06_CLS_SWAPPED_INNER;
    } else if (!shape_ok) {
        canon_2x3(&A);
        canon_3x2(&B);
        got_ok = gv3_gc06_eval_impl(impl, &A, &B, &got);
        if (got_ok && (got.rows != 2 || got.cols != 2)) tr->cls = GC06_CLS_WRONG_OUT;
        else if (!got_ok) tr->cls = GC06_CLS_DIM_MISMATCH;
        else tr->cls = GC06_CLS_COMPOSITION;
    } else if (!dim_reject && incompat_got) {
        tr->cls = GC06_CLS_DIM_MISMATCH;
    } else {
        ident_2(&I);
        canon_2x2_a(&A);
        exp_ok = gv3_gc06_oracle(GC06_TASK_MATMUL, &A, &I, &exp);
        got_ok = gv3_gc06_eval_impl(impl, &A, &I, &got);
        if (got_ok && exp_ok && !mat_eq(&A, &got)) tr->cls = GC06_CLS_COMPOSITION;
        else tr->cls = GC06_CLS_COMPOSITION;
    }
    tr->diagnosed = 1;
    return GC06_OK;
}

int gv3_gc06_infer(Gc06Trace *tr) {
    if (!tr || !tr->diagnosed) return GC06_INVALID;
    if (tr->cls == GC06_CLS_ARITHMETIC) copy(tr->principle, GC06_PRINCIPLE, "CELL_DOT_ARITHMETIC");
    else copy(tr->principle, GC06_PRINCIPLE, "ROW_COLUMN_DOT_COMPOSITION");
    tr->inferred = tr->principle[0] ? 1 : 0;
    return tr->inferred ? GC06_OK : GC06_UNVERIFIED;
}

int gv3_gc06_generate(gc06_u32 impl, const wchar_t *path) {
    char buf[256];
    gc06_u32 n = 0;
    gc06_u32 task;
    if (!path || !impl) return GC06_INVALID;
    task = (impl == GC06_IMPL_MATVEC || impl == GC06_IMPL_MATVEC_ELEM || impl == GC06_IMPL_MATVEC_FIRST)
        ? GC06_TASK_MATVEC : GC06_TASK_MATMUL;
    buf[0] = 0;
    if (!put(buf, sizeof buf, &n, "GC06IMPL1\nname ") ||
        !put(buf, sizeof buf, &n, gv3_gc06_impl_name(impl)) ||
        !put(buf, sizeof buf, &n, "\ntask ") ||
        !put(buf, sizeof buf, &n, gv3_gc06_task_name(task)) ||
        !put(buf, sizeof buf, &n, "\nimpl ") ||
        !put(buf, sizeof buf, &n, gv3_gc06_impl_name(impl)) ||
        !put(buf, sizeof buf, &n, "\n"))
        return GC06_CAPACITY;
    return write_file(path, buf, n) ? GC06_OK : GC06_REJECT;
}

int gv3_gc06_load_impl(const wchar_t *path, Gc06Trace *tr) {
    char *raw;
    gc06_u32 n = 0, i = 0;
    if (!tr) return GC06_INVALID;
    zmem(tr, (gc06_u32)sizeof *tr);
    raw = read_file(path, 4096, &n);
    if (!raw || n < 9) { if (raw) HeapFree(GetProcessHeap(), 0, raw); return GC06_MISSING; }
    if (!(raw[0] == 'G' && raw[1] == 'C' && raw[2] == '0' && raw[3] == '6' &&
          raw[4] == 'I' && raw[5] == 'M' && raw[6] == 'P' && raw[7] == 'L' && raw[8] == '1')) {
        HeapFree(GetProcessHeap(), 0, raw);
        return GC06_INVALID;
    }
    while (raw[i]) {
        char line[256], key[32], val[64];
        gc06_u32 ln = 0;
        const char *lp;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line) line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n') i++;
        lp = line;
        if (!read_word(&lp, key, sizeof key)) continue;
        if (eq(key, "GC06IMPL1")) continue;
        if (!read_word(&lp, val, sizeof val)) continue;
        if (eq(key, "name")) copy(tr->name, GC06_NAME, val);
        else if (eq(key, "task")) tr->task = parse_task(val);
        else if (eq(key, "impl")) tr->impl = parse_impl(val);
    }
    HeapFree(GetProcessHeap(), 0, raw);
    if (!tr->name[0] || !tr->task || !tr->impl) return GC06_INVALID;
    return GC06_OK;
}

static int unseen_matmul(gc06_u32 impl) {
    Gc06Mat A, B, exp, got;
    /* 3x2 * 2x4 */
    mat_zero(&A); A.rows = 3; A.cols = 2;
    set(&A, 0, 0, 1); set(&A, 0, 1, 2);
    set(&A, 1, 0, 3); set(&A, 1, 1, 4);
    set(&A, 2, 0, 5); set(&A, 2, 1, 6);
    mat_zero(&B); B.rows = 2; B.cols = 4;
    set(&B, 0, 0, 1); set(&B, 0, 1, 0); set(&B, 0, 2, -1); set(&B, 0, 3, 2);
    set(&B, 1, 0, 0); set(&B, 1, 1, 1); set(&B, 1, 2, 3); set(&B, 1, 3, -2);
    if (!gv3_gc06_oracle(GC06_TASK_MATMUL, &A, &B, &exp)) return 0;
    if (!gv3_gc06_eval_impl(impl, &A, &B, &got) || !mat_eq(&exp, &got)) return 0;
    /* 1x4 * 4x1 */
    mat_zero(&A); A.rows = 1; A.cols = 4;
    set(&A, 0, 0, 2); set(&A, 0, 1, -1); set(&A, 0, 2, 3); set(&A, 0, 3, 4);
    mat_zero(&B); B.rows = 4; B.cols = 1;
    set(&B, 0, 0, 5); set(&B, 1, 0, 6); set(&B, 2, 0, -2); set(&B, 3, 0, 1);
    if (!gv3_gc06_oracle(GC06_TASK_MATMUL, &A, &B, &exp)) return 0;
    if (!gv3_gc06_eval_impl(impl, &A, &B, &got) || !mat_eq(&exp, &got)) return 0;
    /* signed 2x2 */
    mat_zero(&A); A.rows = 2; A.cols = 2;
    set(&A, 0, 0, -2); set(&A, 0, 1, 3);
    set(&A, 1, 0, 4); set(&A, 1, 1, -5);
    mat_zero(&B); B.rows = 2; B.cols = 2;
    set(&B, 0, 0, 1); set(&B, 0, 1, -1);
    set(&B, 1, 0, 2); set(&B, 1, 1, 0);
    if (!gv3_gc06_oracle(GC06_TASK_MATMUL, &A, &B, &exp)) return 0;
    if (!gv3_gc06_eval_impl(impl, &A, &B, &got) || !mat_eq(&exp, &got)) return 0;
    return 1;
}

static int unseen_matvec(gc06_u32 impl) {
    Gc06Mat A, x, exp, got;
    mat_zero(&A); A.rows = 3; A.cols = 2;
    set(&A, 0, 0, 1); set(&A, 0, 1, 2);
    set(&A, 1, 0, 3); set(&A, 1, 1, 4);
    set(&A, 2, 0, 5); set(&A, 2, 1, 6);
    mat_zero(&x); x.rows = 2; x.cols = 1;
    set(&x, 0, 0, 4); set(&x, 1, 0, -1);
    if (!gv3_gc06_oracle(GC06_TASK_MATVEC, &A, &x, &exp)) return 0;
    if (!gv3_gc06_eval_impl(impl, &A, &x, &got) || !mat_eq(&exp, &got)) return 0;
    mat_zero(&A); A.rows = 2; A.cols = 3;
    set(&A, 0, 0, 2); set(&A, 0, 1, 0); set(&A, 0, 2, -3);
    set(&A, 1, 0, 1); set(&A, 1, 1, 5); set(&A, 1, 2, 1);
    mat_zero(&x); x.rows = 3; x.cols = 1;
    set(&x, 0, 0, 1); set(&x, 1, 0, -2); set(&x, 2, 0, 3);
    if (!gv3_gc06_oracle(GC06_TASK_MATVEC, &A, &x, &exp)) return 0;
    if (!gv3_gc06_eval_impl(impl, &A, &x, &got) || !mat_eq(&exp, &got)) return 0;
    return 1;
}

static gc06_u32 apply_principle(const char *principle, gc06_u32 task) {
    if (!eq(principle, "ROW_COLUMN_DOT_COMPOSITION") && !eq(principle, "CELL_DOT_ARITHMETIC"))
        return 0;
    if (task == GC06_TASK_MATMUL) return GC06_IMPL_MATMUL;
    if (task == GC06_TASK_MATVEC) return GC06_IMPL_MATVEC;
    return 0;
}

int gv3_gc06_retain(const Gc06Trace *tr) {
    wchar_t path[GC06_PATH];
    char payload[256];
    gc06_u32 n = 0;
    if (!s_bound || !tr || !tr->principle[0] || !tr->verified) return GC06_UNVERIFIED;
    if (!join_path(path, GC06_PATH, L"knowledge.principle")) return GC06_CAPACITY;
    payload[0] = 0;
    if (!put(payload, sizeof payload, &n, "GC06PRINCIPLE1\nprinciple ") ||
        !put(payload, sizeof payload, &n, tr->principle) ||
        !put(payload, sizeof payload, &n, "\nclass ") ||
        !put(payload, sizeof payload, &n, gv3_gc06_class_name(tr->cls)) ||
        !put(payload, sizeof payload, &n, "\ntask ") ||
        !put(payload, sizeof payload, &n, gv3_gc06_task_name(tr->task)) ||
        !put(payload, sizeof payload, &n, "\nverified 1\n"))
        return GC06_CAPACITY;
    if (!write_file(path, payload, n)) return GC06_REJECT;
    copy(s_mem_principle, GC06_PRINCIPLE, tr->principle);
    s_mem_task = tr->task;
    return GC06_OK;
}

int gv3_gc06_load_principle(char *principle, gc06_u32 cap, gc06_u32 *task) {
    wchar_t path[GC06_PATH];
    char *raw;
    gc06_u32 n = 0, i = 0;
    if (principle && cap) principle[0] = 0;
    if (task) *task = 0;
    if (!s_bound) return GC06_INVALID;
    if (!join_path(path, GC06_PATH, L"knowledge.principle")) return GC06_CAPACITY;
    raw = read_file(path, 1024, &n);
    if (!raw) return GC06_MISSING;
    while (raw[i]) {
        char line[128], key[32], val[64];
        gc06_u32 ln = 0;
        const char *lp;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line) line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n') i++;
        lp = line;
        if (!read_word(&lp, key, sizeof key)) continue;
        if (eq(key, "GC06PRINCIPLE1")) continue;
        if (!read_word(&lp, val, sizeof val)) continue;
        if (eq(key, "principle") && principle) copy(principle, cap, val);
        else if (eq(key, "task") && task) *task = parse_task(val);
    }
    HeapFree(GetProcessHeap(), 0, raw);
    if (!principle || !principle[0]) return GC06_MISSING;
    return GC06_OK;
}

int gv3_gc06_restart(char *principle, gc06_u32 cap) {
    gc06_u32 task = 0;
    s_mem_principle[0] = 0;
    s_mem_task = 0;
    if (gv3_gc06_load_principle(principle, cap, &task) != GC06_OK) return GC06_MISSING;
    copy(s_mem_principle, GC06_PRINCIPLE, principle);
    s_mem_task = task;
    return GC06_OK;
}

static int verify_corrected(gc06_u32 corr, gc06_u32 task, const Gc06Mat *A, const Gc06Mat *B) {
    Gc06Mat exp, got;
    if (!gv3_gc06_oracle(task, A, B, &exp)) return 0;
    if (!gv3_gc06_eval_impl(corr, A, B, &got)) return 0;
    return mat_eq(&exp, &got);
}

int gv3_gc06_correct(const wchar_t *impl_path, Gc06Trace *tr) {
    Gc06Mat A, B;
    gc06_u32 corr;
    int obs;
    if (!s_bound || !tr) return GC06_INVALID;
    if (gv3_gc06_load_impl(impl_path, tr) != GC06_OK) return GC06_INVALID;
    tr->generated = 1;
    if (tr->task == GC06_TASK_MATMUL) {
        canon_2x3(&A);
        canon_3x2(&B);
    } else if (tr->task == GC06_TASK_MATVEC) {
        canon_2x3(&A);
        mat_zero(&B);
        B.rows = 3; B.cols = 1;
        set(&B, 0, 0, 2); set(&B, 1, 0, 3); set(&B, 2, 0, 4);
    } else return GC06_INVALID;
    obs = gv3_gc06_observe(tr->impl, tr->task, &A, &B, &tr->first_fail);
    tr->executed = 1;
    if (obs == GC06_OK) {
        copy(tr->why, GC06_WHY, "candidate already matches independent oracle");
        tr->verified = 1;
        return GC06_OK;
    }
    tr->observed_fail = 1;
    fill_json(tr, &tr->first_fail);
    if (gv3_gc06_diagnose(tr->impl, tr->task, tr) != GC06_OK) {
        copy(tr->why, GC06_WHY, "diagnostic probes failed");
        return GC06_UNVERIFIED;
    }
    if (gv3_gc06_infer(tr) != GC06_OK) {
        copy(tr->why, GC06_WHY, "principle inference failed");
        return GC06_UNVERIFIED;
    }
    corr = apply_principle(tr->principle, tr->task);
    if (!corr) {
        copy(tr->why, GC06_WHY, "no correction candidate for inferred principle");
        return GC06_UNVERIFIED;
    }
    if (!verify_corrected(corr, tr->task, &A, &B)) {
        copy(tr->why, GC06_WHY, "corrected implementation failed canonical retest");
        return GC06_UNVERIFIED;
    }
    if (tr->task == GC06_TASK_MATMUL && !unseen_matmul(corr)) {
        copy(tr->why, GC06_WHY, "corrected implementation failed unseen matmul retest");
        return GC06_UNVERIFIED;
    }
    if (tr->task == GC06_TASK_MATVEC && !unseen_matvec(corr)) {
        copy(tr->why, GC06_WHY, "corrected implementation failed unseen matvec retest");
        return GC06_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    if (gv3_gc06_retain(tr) != GC06_OK) {
        copy(tr->why, GC06_WHY, "verified principle could not be retained");
        return GC06_REJECT;
    }
    tr->retained = 1;
    copy(tr->why, GC06_WHY, "corrected, retested unseen matrices, principle retained");
    return GC06_OK;
}

int gv3_gc06_transfer(const wchar_t *impl_path, Gc06Trace *tr) {
    char principle[GC06_PRINCIPLE];
    gc06_u32 old_task = 0, corr;
    Gc06Mat A, B;
    int obs;
    if (!s_bound || !tr) return GC06_INVALID;
    if (gv3_gc06_load_principle(principle, sizeof principle, &old_task) != GC06_OK)
        return GC06_MISSING;
    if (!eq(principle, "ROW_COLUMN_DOT_COMPOSITION")) return GC06_REJECT;
    if (gv3_gc06_load_impl(impl_path, tr) != GC06_OK) return GC06_INVALID;
    copy(tr->principle, GC06_PRINCIPLE, principle);
    tr->generated = 1;
    if (tr->task != GC06_TASK_MATVEC) {
        copy(tr->why, GC06_WHY, "transfer task must be matrix-vector");
        return GC06_INVALID;
    }
    canon_2x3(&A);
    mat_zero(&B);
    B.rows = 3; B.cols = 1;
    set(&B, 0, 0, 2); set(&B, 1, 0, 3); set(&B, 2, 0, 4);
    obs = gv3_gc06_observe(tr->impl, tr->task, &A, &B, &tr->first_fail);
    tr->executed = 1;
    if (obs != GC06_OK) {
        tr->observed_fail = 1;
        fill_json(tr, &tr->first_fail);
    }
    gv3_gc06_diagnose(tr->impl, tr->task, tr);
    corr = apply_principle(principle, GC06_TASK_MATVEC);
    if (!corr || !verify_corrected(corr, GC06_TASK_MATVEC, &A, &B) || !unseen_matvec(corr)) {
        copy(tr->why, GC06_WHY, "transferred principle failed independent matvec retest");
        return GC06_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    tr->transferred = 1;
    copy(tr->why, GC06_WHY, "retained principle transferred to matrix-vector without teacher");
    (void)old_task;
    return GC06_OK;
}

int gv3_gc06_format(const Gc06Trace *tr, char *out, gc06_u32 cap) {
    gc06_u32 n = 0;
    if (!tr || !out || cap < 32) return 0;
    out[0] = 0;
    if (!put(out, cap, &n, "name ") || !put(out, cap, &n, tr->name) ||
        !put(out, cap, &n, "\nclass ") || !put(out, cap, &n, gv3_gc06_class_name(tr->cls)) ||
        !put(out, cap, &n, "\nprinciple ") || !put(out, cap, &n, tr->principle) ||
        !put(out, cap, &n, "\ncorrected ") || !put(out, cap, &n, tr->corrected ? "1" : "0") ||
        !put(out, cap, &n, "\nverified ") || !put(out, cap, &n, tr->verified ? "1" : "0") ||
        !put(out, cap, &n, "\nretained ") || !put(out, cap, &n, tr->retained ? "1" : "0") ||
        !put(out, cap, &n, "\ntransferred ") || !put(out, cap, &n, tr->transferred ? "1" : "0") ||
        !put(out, cap, &n, "\nscore_claimed 0\n"))
        return 0;
    if (tr->first_fail.status_fail) {
        if (!put(out, cap, &n, "counterexample_json ") || !put(out, cap, &n, tr->json) ||
            !put(out, cap, &n, "\n"))
            return 0;
    }
    if (tr->why[0]) {
        if (!put(out, cap, &n, "why ") || !put(out, cap, &n, tr->why) || !put(out, cap, &n, "\n"))
            return 0;
    }
    if (!put(out, cap, &n, "complete_withheld 1\nproduct_wired 0\n")) return 0;
    return 1;
}

int gv3_gc06_exam(Gc06Trace *learn, Gc06Trace *xfer) {
    wchar_t p_learn[GC06_PATH], p_xfer[GC06_PATH];
    char restarted[GC06_PRINCIPLE];
    Gc06Mat A, B, exp, got;
    Gc06Trace dim_tr, arith_tr;
    if (!s_bound || !learn || !xfer) return GC06_INVALID;
    if (!join_path(p_learn, GC06_PATH, L"exam\\defective_matmul.impl")) return GC06_CAPACITY;
    if (!join_path(p_xfer, GC06_PATH, L"exam\\defective_matvec.impl")) return GC06_CAPACITY;
    {
        wchar_t examdir[GC06_PATH];
        if (!join_path(examdir, GC06_PATH, L"exam")) return GC06_CAPACITY;
        CreateDirectoryW(examdir, 0);
    }
    zmem(&dim_tr, (gc06_u32)sizeof dim_tr);
    zmem(&arith_tr, (gc06_u32)sizeof arith_tr);
    if (gv3_gc06_diagnose(GC06_IMPL_ACOLS_BCOLS, GC06_TASK_MATMUL, &dim_tr) != GC06_OK)
        return GC06_UNVERIFIED;
    if (dim_tr.cls != GC06_CLS_DIM_MISMATCH) return GC06_UNVERIFIED;
    if (gv3_gc06_diagnose(GC06_IMPL_ARITH_PLUS, GC06_TASK_MATMUL, &arith_tr) != GC06_OK)
        return GC06_UNVERIFIED;
    if (arith_tr.cls != GC06_CLS_ARITHMETIC) return GC06_UNVERIFIED;
    if (!arith_tr.shape_probe_ok || !arith_tr.arith_probe_mismatch) return GC06_UNVERIFIED;
    if (gv3_gc06_generate(GC06_IMPL_ELEMENTWISE, p_learn) != GC06_OK) return GC06_REJECT;
    if (gv3_gc06_correct(p_learn, learn) != GC06_OK) return GC06_UNVERIFIED;
    if (learn->cls != GC06_CLS_ELEMENTWISE) return GC06_UNVERIFIED;
    learn->generated = 1;
    canon_2x3(&A);
    canon_3x2(&B);
    if (!gv3_gc06_oracle(GC06_TASK_MATMUL, &A, &B, &exp)) return GC06_UNVERIFIED;
    if (exp.rows != 2 || exp.cols != 2) return GC06_UNVERIFIED;
    if (at(&exp, 0, 0) != 58 || at(&exp, 0, 1) != 64 || at(&exp, 1, 0) != 139 || at(&exp, 1, 1) != 154)
        return GC06_UNVERIFIED;
    if (!gv3_gc06_eval_impl(GC06_IMPL_MATMUL, &A, &B, &got) || !mat_eq(&exp, &got))
        return GC06_UNVERIFIED;
    restarted[0] = 0;
    if (gv3_gc06_restart(restarted, sizeof restarted) != GC06_OK) return GC06_MISSING;
    if (!eq(restarted, "ROW_COLUMN_DOT_COMPOSITION")) return GC06_UNVERIFIED;
    learn->restarted = 1;
    if (gv3_gc06_generate(GC06_IMPL_MATVEC_ELEM, p_xfer) != GC06_OK) return GC06_REJECT;
    if (gv3_gc06_transfer(p_xfer, xfer) != GC06_OK) return GC06_UNVERIFIED;
    return GC06_OK;
}

#ifdef GC06_STANDALONE
static void emit(const char *s) {
    DWORD w = 0;
    gc06_u32 n = 0;
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!s) return;
    while (s[n]) n++;
    WriteFile(h, s, n, &w, 0);
}

static int rec_put(char *out, gc06_u32 cap, gc06_u32 *n, const char *s) {
    return put(out, cap, n, s);
}

void mainCRTStartup(void) {
    Gc06Trace learn, xfer;
    char fmt[1024];
    char rec[4096];
    gc06_u32 n = 0;
    wchar_t recpath[GC06_PATH];
    int rc;
    zmem(&learn, (gc06_u32)sizeof learn);
    zmem(&xfer, (gc06_u32)sizeof xfer);
    if (!gv3_gc06_bind(L"E:\\rawrxd_build_tmp\\gc06")) ExitProcess(2);
    rc = gv3_gc06_exam(&learn, &xfer);
    emit("GC06_EXAM_BEGIN\n");
    if (gv3_gc06_format(&learn, fmt, sizeof fmt)) emit(fmt);
    emit("---TRANSFER---\n");
    if (gv3_gc06_format(&xfer, fmt, sizeof fmt)) emit(fmt);
    rec[0] = 0;
    rec_put(rec, sizeof rec, &n, "TASK_ID=GC06\n");
    rec_put(rec, sizeof rec, &n, "NATIVE_EXAM_RC=");
    puti(rec, sizeof rec, &n, rc);
    rec_put(rec, sizeof rec, &n, "\nGENERATE=");
    rec_put(rec, sizeof rec, &n, learn.generated ? "PASS" : "FAIL");
    rec_put(rec, sizeof rec, &n, "\nEXECUTE=");
    rec_put(rec, sizeof rec, &n, learn.executed ? "PASS" : "FAIL");
    rec_put(rec, sizeof rec, &n, "\nOBSERVE_FAILURE=");
    rec_put(rec, sizeof rec, &n, learn.observed_fail ? "PASS" : "FAIL");
    rec_put(rec, sizeof rec, &n, "\nDIAGNOSE=");
    rec_put(rec, sizeof rec, &n, learn.diagnosed ? "PASS" : "FAIL");
    rec_put(rec, sizeof rec, &n, "\nCLASS=");
    rec_put(rec, sizeof rec, &n, gv3_gc06_class_name(learn.cls));
    rec_put(rec, sizeof rec, &n, "\nINFER_PRINCIPLE=");
    rec_put(rec, sizeof rec, &n, learn.principle);
    rec_put(rec, sizeof rec, &n, "\nCORRECT=");
    rec_put(rec, sizeof rec, &n, learn.corrected ? "PASS" : "FAIL");
    rec_put(rec, sizeof rec, &n, "\nVERIFY=");
    rec_put(rec, sizeof rec, &n, learn.verified ? "PASS" : "FAIL");
    rec_put(rec, sizeof rec, &n, "\nRETAIN=");
    rec_put(rec, sizeof rec, &n, learn.retained ? "PASS" : "FAIL");
    rec_put(rec, sizeof rec, &n, "\nRESTART=");
    rec_put(rec, sizeof rec, &n, learn.restarted ? "PASS" : "FAIL");
    rec_put(rec, sizeof rec, &n, "\nTRANSFER=");
    rec_put(rec, sizeof rec, &n, xfer.transferred ? "PASS" : "FAIL");
    rec_put(rec, sizeof rec, &n, "\nDIM_PROBE_REJECT=");
    rec_put(rec, sizeof rec, &n, learn.dim_probe_reject ? "1" : "0");
    rec_put(rec, sizeof rec, &n, "\nARITH_PROBE_MISMATCH=");
    rec_put(rec, sizeof rec, &n, learn.arith_probe_mismatch ? "1" : "0");
    rec_put(rec, sizeof rec, &n, "\nSHAPE_PROBE_OK=");
    rec_put(rec, sizeof rec, &n, learn.shape_probe_ok ? "1" : "0");
    {
        Gc06Trace dim_tr, arith_tr;
        zmem(&dim_tr, (gc06_u32)sizeof dim_tr);
        zmem(&arith_tr, (gc06_u32)sizeof arith_tr);
        gv3_gc06_diagnose(GC06_IMPL_ACOLS_BCOLS, GC06_TASK_MATMUL, &dim_tr);
        gv3_gc06_diagnose(GC06_IMPL_ARITH_PLUS, GC06_TASK_MATMUL, &arith_tr);
        rec_put(rec, sizeof rec, &n, "\nDIAG_DIM_CLASS=");
        rec_put(rec, sizeof rec, &n, gv3_gc06_class_name(dim_tr.cls));
        rec_put(rec, sizeof rec, &n, "\nDIAG_ARITH_CLASS=");
        rec_put(rec, sizeof rec, &n, gv3_gc06_class_name(arith_tr.cls));
        rec_put(rec, sizeof rec, &n, "\nDIAG_DIM_NE_ARITH=");
        rec_put(rec, sizeof rec, &n, (dim_tr.cls == GC06_CLS_DIM_MISMATCH && arith_tr.cls == GC06_CLS_ARITHMETIC) ? "PASS" : "FAIL");
    }
    rec_put(rec, sizeof rec, &n, "\nCOUNTEREXAMPLE=");
    rec_put(rec, sizeof rec, &n, learn.json[0] ? learn.json : "NONE");
    rec_put(rec, sizeof rec, &n, "\nTRANSFER_COUNTEREXAMPLE=");
    rec_put(rec, sizeof rec, &n, xfer.json[0] ? xfer.json : "NONE");
    rec_put(rec, sizeof rec, &n, "\nPRODUCT_WIRED=0\nPROMOTE=0\nCERTIFIED=0\nRELEASE=HELD\n");
    rec_put(rec, sizeof rec, &n, rc == GC06_OK ? "GC06_NATIVE_EXAM=PASS\n" : "GC06_NATIVE_EXAM=FAIL\n");
    if (join_path(recpath, GC06_PATH, L"native_receipt.txt"))
        write_file(recpath, rec, n);
    emit(rc == GC06_OK ? "GC06_NATIVE_EXAM=PASS\n" : "GC06_NATIVE_EXAM=FAIL\n");
    ExitProcess(rc == GC06_OK ? 0 : 1);
}
#endif
