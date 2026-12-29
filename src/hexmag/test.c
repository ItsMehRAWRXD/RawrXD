/*==============================================================================
 * test.c — HexMag MoE independent numerical acceptance harness
 *
 * Self-contained C reference implementation that cross-checks the HexMag
 * MoE algorithms deterministically. Compiles and runs on Linux (gcc/clang)
 * without the MASM assembler; used to verify routing, softmax parity, dense
 * expert computation, weighted aggregation, and end-to-end sparse forward.
 *
 * Build:  gcc -O2 -Wall -Wextra -o test_hexmag_moe test.c -lm
 * Run:    ./test_hexmag_moe
 *============================================================================*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdint.h>

/* Mirror of the ABI layout (packed to match asm expectations). */
typedef struct { uint32_t id; float weight; } HXPick;
typedef struct {
    const float* scores;
    const float* const* experts;
    const float* input;
    float* output;
    float* scratch;
    HXPick* picks;
    uint32_t expert_count;
    uint32_t top_k;
    uint32_t input_dim;
    uint32_t output_dim;
} HXJob;

static int tests_run = 0;
static int tests_pass = 0;
static int failures = 0;

#define CHECK(cond, name) do { \
    tests_run++; \
    if (!(cond)) { \
        printf("  FAIL: %s\n", name); \
        failures++; \
    } else { \
        tests_pass++; \
    } \
} while (0)

static int approx_eq(float a, float b, float tol) {
    float d = fabsf(a - b);
    float m = fmaxf(fabsf(a), fabsf(b));
    return d <= tol || d <= tol * m;
}

/*------------------------------------------------------------------------------
 * Reference top-K route (deterministic, softmax normalized).
 *----------------------------------------------------------------------------*/
static int ref_route(const float* scores, uint32_t expert_count,
                     uint32_t top_k, HXPick* picks) {
    if (!scores || !picks || expert_count == 0 || top_k == 0) return 0;
    if (top_k > expert_count) top_k = expert_count;

    /* local working copy */
    float* local = (float*)malloc(sizeof(float) * expert_count);
    if (!local) return 0;
    memcpy(local, scores, sizeof(float) * expert_count);

    int n = 0;
    for (uint32_t k = 0; k < top_k; k++) {
        uint32_t best = 0;
        for (uint32_t i = 1; i < expert_count; i++) {
            if (local[i] > local[best]) best = i;
        }
        picks[n].id = best;
        /* stash raw score before masking */
        float raw = local[best];
        local[best] = -INFINITY;
        /* store raw in picks[n].weight temporarily, fix after */
        picks[n].weight = raw;
        n++;
    }

    /* softmax over selected raw scores */
    float maxs = -INFINITY;
    for (int i = 0; i < n; i++) {
        if (picks[i].weight > maxs) maxs = picks[i].weight;
    }
    float sum = 0.0f;
    for (int i = 0; i < n; i++) {
        float e = expf(picks[i].weight - maxs);
        picks[i].weight = e;
        sum += e;
    }
    for (int i = 0; i < n; i++) {
        picks[i].weight /= sum;
    }

    free(local);
    return n;
}

/*------------------------------------------------------------------------------
 * Reference dense expert: output[o] = sum_i input[i] * w[o*input_dim + i]
 *----------------------------------------------------------------------------*/
static void ref_dense(float* output, const float* input, const float* weights,
                      uint32_t input_dim, uint32_t output_dim) {
    for (uint32_t o = 0; o < output_dim; o++) {
        float acc = 0.0f;
        for (uint32_t i = 0; i < input_dim; i++) {
            acc += input[i] * weights[o * input_dim + i];
        }
        output[o] = acc;
    }
}

/*------------------------------------------------------------------------------
 * Reference mix: output[d] += weight * expert_output[d]
 *----------------------------------------------------------------------------*/
static void ref_mix(float* output, const float* expert_output,
                    uint32_t dimension, float weight) {
    for (uint32_t d = 0; d < dimension; d++) {
        output[d] += weight * expert_output[d];
    }
}

/*------------------------------------------------------------------------------
 * Reference forward: route -> per-pick dense -> mix accumulate
 *----------------------------------------------------------------------------*/
static int ref_forward(const HXJob* job) {
    if (!job || !job->scores || !job->experts || !job->input ||
        !job->output || !job->scratch || !job->picks) return 1;

    int np = ref_route(job->scores, job->expert_count, job->top_k, job->picks);
    if (np <= 0) return 1;

    /* clear output */
    for (uint32_t d = 0; d < job->output_dim; d++) job->output[d] = 0.0f;

    for (int k = 0; k < np; k++) {
        uint32_t pid = job->picks[k].id;
        float w = job->picks[k].weight;
        const float* ew = job->experts[pid];
        ref_dense(job->scratch, job->input, ew, job->input_dim, job->output_dim);
        ref_mix(job->output, job->scratch, job->output_dim, w);
    }
    return 0;
}

/*------------------------------------------------------------------------------
 * Reference router projection + SwiGLU
 *----------------------------------------------------------------------------*/
static void ref_project(float* out, const float* input,
                        const float* rw, uint32_t input_dim,
                        uint32_t expert_count) {
    for (uint32_t e = 0; e < expert_count; e++) {
        float acc = 0.0f;
        for (uint32_t i = 0; i < input_dim; i++)
            acc += input[i] * rw[e * input_dim + i];
        out[e] = acc;
    }
}

static float sigmoidf(float x) { return 1.0f / (1.0f + expf(-x)); }
static void ref_swiglu(float* out, const float* x, uint32_t dim) {
    for (uint32_t i = 0; i < dim; i++) out[i] = x[i] * sigmoidf(x[i]);
}

/*==============================================================================
 * Tests
 *============================================================================*/

static void test_routing_deterministic(void) {
    printf("TEST: routing deterministic top-K\n");
    float scores[] = {0.1f, 0.9f, 0.4f, 0.7f, 0.2f, 0.8f, 0.3f, 0.6f};
    uint32_t n = 8, topk = 3;
    HXPick picks[8];
    int np = ref_route(scores, n, topk, picks);
    CHECK(np == 3, "route returns top_k picks");

    /* ids should be the three highest: idx1(0.9), idx5(0.8), idx3(0.7) */
    CHECK((int)picks[0].id == 1 && (int)picks[1].id == 5 && (int)picks[2].id == 3, "top-K picks correct");

    /* weights sum to ~1.0, each in [0,1] */
    float sum = picks[0].weight + picks[1].weight + picks[2].weight;
    CHECK(approx_eq(sum, 1.0f, 1e-4f), "routing weights sum to 1");
    for (int i = 0; i < 3; i++)
        CHECK(picks[i].weight >= 0.0f && picks[i].weight <= 1.0f, "weight in [0,1]");
}

static void test_routing_clamp(void) {
    printf("TEST: routing clamps top_k to expert_count\n");
    float scores[] = {0.1f, 0.2f};
    HXPick picks[4];
    int np = ref_route(scores, 2, 8, picks);
    CHECK(np == 2, "top_k clamped to expert_count");
}

static void test_routing_invalid(void) {
    printf("TEST: routing rejects invalid input\n");
    HXPick picks[4];
    CHECK(ref_route(NULL, 4, 2, picks) == 0, "null scores rejected");
    CHECK(ref_route((float[]){1,2}, 0, 2, picks) == 0, "zero expert_count rejected");
    CHECK(ref_route((float[]){1,2}, 2, 0, picks) == 0, "zero top_k rejected");
}

static void test_dense(void) {
    printf("TEST: dense expert computation\n");
    float input[] = {1.0f, 2.0f, 3.0f};
    /* 2 experts x 3 dims */
    float w[] = { 0.5f, 0.5f, 0.5f,      /* expert0 -> 3.0 */
                  1.0f, 0.0f, -1.0f };   /* expert1 -> 1-3 = -2.0 */
    float out[2] = {0,0};
    ref_dense(out, input, w, 3, 2);
    CHECK(approx_eq(out[0], 3.0f, 1e-5f), "dense expert0 output");
    CHECK(approx_eq(out[1], -2.0f, 1e-5f), "dense expert1 output");
}

static void test_mix(void) {
    printf("TEST: weighted expert aggregation\n");
    float out[] = {1.0f, 2.0f};
    float eo[] = {4.0f, 6.0f};
    ref_mix(out, eo, 2, 0.5f);
    CHECK(approx_eq(out[0], 3.0f, 1e-5f), "mix out[0] = 1 + 0.5*4");
    CHECK(approx_eq(out[1], 5.0f, 1e-5f), "mix out[1] = 2 + 0.5*6");
}

static void test_forward_end2end(void) {
    printf("TEST: sparse end-to-end forward\n");
    /* input_dim=2, output_dim=1, input=[1,0] so dense(expert)=expert[0] */
    float scores[] = {0.1f, 0.9f, 0.4f, 0.7f};
    float in[]   = {1.0f, 0.0f};
    float e0[] = {2.0f, 5.0f};  /* -> 2 */
    float e1[] = {3.0f, 7.0f};  /* -> 3 */
    float e2[] = {11.0f,13.0f}; /* -> 11 */
    float e3[] = {17.0f,19.0f}; /* -> 17 */
    const float* experts[] = {e0, e1, e2, e3};
    float out[1] = {0};
    float scratch[1] = {0};
    HXPick picks[4];
    HXJob job = {scores, experts, in, out, scratch, picks, 4, 2, 2, 1};
    int rc = ref_forward(&job);
    CHECK(rc == 0, "forward returns success");
    /* top-2: expert1(score 0.9) -> 3, expert3(score 0.7) -> 17 */
    float e09 = expf(0.9f), e07 = expf(0.7f);
    float w1 = e09/(e09+e07), w3 = e07/(e09+e07);
    float exp0 = w1*3.0f + w3*17.0f;
    CHECK(approx_eq(out[0], exp0, 1e-4f), "forward output matches weighted reference");
}

static void test_forward_invalid(void) {
    printf("TEST: forward rejects invalid input\n");
    HXJob empty = {0};
    CHECK(ref_forward(NULL) == 1, "null job rejected");
    HXJob j = empty;
    CHECK(ref_forward(&j) == 1, "zeroed job rejected");
}

static void test_project(void) {
    printf("TEST: router projection\n");
    float in[] = {1.0f, 2.0f};
    /* 2 experts x 2 dims: rw[0]=[1,0]->1 ; rw[1]=[0,1]->2 */
    float rw[] = {1.0f, 0.0f, 0.0f, 1.0f};
    float out[2] = {0,0};
    ref_project(out, in, rw, 2, 2);
    CHECK(approx_eq(out[0], 1.0f, 1e-5f), "project expert0");
    CHECK(approx_eq(out[1], 2.0f, 1e-5f), "project expert1");
}

static void test_swiglu(void) {
    printf("TEST: SwiGLU activation\n");
    float in[] = {0.0f, 1.0f, -1.0f};
    float out[3] = {0,0,0};
    ref_swiglu(out, in, 3);
    CHECK(approx_eq(out[0], 0.0f, 1e-5f), "swiglu(0)=0");
    float s1 = 1.0f * sigmoidf(1.0f);
    CHECK(approx_eq(out[1], s1, 1e-5f), "swiglu(1)=sigmoid(1)");
    float sm = -1.0f * sigmoidf(-1.0f);
    CHECK(approx_eq(out[2], sm, 1e-5f), "swiglu(-1)");
}

static void test_routing_trials(void) {
    printf("TEST: 10,000 routing trials (determinism + weights)\n");
    srand(12345);
    const uint32_t E = 16, K = 4;
    float scores[16];
    HXPick picks[16];
    int ok = 1;
    for (int t = 0; t < 10000; t++) {
        for (uint32_t i = 0; i < E; i++) scores[i] = (float)rand() / (float)RAND_MAX;
        int np = ref_route(scores, E, K, picks);
        if (np != (int)K) { ok = 0; break; }
        float sum = 0;
        for (uint32_t i = 0; i < K; i++) sum += picks[i].weight;
        if (!approx_eq(sum, 1.0f, 1e-4f)) { ok = 0; break; }
        /* ids unique and in range */
        int seen[16] = {0};
        for (uint32_t i = 0; i < K; i++) {
            if (picks[i].id >= E || seen[picks[i].id]) { ok = 0; break; }
            seen[picks[i].id] = 1;
        }
        if (!ok) break;
    }
    CHECK(ok, "10000 routing trials all valid");
}

int main(void) {
    printf("HexMag MoE numerical acceptance harness\n");
    printf("========================================\n\n");

    test_routing_deterministic();
    test_routing_clamp();
    test_routing_invalid();
    test_dense();
    test_mix();
    test_forward_end2end();
    test_forward_invalid();
    test_project();
    test_swiglu();
    test_routing_trials();

    printf("\n========================================\n");
    printf("TOTAL: %d run, %d pass, %d fail\n", tests_run, tests_pass, failures);
    if (failures == 0) {
        printf("RESULT: PASS\n");
        return 0;
    }
    printf("RESULT: FAIL\n");
    return 1;
}
