/*==============================================================================
 * nu_convergence_harness.c — Linux-verifiable acceptance harness
 *
 * Mirrors the exact algorithms from the MASM convergence layer:
 *   - nu_dispatch  (native-first dispatch, generation validation,
 *                   cooperative cancellation, serialized gate)
 *   - nu_registry_bind (persistent record -> runtime capability binding)
 *   - nu_select_acquisition (GREED acquisition selection)
 *   - nu_can_promote (fail-closed production acceptance mask check)
 *   - ni_eval / ni_match / ni_discover (bounded hypothesis induction)
 *   - nc_execute (bounded compositional execution)
 *   - gr_adaptive_chunk / gr_stream_cost / gr_residency_score
 *   - nf_init / nf_candidate_valid / nf_acquire (verified acquisition)
 *
 * Compile:  gcc -O2 -Wall -Wextra -std=c11 -o nu_convergence_harness \
 *           nu_convergence_harness.c
 * Run:      ./nu_convergence_harness
 *============================================================================*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>

/*------------------------------------------------------------------------------
 * Result codes (mirror MASM constants)
 *----------------------------------------------------------------------------*/
#define NU_OK             1
#define NU_UNAVAILABLE    2
#define NU_REJECTED       3
#define NU_INVALID        4
#define NU_CANCELLED      5
#define NU_RESOURCE_LIMIT 6
#define NU_STALE          7
#define NU_BUSY           8

#define NU_MODE_NATIVE    1
#define NU_MODE_HYBRID    2
#define NU_MODE_NEURAL    3

#define NU_SOURCE_NATIVE  1
#define NU_SOURCE_NEURAL  2

#define NU_POLICY_NEURAL  1

#define NU_MAX_REGISTRY   1000000u
#define NU_MAX_PERSISTENT 50000000ull

#define NU_ACQ_VERIFIED   1u
#define NU_ACQ_RETAINED   2u
#define NU_ACQ_DISABLED   4u

#define GR_FLAG_NATIVE    1u
#define GR_FLAG_VERIFIED  4u
#define GR_FLAG_RETAINED  8u

#define GR_MAX_ENTRIES    1000000u

#define NF_MAX_BYTES      50000000ull
#define NF_OK             1
#define NF_INVALID        2
#define NF_REJECTED       3
#define NF_BUDGET         4
#define NF_IO             5
#define NF_STALE          6
#define NF_BUSY           7
#define NF_CANCELLED      8

/*------------------------------------------------------------------------------
 * Structures (must match MASM layout)
 *----------------------------------------------------------------------------*/
typedef struct {
    uint64_t CapabilityMask;
    uint64_t Generation;
    uint64_t InputAddress;
    uint64_t InputBytes;
    uint64_t OutputAddress;
    uint64_t OutputCapacity;
    uint64_t OutputBytes;
} GR_REQUEST;

typedef struct {
    uint64_t CapabilityId;
    uint64_t CapabilityMask;
    uint64_t Generation;
    uint64_t Utility;
    uint64_t PersistentBytes;
    uint64_t WorkingBytes;
    uint64_t EstimatedCycles;
    uint64_t Context;
    uint64_t ExecuteProc;
    uint64_t VerifyProc;
    uint64_t SuccessCount;
    uint64_t FailureCount;
    uint64_t Flags;
} GR_CAPABILITY;

typedef struct {
    uint64_t RemainingBytes;
    uint64_t MaximumChunk;
    uint64_t BufferBytes;
    uint64_t SourceOffset;
} GR_STREAM;

typedef struct {
    uint64_t AbiVersion;
    uint64_t StructBytes;
    uint64_t Registry;
    uint64_t RegistryCount;
    uint64_t Generation;
    uint64_t WorkingBudget;
    uint64_t Policy;
    uint64_t CancelAddress;
    uint64_t NeuralContext;
    uint64_t NeuralExecute;
    uint64_t NeuralVerify;
    uint64_t Gate;
} NU_CONTEXT;

typedef struct {
    uint64_t Request;
    uint64_t Mode;
    uint64_t ResultStatus;
    uint64_t ResultSource;
    uint64_t SelectedId;
    uint64_t Attempts;
} NU_JOB;

typedef struct {
    uint64_t CandidateId;
    uint64_t Utility;
    uint64_t MarginalBytes;
    uint64_t VerifiedTrials;
    uint64_t FailedTrials;
    uint64_t ProvenanceId;
    uint64_t Generation;
    uint64_t Flags;
} NU_ACQUISITION;

typedef struct {
    uint64_t RequiredMask;
    uint64_t ExecutedMask;
    uint64_t PassedMask;
    uint64_t FailedMask;
    uint64_t SourceGeneration;
    uint64_t EvidenceGeneration;
} NU_CERTIFICATE;

typedef struct {
    uint64_t CapabilityId;
    uint64_t CapabilityMask;
    uint64_t ImplementationId;
    uint64_t ImplementationVer;
    uint64_t Generation;
    uint64_t ProvenanceId;
    uint64_t Utility;
    uint64_t PersistentBytes;
    uint64_t WorkingBytes;
    uint64_t EstimatedCycles;
    uint64_t SuccessCount;
    uint64_t FailureCount;
    uint64_t Flags;
} NU_RECORD;

typedef struct {
    uint64_t ImplementationId;
    uint64_t ImplementationVer;
    uint64_t Context;
    uint64_t ExecuteProc;
    uint64_t VerifyProc;
} NU_BINDING;

typedef struct {
    uint64_t Version;
    uint64_t StructBytes;
    uint64_t Generation;
    uint64_t MaximumBytes;
    uint64_t CommittedBytes;
    uint64_t Context;
    uint64_t EvaluateProc;
    uint64_t MeasureProc;
    uint64_t PublishProc;
    uint64_t CancelAddress;
    uint64_t Gate;
} NF_AUTHORITY;

typedef struct {
    uint64_t CandidateId;
    uint64_t CapabilityMask;
    uint64_t Generation;
    uint64_t ProvenanceId;
    uint64_t Payload;
    uint64_t PayloadBytes;
    uint64_t UtilityBefore;
    uint64_t UtilityAfter;
    uint64_t TrainingTrials;
    uint64_t TrainingFailures;
    uint64_t HeldoutTrials;
    uint64_t HeldoutFailures;
} NF_CANDIDATE;

typedef struct {
    uint64_t CandidateId;
    uint64_t OldGeneration;
    uint64_t NewGeneration;
    uint64_t OldBytes;
    uint64_t NewBytes;
    uint64_t UtilityGain;
    uint64_t Status;
} NF_RECEIPT;

typedef struct {
    uint64_t Operation;
    uint64_t InputA;
    uint64_t InputB;
    uint64_t Destination;
} NC_STEP;

typedef struct {
    uint64_t A;
    uint64_t B;
    uint64_t Expected;
} NU_EXAMPLE;

/*------------------------------------------------------------------------------
 * Test counters
 *----------------------------------------------------------------------------*/
static int tests_run = 0;
static int tests_pass = 0;
static int tests_fail = 0;

#define CHECK(cond, name) do { \
    tests_run++; \
    if (!(cond)) { \
        printf("  FAIL: %s\n", name); \
        tests_fail++; \
    } else { \
        tests_pass++; \
    } \
} while (0)

/*==============================================================================
 * Mirror of MASM algorithms (C implementations)
 *============================================================================*/

/* gr_select_capability — highest utility, mask-overlap, budget-fit, deterministic */
static GR_CAPABILITY *gr_select_capability(GR_CAPABILITY *reg, uint64_t count,
                                           uint64_t req_mask, uint64_t budget)
{
    if (!reg || count == 0 || count > GR_MAX_ENTRIES) return NULL;

    GR_CAPABILITY *best = NULL;
    uint64_t best_util = 0, best_id = 0;

    for (uint64_t i = 0; i < count; i++) {
        GR_CAPABILITY *c = &reg[i];

        if (!(c->Flags & GR_FLAG_VERIFIED)) continue;
        if ((c->CapabilityMask & req_mask) == 0) continue;
        if (c->WorkingBytes > budget) continue;

        if (!best) {
            best = c; best_util = c->Utility; best_id = c->CapabilityId;
            continue;
        }
        if (c->Utility > best_util) {
            best = c; best_util = c->Utility; best_id = c->CapabilityId;
        } else if (c->Utility == best_util && c->CapabilityId < best_id) {
            best = c; best_id = c->CapabilityId;
        }
    }
    return best;
}

/* gr_execute_verified — execute then verify on same staged result */
static int gr_execute_verified(GR_CAPABILITY *cap, GR_REQUEST *req)
{
    if (!cap || !req) return 0;
    if (!cap->ExecuteProc || !cap->VerifyProc) return 0;

    req->OutputBytes = 0;
    /* execute: ExecuteProc(context, request) -> 1 on success */
    /* We simulate via function pointers stored as addresses of C functions. */
    int (*exec)(uint64_t ctx, GR_REQUEST *r) =
        (int (*)(uint64_t, GR_REQUEST *))(uintptr_t)cap->ExecuteProc;
    int (*verf)(uint64_t ctx, GR_REQUEST *r) =
        (int (*)(uint64_t, GR_REQUEST *))(uintptr_t)cap->VerifyProc;

    if (!exec || !verf) return 0;
    if (!exec(cap->Context, req)) return 0;
    /* OutputBytes is staged by ExecuteProc; VerifyProc reads it. */
    if (!verf(cap->Context, req)) return 0;
    return 1;
}

/* nu_dispatch — native-first dispatch */
static int nu_dispatch(NU_CONTEXT *ctx, NU_JOB *job)
{
    if (!ctx || !job) return NU_INVALID;
    if (ctx->AbiVersion != 1) return NU_INVALID;
    if (ctx->StructBytes != sizeof(NU_CONTEXT)) return NU_INVALID;

    /* serialized gate */
    uint64_t expected = 0;
    if (!__sync_bool_compare_and_swap(&ctx->Gate, 0, 1)) return NU_BUSY;

    job->ResultStatus = NU_INVALID;
    job->ResultSource = 0;
    job->SelectedId = 0;
    job->Attempts = 0;

    GR_REQUEST *req = (GR_REQUEST *)(uintptr_t)job->Request;
    int result;

    if (!req) { result = NU_INVALID; goto release; }

    /* generation check */
    if (ctx->Generation != req->Generation) { result = NU_STALE; goto release; }

    if (req->CapabilityMask == 0) { result = NU_INVALID; goto release; }

    if (req->InputBytes > 0 && !req->InputAddress) { result = NU_INVALID; goto release; }
    if (req->OutputCapacity > 0 && !req->OutputAddress) { result = NU_INVALID; goto release; }

    /* cancellation before execute */
    if (ctx->CancelAddress) {
        uint32_t *cancel = (uint32_t *)(uintptr_t)ctx->CancelAddress;
        if (*cancel) { result = NU_CANCELLED; goto release; }
    }

    req->OutputBytes = 0;

    uint64_t mode = job->Mode;
    if (mode < NU_MODE_NATIVE || mode > NU_MODE_NEURAL) { result = NU_INVALID; goto release; }

    if (mode != NU_MODE_NEURAL) {
        /* native capability lookup */
        GR_CAPABILITY *reg = (GR_CAPABILITY *)(uintptr_t)ctx->Registry;
        uint64_t count = ctx->RegistryCount;
        GR_CAPABILITY *sel = gr_select_capability(reg, count,
                                                  req->CapabilityMask,
                                                  ctx->WorkingBudget);

        if (!sel) {
            if (mode == NU_MODE_NATIVE) { result = NU_UNAVAILABLE; goto release; }
            /* hybrid: fall through to neural */
        } else {
            if (sel->Generation != ctx->Generation) { result = NU_STALE; goto release; }
            job->Attempts++;
            if (gr_execute_verified(sel, req)) {
                if (ctx->CancelAddress) {
                    uint32_t *cancel = (uint32_t *)(uintptr_t)ctx->CancelAddress;
                    if (*cancel) { result = NU_CANCELLED; goto release; }
                }
                job->SelectedId = sel->CapabilityId;
                job->ResultSource = NU_SOURCE_NATIVE;
                result = NU_OK;
                goto release;
            }
            if (mode == NU_MODE_NATIVE) { result = NU_REJECTED; goto release; }
            req->OutputBytes = 0;
        }
    }

    /* neural fallback */
    if (!(ctx->Policy & NU_POLICY_NEURAL)) { result = NU_UNAVAILABLE; goto release; }
    if (!ctx->NeuralExecute || !ctx->NeuralVerify) { result = NU_UNAVAILABLE; goto release; }

    if (ctx->CancelAddress) {
        uint32_t *cancel = (uint32_t *)(uintptr_t)ctx->CancelAddress;
        if (*cancel) { result = NU_CANCELLED; goto release; }
    }

    job->Attempts++;

    int (*nexec)(uint64_t ctx, GR_REQUEST *req) =
        (int (*)(uint64_t, GR_REQUEST *))(uintptr_t)ctx->NeuralExecute;
    int (*nverf)(uint64_t ctx, GR_REQUEST *req) =
        (int (*)(uint64_t, GR_REQUEST *))(uintptr_t)ctx->NeuralVerify;

    if (!nexec(ctx->NeuralContext, req)) { result = NU_REJECTED; goto release; }
    if (req->OutputBytes > req->OutputCapacity) { result = NU_REJECTED; goto release; }
    if (!nverf(ctx->NeuralContext, req)) { result = NU_REJECTED; goto release; }
    if (req->OutputBytes > req->OutputCapacity) { result = NU_REJECTED; goto release; }

    if (ctx->CancelAddress) {
        uint32_t *cancel = (uint32_t *)(uintptr_t)ctx->CancelAddress;
        if (*cancel) { result = NU_CANCELLED; goto release; }
    }

    job->ResultSource = NU_SOURCE_NEURAL;
    result = NU_OK;
release:

    ctx->Gate = 0;
    job->ResultStatus = (uint64_t)result;
    /* On success, OutputBytes remains staged (matches MASM behavior).
     * On failure, nd_failure already cleared it. */
    if (req && result != NU_OK) req->OutputBytes = 0;
    return result;
}

/* nu_can_promote — fail-closed acceptance check */
static int nu_can_promote(NU_CERTIFICATE *cert)
{
    if (!cert) return 0;
    uint64_t req = cert->RequiredMask;
    if (req == 0) return 0;
    if (cert->FailedMask != 0) return 0;
    if ((cert->ExecutedMask & req) != req) return 0;
    if ((cert->PassedMask & req) != req) return 0;
    if (cert->SourceGeneration == 0) return 0;
    if (cert->SourceGeneration != cert->EvidenceGeneration) return 0;
    return 1;
}

/* nu_select_acquisition — GREED acquisition selection */
static NU_ACQUISITION *nu_select_acquisition(NU_ACQUISITION *arr, uint64_t count,
                                             uint64_t budget, uint64_t gen)
{
    if (!arr || count == 0 || count > NU_MAX_REGISTRY) return NULL;

    NU_ACQUISITION *best = NULL;
    uint64_t best_util = 0, best_bytes = 0;

    for (uint64_t i = 0; i < count; i++) {
        NU_ACQUISITION *c = &arr[i];

        if (!(c->Flags & NU_ACQ_VERIFIED)) continue;
        if (c->Flags & (NU_ACQ_RETAINED | NU_ACQ_DISABLED)) continue;
        if (c->VerifiedTrials == 0) continue;
        if (c->FailedTrials != 0) continue;
        if (c->ProvenanceId == 0) continue;
        if (c->Generation != gen) continue;
        if (c->Utility == 0) continue;
        if (c->MarginalBytes == 0) continue;
        if (c->MarginalBytes > budget) continue;

        if (!best) { best = c; best_util = c->Utility; best_bytes = c->MarginalBytes; continue; }

        /* compare utility/bytes via cross multiplication */
        __uint128_t a = (__uint128_t)c->Utility * best_bytes;
        __uint128_t b = (__uint128_t)best_util * c->MarginalBytes;
        if (a > b) { best = c; best_util = c->Utility; best_bytes = c->MarginalBytes; continue; }
        if (a < b) continue;

        if (c->MarginalBytes < best_bytes) { best = c; best_util = c->Utility; best_bytes = c->MarginalBytes; continue; }
        if (c->MarginalBytes > best_bytes) continue;

        if (c->CandidateId < best->CandidateId) { best = c; best_util = c->Utility; best_bytes = c->MarginalBytes; }
    }
    return best;
}

/* nu_registry_find / nu_registry_bind */
static NU_RECORD *nu_registry_find(NU_RECORD *arr, uint64_t count, uint64_t cap_id)
{
    if (!arr || cap_id == 0 || count > GR_MAX_ENTRIES) return NULL;
    for (uint64_t i = 0; i < count; i++) {
        if (arr[i].CapabilityId == cap_id && (arr[i].Flags & 1u)) return &arr[i];
    }
    return NULL;
}

static int nu_registry_bind(NU_RECORD *rec, NU_BINDING *bindings, uint64_t bcount,
                            GR_CAPABILITY *out)
{
    if (!rec || !bindings || !out || bcount > GR_MAX_ENTRIES) return 0;
    uint64_t flags = rec->Flags;
    if ((flags & (1u | 2u)) != (1u | 2u)) return 0; /* ACTIVE | VERIFIED */
    if (rec->CapabilityId == 0 || rec->CapabilityMask == 0) return 0;
    if (rec->ProvenanceId == 0) return 0;
    if (rec->ImplementationId == 0) return 0;

    for (uint64_t i = 0; i < bcount; i++) {
        if (bindings[i].ImplementationId == rec->ImplementationId &&
            bindings[i].ImplementationVer == rec->ImplementationVer) {
            if (!bindings[i].ExecuteProc || !bindings[i].VerifyProc) return 0;
            out->CapabilityId = rec->CapabilityId;
            out->CapabilityMask = rec->CapabilityMask;
            out->Generation = rec->Generation;
            out->Utility = rec->Utility;
            out->PersistentBytes = rec->PersistentBytes;
            out->WorkingBytes = rec->WorkingBytes;
            out->EstimatedCycles = rec->EstimatedCycles;
            out->Context = bindings[i].Context;
            out->ExecuteProc = bindings[i].ExecuteProc;
            out->VerifyProc = bindings[i].VerifyProc;
            out->SuccessCount = rec->SuccessCount;
            out->FailureCount = rec->FailureCount;
            out->Flags = GR_FLAG_NATIVE | GR_FLAG_VERIFIED | GR_FLAG_RETAINED;
            return 1;
        }
    }
    return 0;
}

/* nf_candidate_valid */
static int nf_candidate_valid(NF_CANDIDATE *c)
{
    if (!c) return 0;
    if (c->CandidateId == 0) return 0;
    if (c->CapabilityMask == 0) return 0;
    if (c->ProvenanceId == 0) return 0;
    if (!c->Payload) return 0;
    if (c->PayloadBytes == 0) return 0;
    if (c->PayloadBytes > NF_MAX_BYTES) return 0;
    if (c->Payload + c->PayloadBytes < c->Payload) return 0; /* overflow */
    if (c->TrainingTrials == 0) return 0;
    if (c->TrainingFailures != 0) return 0;
    if (c->HeldoutTrials == 0) return 0;
    if (c->HeldoutFailures != 0) return 0;
    if (c->UtilityAfter <= c->UtilityBefore) return 0;
    return 1;
}

/* nf_acquire (simplified: callbacks are C function pointers) */
static int nf_acquire(NF_AUTHORITY *auth, NF_CANDIDATE *cand, NF_RECEIPT *rcpt)
{
    if (!auth || !cand || !rcpt) return NF_INVALID;
    if (auth->Version != 1) return NF_INVALID;
    if (auth->StructBytes != sizeof(NF_AUTHORITY)) return NF_INVALID;

    uint64_t expected = 0;
    if (!__sync_bool_compare_and_swap(&auth->Gate, 0, 1)) return NF_BUSY;

    rcpt->CandidateId = cand->CandidateId;
    rcpt->OldGeneration = auth->Generation;
    rcpt->NewGeneration = auth->Generation;

    if (auth->Generation != cand->Generation) { rcpt->Status = NF_STALE; auth->Gate = 0; return NF_STALE; }
    if (auth->Generation == (uint64_t)-1) { rcpt->Status = NF_INVALID; auth->Gate = 0; return NF_INVALID; }

    uint64_t newgen = auth->Generation + 1;
    rcpt->OldBytes = auth->CommittedBytes;
    rcpt->NewBytes = auth->CommittedBytes;

    if (auth->CommittedBytes > auth->MaximumBytes) { rcpt->Status = NF_BUDGET; auth->Gate = 0; return NF_BUDGET; }
    if (auth->MaximumBytes > NF_MAX_BYTES) { rcpt->Status = NF_BUDGET; auth->Gate = 0; return NF_BUDGET; }
    if (!auth->EvaluateProc || !auth->MeasureProc || !auth->PublishProc) { rcpt->Status = NF_INVALID; auth->Gate = 0; return NF_INVALID; }

    if (auth->CancelAddress) {
        uint32_t *cancel = (uint32_t *)(uintptr_t)auth->CancelAddress;
        if (*cancel) { rcpt->Status = NF_CANCELLED; auth->Gate = 0; return NF_CANCELLED; }
    }

    /* reset untrusted claims */
    cand->UtilityBefore = 0; cand->UtilityAfter = 0;
    cand->TrainingTrials = 0; cand->TrainingFailures = 0;
    cand->HeldoutTrials = 0; cand->HeldoutFailures = 0;

    int (*eval)(uint64_t, NF_CANDIDATE *) =
        (int (*)(uint64_t, NF_CANDIDATE *))(uintptr_t)auth->EvaluateProc;
    if (!eval(auth->Context, cand)) { rcpt->Status = NF_REJECTED; auth->Gate = 0; return NF_REJECTED; }
    if (!nf_candidate_valid(cand)) { rcpt->Status = NF_REJECTED; auth->Gate = 0; return NF_REJECTED; }

    if (auth->Generation != cand->Generation) { rcpt->Status = NF_STALE; auth->Gate = 0; return NF_STALE; }

    uint64_t total = (uint64_t)-1;
    int (*meas)(uint64_t, NF_CANDIDATE *, uint64_t *) =
        (int (*)(uint64_t, NF_CANDIDATE *, uint64_t *))(uintptr_t)auth->MeasureProc;
    if (!meas(auth->Context, cand, &total)) { rcpt->Status = NF_REJECTED; auth->Gate = 0; return NF_REJECTED; }
    if (total > auth->MaximumBytes) { rcpt->Status = NF_BUDGET; auth->Gate = 0; return NF_BUDGET; }
    if (total < cand->PayloadBytes) { rcpt->Status = NF_REJECTED; auth->Gate = 0; return NF_REJECTED; }

    if (auth->CancelAddress) {
        uint32_t *cancel = (uint32_t *)(uintptr_t)auth->CancelAddress;
        if (*cancel) { rcpt->Status = NF_CANCELLED; auth->Gate = 0; return NF_CANCELLED; }
    }

    int (*pub)(uint64_t, NF_CANDIDATE *, uint64_t, uint64_t) =
        (int (*)(uint64_t, NF_CANDIDATE *, uint64_t, uint64_t))(uintptr_t)auth->PublishProc;
    if (!pub(auth->Context, cand, newgen, total)) { rcpt->Status = NF_IO; auth->Gate = 0; return NF_IO; }

    auth->CommittedBytes = total;
    auth->Generation = newgen;
    rcpt->NewBytes = total;
    rcpt->NewGeneration = newgen;
    rcpt->UtilityGain = cand->UtilityAfter - cand->UtilityBefore;
    rcpt->Status = NF_OK;
    auth->Gate = 0;
    return NF_OK;
}

/*------------------------------------------------------------------------------
 * Induction primitives (mirror ni_eval / ni_match / ni_discover)
 *----------------------------------------------------------------------------*/
enum { OP_ADD=1, OP_SUB, OP_MUL, OP_MIN, OP_MAX, OP_AND, OP_OR, OP_XOR,
       OP_EQ, OP_LT, OP_GT, OP_SHL, OP_SHR, OP_DIV, OP_MOD, OP_GCD,
       OP_COUNT=16 };

static int ni_eval(uint64_t op, uint64_t a, uint64_t b, uint64_t *out, int *valid)
{
    *valid = 0;
    switch (op) {
        case OP_ADD: *out = a + b; *valid = 1; break;
        case OP_SUB: *out = a - b; *valid = 1; break;
        case OP_MUL: *out = a * b; *valid = 1; break;
        case OP_MIN: *out = (a > b) ? b : a; *valid = 1; break;
        case OP_MAX: *out = (a > b) ? a : b; *valid = 1; break;
        case OP_AND: *out = a & b; *valid = 1; break;
        case OP_OR:  *out = a | b; *valid = 1; break;
        case OP_XOR: *out = a ^ b; *valid = 1; break;
        case OP_EQ:  *out = (a == b) ? 1 : 0; *valid = 1; break;
        case OP_LT:  *out = (a < b) ? 1 : 0; *valid = 1; break;
        case OP_GT:  *out = (a > b) ? 1 : 0; *valid = 1; break;
        case OP_SHL: if (b >= 64) break; *out = a << b; *valid = 1; break;
        case OP_SHR: if (b >= 64) break; *out = a >> b; *valid = 1; break;
        case OP_DIV: if (b == 0) break; *out = a / b; *valid = 1; break;
        case OP_MOD: if (b == 0) break; *out = a % b; *valid = 1; break;
        case OP_GCD: {
            uint64_t x = a, y = b;
            if (y == 0) { *out = x; *valid = 1; break; }
            while (y != 0) { uint64_t t = x % y; x = y; y = t; }
            *out = x; *valid = 1; break;
        }
        default: break;
    }
    return *valid;
}

static int ni_match(uint64_t op, NU_EXAMPLE *ex, uint64_t count)
{
    if (!ex || count == 0 || count > 1000000u) return 0;
    for (uint64_t i = 0; i < count; i++) {
        uint64_t out; int valid;
        if (!ni_eval(op, ex[i].A, ex[i].B, &out, &valid)) return 0;
        if (!valid || out != ex[i].Expected) return 0;
    }
    return 1;
}

static int ni_discover(NU_EXAMPLE *train, uint64_t tcount,
                       NU_EXAMPLE *held, uint64_t hcount)
{
    if (!train || tcount == 0 || !held || hcount == 0) return 0;
    int found = 0;
    for (uint64_t op = 1; op <= OP_COUNT; op++) {
        if (!ni_match(op, train, tcount)) continue;
        if (found) return 0; /* ambiguous */
        found = (int)op;
    }
    if (!found) return 0;
    if (!ni_match((uint64_t)found, held, hcount)) return 0;
    return found;
}

/* nc_execute — bounded compositional execution */
#define NC_MAX_STEPS 256
#define NC_MAX_SLOTS 256

static int nc_execute(NC_STEP *steps, uint64_t step_count,
                      uint64_t *workspace, uint64_t slot_count)
{
    if (!steps || !workspace || step_count == 0 || step_count > NC_MAX_STEPS)
        return 0;
    if (slot_count == 0 || slot_count > NC_MAX_SLOTS) return 0;

    for (uint64_t i = 0; i < step_count; i++) {
        NC_STEP *s = &steps[i];
        if (s->InputA >= slot_count || s->InputB >= slot_count) return 0;
        if (s->Destination >= slot_count) return 0;
        if (s->Operation > OP_COUNT) return 0;

        uint64_t out; int valid;
        if (!ni_eval(s->Operation, workspace[s->InputA], workspace[s->InputB],
                     &out, &valid)) return 0;
        if (!valid) return 0;
        workspace[s->Destination] = out;
    }
    return 1;
}

/* adaptive streaming */
static uint64_t gr_adaptive_chunk(uint64_t avail, uint64_t reserve,
                                  uint64_t overhead, uint64_t granularity)
{
    if (granularity == 0) return 0;
    if (avail < reserve) return 0;
    uint64_t u = avail - reserve;
    if (u < overhead) return 0;
    u -= overhead;
    u >>= 1; /* double buffer */
    if (u < granularity) return 0;
    return (u / granularity) * granularity;
}

static int64_t gr_stream_cost(uint64_t bytes, uint64_t bw_per_sec)
{
    if (bw_per_sec == 0) return -1;
    /* bytes * 1,000,000 / bw_per_sec, round up */
    __uint128_t num = (__uint128_t)bytes * 1000000ull;
    uint64_t q = (uint64_t)(num / bw_per_sec);
    if ((num % bw_per_sec) != 0) {
        if (q == UINT64_MAX) return -1;
        q++;
    }
    return (int64_t)q;
}

static int64_t gr_residency_score(uint64_t freq, uint64_t latency, uint64_t resbytes)
{
    if (resbytes == 0) return 0;
    __uint128_t num = (__uint128_t)freq * latency;
    uint64_t hi = (uint64_t)(num >> 64);
    uint64_t lo = (uint64_t)num;
    if (hi >= resbytes) return -1;
    if (hi > 0) return -1; /* would overflow */
    return (int64_t)(lo / resbytes);
}

/*==============================================================================
 * Test fixtures (mirror the MASM acceptance test)
 *============================================================================*/

static uint64_t min_execute(uint64_t ctx, GR_REQUEST *req)
{
    if (!req) return 0;
    if (req->InputBytes != 16) return 0;
    if (req->OutputCapacity < 8) return 0;
    uint64_t *in = (uint64_t *)(uintptr_t)req->InputAddress;
    uint64_t *out = (uint64_t *)(uintptr_t)req->OutputAddress;
    if (!in || !out) return 0;
    uint64_t a = in[0], b = in[1];
    *out = (a > b) ? b : a;
    req->OutputBytes = 8;
    return 1;
}

static int min_verify(uint64_t ctx, GR_REQUEST *req)
{
    if (!req) return 0;
    if (req->InputBytes != 16) return 0;
    if (req->OutputBytes != 8) return 0;
    if (req->OutputCapacity < 8) return 0;
    uint64_t *in = (uint64_t *)(uintptr_t)req->InputAddress;
    uint64_t *out = (uint64_t *)(uintptr_t)req->OutputAddress;
    if (!in || !out) return 0;
    uint64_t r = *out;
    if (r > in[0]) return 0;
    if (r > in[1]) return 0;
    if (r == in[0] || r == in[1]) return 1;
    return 0;
}

static int dummy_neural_exec(uint64_t ctx, GR_REQUEST *req) { return 0; }
static int dummy_neural_verf(uint64_t ctx, GR_REQUEST *req) { return 0; }

/* nf_acquire callbacks */
static int eval_cb(uint64_t ctx, NF_CANDIDATE *c)
{
    c->UtilityBefore = 10;
    c->UtilityAfter = 100;
    c->TrainingTrials = 100;
    c->TrainingFailures = 0;
    c->HeldoutTrials = 50;
    c->HeldoutFailures = 0;
    return 1;
}
static int meas_cb(uint64_t ctx, NF_CANDIDATE *c, uint64_t *total)
{
    *total = c->PayloadBytes + 64; /* metadata overhead */
    return 1;
}
static int pub_cb(uint64_t ctx, NF_CANDIDATE *c, uint64_t newgen, uint64_t total)
{
    (void)ctx; (void)c; (void)newgen; (void)total;
    return 1;
}

/*==============================================================================
 * Test cases
 *============================================================================*/

static void test_dispatch_native(void)
{
    printf("TEST: nu_dispatch native execution\n");
    NU_CONTEXT ctx = {0};
    ctx.AbiVersion = 1; ctx.StructBytes = sizeof(NU_CONTEXT);
    ctx.Generation = 1; ctx.WorkingBudget = 4096;

    GR_CAPABILITY cap = {0};
    cap.CapabilityId = 1; cap.CapabilityMask = 1; cap.Generation = 1;
    cap.Utility = 100; cap.WorkingBytes = 16; cap.EstimatedCycles = 10;
    cap.Context = 0x1000;
    cap.ExecuteProc = (uint64_t)(uintptr_t)min_execute;
    cap.VerifyProc = (uint64_t)(uintptr_t)min_verify;
    cap.Flags = GR_FLAG_NATIVE | GR_FLAG_VERIFIED;

    NU_CONTEXT ctx2 = ctx;
    ctx2.Registry = (uint64_t)(uintptr_t)&cap;
    ctx2.RegistryCount = 1;

    uint64_t inputs[2] = {57, 19};
    uint64_t output = 0;

    GR_REQUEST req = {0};
    req.CapabilityMask = 1; req.Generation = 1;
    req.InputAddress = (uint64_t)(uintptr_t)inputs;
    req.InputBytes = 16;
    req.OutputAddress = (uint64_t)(uintptr_t)&output;
    req.OutputCapacity = 8;

    NU_JOB job = {0};
    job.Request = (uint64_t)(uintptr_t)&req;
    job.Mode = NU_MODE_NATIVE;

    int r = nu_dispatch(&ctx2, &job);
    CHECK(r == NU_OK, "dispatch returns NU_OK");
    CHECK(output == 19, "output equals min(57,19)");
    CHECK(job.ResultSource == NU_SOURCE_NATIVE, "result source is native");
    CHECK(req.OutputBytes == 8, "output bytes is 8");
}

static void test_dispatch_unknown_mask(void)
{
    printf("TEST: nu_dispatch unknown capability abstains\n");
    NU_CONTEXT ctx = {0};
    ctx.AbiVersion = 1; ctx.StructBytes = sizeof(NU_CONTEXT);
    ctx.Generation = 1; ctx.WorkingBudget = 4096;

    GR_CAPABILITY cap = {0};
    cap.CapabilityId = 1; cap.CapabilityMask = 1; cap.Generation = 1;
    cap.Utility = 100; cap.WorkingBytes = 16;
    cap.ExecuteProc = (uint64_t)(uintptr_t)min_execute;
    cap.VerifyProc = (uint64_t)(uintptr_t)min_verify;
    cap.Flags = GR_FLAG_NATIVE | GR_FLAG_VERIFIED;

    NU_CONTEXT ctx2 = ctx;
    ctx2.Registry = (uint64_t)(uintptr_t)&cap;
    ctx2.RegistryCount = 1;

    uint64_t inputs[2] = {1, 2};
    uint64_t output = 0;
    GR_REQUEST req = {0};
    req.CapabilityMask = 2; /* no matching capability */
    req.Generation = 1;
    req.InputAddress = (uint64_t)(uintptr_t)inputs;
    req.InputBytes = 16;
    req.OutputAddress = (uint64_t)(uintptr_t)&output;
    req.OutputCapacity = 8;

    NU_JOB job = {0};
    job.Request = (uint64_t)(uintptr_t)&req;
    job.Mode = NU_MODE_NATIVE;

    int r = nu_dispatch(&ctx2, &job);
    CHECK(r == NU_UNAVAILABLE, "returns NU_UNAVAILABLE");
    CHECK(req.OutputBytes == 0, "output bytes cleared");
}

static void test_dispatch_stale(void)
{
    printf("TEST: nu_dispatch stale generation rejected\n");
    NU_CONTEXT ctx = {0};
    ctx.AbiVersion = 1; ctx.StructBytes = sizeof(NU_CONTEXT);
    ctx.Generation = 1; ctx.WorkingBudget = 4096;

    GR_CAPABILITY cap = {0};
    cap.CapabilityId = 1; cap.CapabilityMask = 1; cap.Generation = 1;
    cap.Utility = 100; cap.WorkingBytes = 16;
    cap.ExecuteProc = (uint64_t)(uintptr_t)min_execute;
    cap.VerifyProc = (uint64_t)(uintptr_t)min_verify;
    cap.Flags = GR_FLAG_NATIVE | GR_FLAG_VERIFIED;

    NU_CONTEXT ctx2 = ctx;
    ctx2.Registry = (uint64_t)(uintptr_t)&cap;
    ctx2.RegistryCount = 1;

    uint64_t inputs[2] = {1, 2};
    uint64_t output = 0;
    GR_REQUEST req = {0};
    req.CapabilityMask = 1; req.Generation = 2; /* stale */
    req.InputAddress = (uint64_t)(uintptr_t)inputs;
    req.InputBytes = 16;
    req.OutputAddress = (uint64_t)(uintptr_t)&output;
    req.OutputCapacity = 8;

    NU_JOB job = {0};
    job.Request = (uint64_t)(uintptr_t)&req;
    job.Mode = NU_MODE_NATIVE;

    int r = nu_dispatch(&ctx2, &job);
    CHECK(r == NU_STALE, "returns NU_STALE");
}

static void test_dispatch_cancelled(void)
{
    printf("TEST: nu_dispatch cooperative cancellation\n");
    NU_CONTEXT ctx = {0};
    ctx.AbiVersion = 1; ctx.StructBytes = sizeof(NU_CONTEXT);
    ctx.Generation = 1; ctx.WorkingBudget = 4096;

    uint32_t cancel = 1;
    ctx.CancelAddress = (uint64_t)(uintptr_t)&cancel;

    GR_CAPABILITY cap = {0};
    cap.CapabilityId = 1; cap.CapabilityMask = 1; cap.Generation = 1;
    cap.Utility = 100; cap.WorkingBytes = 16;
    cap.ExecuteProc = (uint64_t)(uintptr_t)min_execute;
    cap.VerifyProc = (uint64_t)(uintptr_t)min_verify;
    cap.Flags = GR_FLAG_NATIVE | GR_FLAG_VERIFIED;

    NU_CONTEXT ctx2 = ctx;
    ctx2.Registry = (uint64_t)(uintptr_t)&cap;
    ctx2.RegistryCount = 1;

    uint64_t inputs[2] = {1, 2};
    uint64_t output = 0;
    GR_REQUEST req = {0};
    req.CapabilityMask = 1; req.Generation = 1;
    req.InputAddress = (uint64_t)(uintptr_t)inputs;
    req.InputBytes = 16;
    req.OutputAddress = (uint64_t)(uintptr_t)&output;
    req.OutputCapacity = 8;

    NU_JOB job = {0};
    job.Request = (uint64_t)(uintptr_t)&req;
    job.Mode = NU_MODE_NATIVE;

    int r = nu_dispatch(&ctx2, &job);
    CHECK(r == NU_CANCELLED, "returns NU_CANCELLED");
    CHECK(req.OutputBytes == 0, "output cleared on cancel");
}

static void test_dispatch_neural_unavailable(void)
{
    printf("TEST: nu_dispatch neural mode without backend\n");
    NU_CONTEXT ctx = {0};
    ctx.AbiVersion = 1; ctx.StructBytes = sizeof(NU_CONTEXT);
    ctx.Generation = 1; ctx.WorkingBudget = 4096;
    ctx.Policy = NU_POLICY_NEURAL;
    /* no NeuralExecute/NeuralVerify */

    GR_CAPABILITY cap = {0};
    cap.CapabilityId = 1; cap.CapabilityMask = 1; cap.Generation = 1;
    cap.Utility = 100; cap.WorkingBytes = 16;
    cap.ExecuteProc = (uint64_t)(uintptr_t)min_execute;
    cap.VerifyProc = (uint64_t)(uintptr_t)min_verify;
    cap.Flags = GR_FLAG_NATIVE | GR_FLAG_VERIFIED;

    NU_CONTEXT ctx2 = ctx;
    ctx2.Registry = (uint64_t)(uintptr_t)&cap;
    ctx2.RegistryCount = 1;

    uint64_t inputs[2] = {1, 2};
    uint64_t output = 0;
    GR_REQUEST req = {0};
    req.CapabilityMask = 1; req.Generation = 1;
    req.InputAddress = (uint64_t)(uintptr_t)inputs;
    req.InputBytes = 16;
    req.OutputAddress = (uint64_t)(uintptr_t)&output;
    req.OutputCapacity = 8;

    NU_JOB job = {0};
    job.Request = (uint64_t)(uintptr_t)&req;
    job.Mode = NU_MODE_NEURAL;

    int r = nu_dispatch(&ctx2, &job);
    CHECK(r == NU_UNAVAILABLE, "neural mode without backend returns NU_UNAVAILABLE");
    CHECK(req.OutputBytes == 0, "output cleared");
}

static void test_can_promote_incomplete(void)
{
    printf("TEST: nu_can_promote rejects incomplete mask\n");
    NU_CERTIFICATE cert = {0};
    cert.RequiredMask = 7;
    cert.ExecutedMask = 3;
    cert.PassedMask = 3;
    cert.SourceGeneration = 1;
    cert.EvidenceGeneration = 1;
    CHECK(nu_can_promote(&cert) == 0, "incomplete mask rejected");
}

static void test_can_promote_complete(void)
{
    printf("TEST: nu_can_promote accepts complete mask\n");
    NU_CERTIFICATE cert = {0};
    cert.RequiredMask = 7;
    cert.ExecutedMask = 7;
    cert.PassedMask = 7;
    cert.SourceGeneration = 1;
    cert.EvidenceGeneration = 1;
    CHECK(nu_can_promote(&cert) == 1, "complete mask accepted");
}

static void test_can_promote_failed_mask(void)
{
    printf("TEST: nu_can_promote rejects failed mask\n");
    NU_CERTIFICATE cert = {0};
    cert.RequiredMask = 7;
    cert.ExecutedMask = 7;
    cert.PassedMask = 7;
    cert.FailedMask = 1;
    cert.SourceGeneration = 1;
    cert.EvidenceGeneration = 1;
    CHECK(nu_can_promote(&cert) == 0, "failed mask rejected");
}

static void test_select_acquisition(void)
{
    printf("TEST: nu_select_acquisition picks best verified candidate\n");
    NU_ACQUISITION arr[3] = {0};
    arr[0].CandidateId = 10; arr[0].Utility = 100; arr[0].MarginalBytes = 1000;
    arr[0].VerifiedTrials = 10; arr[0].FailedTrials = 0;
    arr[0].ProvenanceId = 1; arr[0].Generation = 5;
    arr[0].Flags = NU_ACQ_VERIFIED;

    arr[1].CandidateId = 20; arr[1].Utility = 200; arr[1].MarginalBytes = 1000;
    arr[1].VerifiedTrials = 10; arr[1].FailedTrials = 0;
    arr[1].ProvenanceId = 2; arr[1].Generation = 5;
    arr[1].Flags = NU_ACQ_VERIFIED;

    arr[2].CandidateId = 30; arr[2].Utility = 150; arr[2].MarginalBytes = 50;
    arr[2].VerifiedTrials = 1; arr[2].FailedTrials = 1; /* failed */
    arr[2].ProvenanceId = 3; arr[2].Generation = 5;
    arr[2].Flags = NU_ACQ_VERIFIED;

    NU_ACQUISITION *sel = nu_select_acquisition(arr, 3, 10000, 5);
    CHECK(sel != NULL, "selection non-null");
    if (sel) CHECK(sel->CandidateId == 20, "picks candidate 20 (higher utility, same bytes)");
}

static void test_select_acquisition_budget(void)
{
    printf("TEST: nu_select_acquisition enforces budget\n");
    NU_ACQUISITION arr[1] = {0};
    arr[0].CandidateId = 10; arr[0].Utility = 100; arr[0].MarginalBytes = 100000;
    arr[0].VerifiedTrials = 10; arr[0].FailedTrials = 0;
    arr[0].ProvenanceId = 1; arr[0].Generation = 5;
    arr[0].Flags = NU_ACQ_VERIFIED;

    NU_ACQUISITION *sel = nu_select_acquisition(arr, 1, 1000, 5);
    CHECK(sel == NULL, "budget-exceeding candidate rejected");
}

static void test_registry_bind(void)
{
    printf("TEST: nu_registry_bind maps persistent record to runtime capability\n");
    NU_RECORD rec = {0};
    rec.CapabilityId = 7; rec.CapabilityMask = 3;
    rec.ImplementationId = 100; rec.ImplementationVer = 1;
    rec.Generation = 1; rec.ProvenanceId = 999;
    rec.Utility = 50; rec.PersistentBytes = 1024;
    rec.WorkingBytes = 256; rec.EstimatedCycles = 10;
    rec.SuccessCount = 5; rec.FailureCount = 0;
    rec.Flags = 1u | 2u; /* ACTIVE | VERIFIED */

    NU_BINDING bind[1] = {0};
    bind[0].ImplementationId = 100; bind[0].ImplementationVer = 1;
    bind[0].Context = 0x2000;
    bind[0].ExecuteProc = (uint64_t)(uintptr_t)min_execute;
    bind[0].VerifyProc = (uint64_t)(uintptr_t)min_verify;

    GR_CAPABILITY out = {0};
    int r = nu_registry_bind(&rec, bind, 1, &out);
    CHECK(r == 1, "bind succeeds");
    if (r) {
        CHECK(out.CapabilityId == 7, "capability id copied");
        CHECK(out.ExecuteProc == (uint64_t)(uintptr_t)min_execute, "exec proc bound");
        CHECK((out.Flags & GR_FLAG_VERIFIED) != 0, "verified flag set");
    }
}

static void test_induction_discover_min(void)
{
    printf("TEST: ni_discover finds unsigned minimum\n");
    NU_EXAMPLE train[] = {
        {5, 2, 2}, {2, 7, 2}, {9, 9, 9}, {0, 8, 0}, {15, 6, 6}
    };
    NU_EXAMPLE held[] = {
        {100, 17, 17}, {19, 200, 19}, {0xFFFFFFFFFFFFFFFFull, 1, 1}
    };
    int op = ni_discover(train, 5, held, 3);
    CHECK(op == OP_MIN, "discovers MIN (op 4)");
}

static void test_induction_reject_contradictory_heldout(void)
{
    printf("TEST: ni_discover rejects contradictory held-out\n");
    NU_EXAMPLE train[] = {
        {5, 2, 2}, {2, 7, 2}, {9, 9, 9}, {0, 8, 0}, {15, 6, 6}
    };
    NU_EXAMPLE wrong[] = { {100, 17, 100} }; /* contradicts MIN */
    int op = ni_discover(train, 5, wrong, 1);
    CHECK(op == 0, "contradictory held-out rejected");
}

static void test_induction_reject_ambiguous(void)
{
    printf("TEST: ni_discover rejects ambiguous evidence\n");
    NU_EXAMPLE amb[] = { {0, 0, 0} }; /* matches MIN, MAX, AND, OR, XOR, EQ, etc. */
    NU_EXAMPLE held[] = {
        {100, 17, 17}, {19, 200, 19}, {0xFFFFFFFFFFFFFFFFull, 1, 1}
    };
    int op = ni_discover(amb, 1, held, 3);
    CHECK(op == 0, "ambiguous training rejected");
}

static void test_induction_gcd(void)
{
    printf("TEST: ni_eval GCD(48,18)==6\n");
    uint64_t out; int valid;
    CHECK(ni_eval(OP_GCD, 48, 18, &out, &valid), "eval valid");
    CHECK(valid && out == 6, "GCD(48,18)==6");
}

static void test_induction_div_by_zero(void)
{
    printf("TEST: ni_eval division by zero invalid\n");
    uint64_t out; int valid;
    int rv = ni_eval(OP_DIV, 10, 0, &out, &valid);
    CHECK(!rv, "division by zero returns invalid");
    CHECK(!valid, "division by zero invalid flag");
}

static void test_compose_lcm(void)
{
    printf("TEST: nc_execute LCM(12,18)==36\n");
    uint64_t ws[5] = {12, 18, 0, 0, 0};
    NC_STEP prog[] = {
        {16, 0, 1, 2},  /* GCD(slot0, slot1) -> slot2 */
        {14, 0, 2, 3},  /* DIV(slot0, slot2) -> slot3 */
        {3,  3, 1, 4}   /* MUL(slot3, slot1) -> slot4 */
    };
    CHECK(nc_execute(prog, 3, ws, 5), "composition executes");
    CHECK(ws[4] == 36, "LCM(12,18)==36");
}

static void test_adaptive_chunk(void)
{
    printf("TEST: gr_adaptive_chunk\n");
    uint64_t c = gr_adaptive_chunk(1048576, 262144, 262144, 4096);
    CHECK(c == 262144, "1MiB - 256KiB - 256KiB / 2 aligned = 256KiB");

    uint64_t c2 = gr_adaptive_chunk(100, 200, 0, 1);
    CHECK(c2 == 0, "insufficient memory returns 0");
}

static void test_stream_cost(void)
{
    printf("TEST: gr_stream_cost\n");
    int64_t us = gr_stream_cost(1000000, 1000000);
    CHECK(us == 1000000, "1MB at 1MB/s = 1,000,000 us");

    int64_t us2 = gr_stream_cost(100, 0);
    CHECK(us2 == -1, "zero bandwidth unavailable");
}

static void test_nf_acquire(void)
{
    printf("TEST: nf_acquire verified publication\n");
    NF_AUTHORITY auth = {0};
    auth.Version = 1; auth.StructBytes = sizeof(NF_AUTHORITY);
    auth.Generation = 1; auth.MaximumBytes = NF_MAX_BYTES;
    auth.CommittedBytes = 1000;
    auth.Context = 0x3000;
    auth.EvaluateProc = (uint64_t)(uintptr_t)eval_cb;
    auth.MeasureProc = (uint64_t)(uintptr_t)meas_cb;
    auth.PublishProc = (uint64_t)(uintptr_t)pub_cb;

    uint8_t payload[16] = {0};
    NF_CANDIDATE cand = {0};
    cand.CandidateId = 42; cand.CapabilityMask = 1; cand.Generation = 1;
    cand.ProvenanceId = 777;
    cand.Payload = (uint64_t)(uintptr_t)payload;
    cand.PayloadBytes = 16;
    cand.UtilityBefore = 0; cand.UtilityAfter = 0; /* reset by acquire */
    cand.TrainingTrials = 0; cand.TrainingFailures = 0;
    cand.HeldoutTrials = 0; cand.HeldoutFailures = 0;

    NF_RECEIPT rcpt = {0};
    int r = nf_acquire(&auth, &cand, &rcpt);
    CHECK(r == NF_OK, "acquire returns NF_OK");
    CHECK(rcpt.Status == NF_OK, "receipt status OK");
    CHECK(rcpt.NewGeneration == 2, "generation incremented");
    CHECK(rcpt.UtilityGain == 90, "utility gain recorded (100-10)");
    CHECK(auth.CommittedBytes == 16 + 64, "committed bytes updated");
    CHECK(auth.Generation == 2, "authority generation updated");
}

static void test_nf_acquire_stale(void)
{
    printf("TEST: nf_acquire stale generation rejected\n");
    NF_AUTHORITY auth = {0};
    auth.Version = 1; auth.StructBytes = sizeof(NF_AUTHORITY);
    auth.Generation = 1; auth.MaximumBytes = NF_MAX_BYTES;
    auth.CommittedBytes = 0;
    auth.EvaluateProc = (uint64_t)(uintptr_t)eval_cb;
    auth.MeasureProc = (uint64_t)(uintptr_t)meas_cb;
    auth.PublishProc = (uint64_t)(uintptr_t)pub_cb;

    uint8_t payload[16] = {0};
    NF_CANDIDATE cand = {0};
    cand.CandidateId = 42; cand.CapabilityMask = 1; cand.Generation = 99; /* stale */
    cand.ProvenanceId = 777;
    cand.Payload = (uint64_t)(uintptr_t)payload;
    cand.PayloadBytes = 16;

    NF_RECEIPT rcpt = {0};
    int r = nf_acquire(&auth, &cand, &rcpt);
    CHECK(r == NF_STALE, "stale returns NF_STALE");
}

/*==============================================================================
 * Main
 *============================================================================*/

int main(void)
{
    printf("NU-UN Convergence Acceptance Harness (Linux verification)\n");
    printf("=========================================================\n\n");

    test_dispatch_native();
    test_dispatch_unknown_mask();
    test_dispatch_stale();
    test_dispatch_cancelled();
    test_dispatch_neural_unavailable();

    test_can_promote_incomplete();
    test_can_promote_complete();
    test_can_promote_failed_mask();

    test_select_acquisition();
    test_select_acquisition_budget();

    test_registry_bind();

    test_induction_discover_min();
    test_induction_reject_contradictory_heldout();
    test_induction_reject_ambiguous();
    test_induction_gcd();
    test_induction_div_by_zero();

    test_compose_lcm();

    test_adaptive_chunk();
    test_stream_cost();

    test_nf_acquire();
    test_nf_acquire_stale();

    printf("\n=========================================================\n");
    printf("TOTAL: %d run, %d pass, %d fail\n", tests_run, tests_pass, tests_fail);
    if (tests_fail == 0) {
        printf("RESULT: PASS\n");
        return 0;
    }
    printf("RESULT: FAIL\n");
    return 1;
}
