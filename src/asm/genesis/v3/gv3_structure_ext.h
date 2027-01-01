/* Extended structural induction, recurrence, geometry and compact storage. */
#ifndef GV3_STRUCTURE_EXT_H
#define GV3_STRUCTURE_EXT_H
#include "gv3.h"

#define GS_MAX_VARS 8
#define GS_MAX_OBS 128
#define GS_MAX_NODES 2048
#define GS_MAX_DEPTH 16
#define GS_MAX_ORDER 8
#define GS_MAX_BEAM 32
#define GS_MAX_CONST 64
#define GS_HI 9223372036854775807LL
#define GS_LO (-9223372036854775807LL - 1)

enum {
    GS_CONST, GS_VAR, GS_ADD, GS_SUB, GS_MUL, GS_DIV, GS_MOD,
    GS_NEG, GS_ABS, GS_MIN, GS_MAX, GS_EQ, GS_LT, GS_SELECT
};
enum { GS_OK = 1, GS_UNKNOWN = 0, GS_CONFLICT = -1, GS_CAPACITY = -2, GS_OVERFLOW = -3, GS_AMBIGUOUS = -4, GS_INVALID = -5 };

typedef struct { i64 value; int valid; } GS_Value;
typedef struct { u32 op; int a, b, c; i64 value; u32 cost, depth; u64 error; } GS_Node;
typedef struct { i64 x[GS_MAX_VARS]; i64 y; u32 holdout; } GS_Observation;
typedef struct {
    GS_Node node[GS_MAX_NODES];
    GS_Observation obs[GS_MAX_OBS];
    u32 nodes, observations, variables;
    u32 beam[GS_MAX_BEAM], beam_count;
    u32 constants[GS_MAX_CONST], constant_count;
    u32 evaluations, evaluation_limit;
    int best;
    u32 best_cost;
    u64 best_error;
    u32 exhausted, verified, ambiguous;
} GS_Kernel;
typedef struct { i64 coefficient[GS_MAX_ORDER]; u32 order, verified; } GS_Recurrence;
typedef struct { i64 numerator, denominator; } GS_Rational;
typedef struct { i64 x, y; } GS_Point;
typedef struct { i64 a, b, c, d, tx, ty; u32 verified; } GS_Transform;

int gs_unary(u32 op);
int gs_insert(GS_Kernel *g, u32 op, int a, int b, int c, i64 value);
int gs_const(GS_Kernel *g, i64 v);
GS_Value gsk_eval(const GS_Kernel *g, int id, const i64 *x, u32 depth);
int gs_initialize(GS_Kernel *g, u32 variables);
int gs_observe(GS_Kernel *g, const i64 *x, i64 y, u32 holdout);
int gs_discover(GS_Kernel *g, u32 rounds, u32 evaluation_limit);
int gs_verify_holdout(GS_Kernel *g);
int gs_predict(GS_Kernel *g, const i64 *x, i64 *result);
int gs_sequence_next(const i64 *sequence, u32 n, i64 *next, u32 *degree);
int gs_recurrence_verify(const i64 *sequence, u32 n, GS_Recurrence *rule);
int gs_recurrence_discover(const i64 *sequence, u32 n, GS_Recurrence *result, i64 *next);
int gs_interpolate(i64 a, i64 b, i64 numerator, i64 denominator, GS_Rational *result);
int gs_geometry_discover(const GS_Point *source, const GS_Point *target, u32 n, GS_Transform *result);
int gs_geometry_predict(const GS_Transform *t, GS_Point input, GS_Point *output);
int gs_structural_analogy(const i64 *a, const i64 *b, u32 n);
int gs_reconstruct(GS_Kernel *g, i64 first, i64 last, i64 *output, u32 capacity, u32 *written);
int gs_compression_measure(const GS_Kernel *g, u64 *observation_bytes, u64 *expression_bytes);
u32 gs_kernel_bytes(void);

#define GSC_LIMIT 52428800ULL
#define GSC_VERSION 1
#define GSC_RAW 0
#define GSC_MODEL 1
typedef struct {
    u64 raw_bytes, encoded_bytes, saved_bytes;
    u32 nodes, observations, exceptions, reconstructed, mode;
} GSC_Report;
int gsc_pack(const GS_Kernel *g, u8 *output, u64 capacity, u64 existing_bytes, u64 *written, GSC_Report *report);
int gsc_unpack(const u8 *input, u64 size, GS_Kernel *scratch);
int gsc_equal(const GS_Kernel *original, const GS_Kernel *restored);
int gsc_pack_verified(const GS_Kernel *original, GS_Kernel *scratch, u8 *output, u64 capacity, u64 existing_bytes, u64 *written, GSC_Report *report);
int gsc_budget(const u64 *artifact_sizes, u32 count, u64 *used, u64 *remaining);
u32 gsc_savings_basis_points(const GSC_Report *report);
#endif
