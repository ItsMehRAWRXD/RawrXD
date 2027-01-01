/* Genesis-side 1111X acquisition measurement. Reuses gv3_1111x.
   Records counters; does not claim a 1111X speedup.
   1111X_DEMONSTRATED stays 0 unless independently measured against
   the frozen baseline. */
#ifndef GV3_1111X_MEASURE_H
#define GV3_1111X_MEASURE_H

#include "gv3_1111x.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    x11_u32 external_requests;
    x11_u32 verified_rules;
    x11_u64 retained_bytes;
    x11_u64 acquisition_us;
    x11_u32 later_independent_reconstruction;
    x11_u32 knowledge_sufficient_first;
    x11_u32 acquired;
    x11_u32 verified;
    x11_u32 retained;
    x11_u32 demonstrated;
    x11_i64 holdout_out;
    int last_rc;
} Gv31111xMeasure;

void gv3_1111x_measure_clear(void);
const Gv31111xMeasure *gv3_1111x_measure_get(void);

/* If the named capability is already verified, reconstruct independently.
   Otherwise, when allow_local_acquire is set, induce from verified
   observations, check, and retain the capability through RAMF.
   Standalone never increments external_requests. */
int gv3_1111x_measure_solve_unary(const char *name, x11_i64 x, x11_i64 *out,
                                  int allow_local_acquire,
                                  const wchar_t *ramf_path);

int gv3_1111x_measure_retain(const char *name, const wchar_t *ramf_path, x11_u64 *bytes_out);
int gv3_1111x_measure_reload(const wchar_t *ramf_path);

#ifdef __cplusplus
}
#endif

#endif
