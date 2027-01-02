/* Measured intelligence telemetry. Counters record actual operations.
   Each calling thread owns an independent counter block (Kernel32 TLS)
   so concurrent Mind sessions cannot mix telemetry. */
#ifndef GV3_TELEM_H
#define GV3_TELEM_H
#include "gv3.h"

void gv3_telem_reset(void);
void gv3_telem_begin(void);
void gv3_telem_parse(u32 tokens, u32 consumed, u32 unresolved, u32 quantities, u32 percents, u32 percents_norm);
void gv3_telem_bind(u32 bound, u32 unbound, u32 units);
void gv3_telem_compose(u32 available, u32 selected, u32 executed, u32 failed, u32 nodes, u32 edges, u32 depth, u32 dependent, u32 independent);
void gv3_telem_expr(int generated, int evaluated, int arith_ok, int unit_ok);
void gv3_telem_verify(int parse_ok, int bind_ok, int units_ok, int expr_ok, int arith_ok, int semantic_ok, int independent, const char *method, u32 failures);
void gv3_telem_answer(int present, int relevant, int complete, int false_accept);
void gv3_telem_acquire(u32 requested, u32 available, u32 gap, const char *gap_type, u32 proposed, u32 verified, u32 rejected, u32 retained, u32 reused);
void gv3_telem_times(u64 parse_us, u64 bind_us, u64 reason_us, u64 verify_us, u64 gen_us);
void gv3_telem_acq_cost(u64 acq_us, u64 reuse_us, u64 baseline_us);
/* Semantic fact engine measured counters (populate entity/relation/contradiction fields that
   previously had no writers, plus binding/composition/verification counters) */
void gv3_telem_sem_facts(u32 entities, u32 relations, u32 contradictions, u32 alternatives, u32 ambiguities);
void gv3_telem_sem_compose_detail(u32 methods_avail, u32 methods_sel, u32 methods_exec, u32 nodes, u32 edges, u32 depth, u32 dep, u32 indep, u32 intermediates);
u32 gv3_telem_emit(char *out, u32 cap);
u64 gv3_telem_now_us(void);
/* Free this thread's telemetry block. Safe when no block is bound. */
void gv3_telem_tls_release(void);
#endif
