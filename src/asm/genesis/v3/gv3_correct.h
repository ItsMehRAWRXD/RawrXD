/* Verified self-correction and capability acquisition. Kernel32 only.
   Pending candidate rules are session-owned. Bind or pass a session name
   before observe/verify. Missing session fails closed. */
#ifndef GV3_CORRECT_H
#define GV3_CORRECT_H
#include "gv3.h"

#define GV3_CORRECT_SESS_MAX 16

int gv3_correct_bind(const wchar_t *root);
int gv3_correct_session_open(const char *session);
int gv3_correct_session_bind(const char *session);
int gv3_correct_session_close(const char *session);
void gv3_correct_session_unbind(void);
const char *gv3_correct_session(void);
u32 gv3_correct_pending(char *out, u32 cap);
u32 gv3_correct_pending_session(const char *session, char *out, u32 cap);
int gv3_error_classify(i64 expected, i64 observed, const char *question, char *cls, u32 cap);
int gv3_trace_compare(i64 expected, i64 observed, char *out, u32 cap);
int gv3_credit_localize(const char *cls, const char *question, char *op, u32 cap);
int gv3_rule_propose(const char *cls, char *rule, u32 cap);
int gv3_transfer_verify(const char *rule, const char *examples, u32 *ok, u32 *bad);
int gv3_skill_memory_retain(const char *rule, const char *prov, char *why, u32 cap);
int gv3_skill_memory_has(const char *rule);
u32 gv3_skill_memory_list(char *out, u32 cap);
int gv3_regression_check(const char *question, i64 expect, i64 *got);
u32 gv3_gap_report(const char *question, char *out, u32 cap);
int gv3_correct_observe(const char *question, i64 expected, char *out, u32 cap);
int gv3_correct_verify(const char *examples, char *why, u32 cap);
int gv3_correct_observe_session(const char *session, const char *question, i64 expected, char *out, u32 cap);
int gv3_correct_verify_session(const char *session, const char *examples, char *why, u32 cap);
u32 gv3_correct_retained(void);
#endif
