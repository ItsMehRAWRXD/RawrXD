/* Native component integration boundary. Caller owns dictionary, state and
   durable storage. This is not a replacement for the Digest dialogue engine. */
#ifndef GV3_NATIVE_BUNDLE_H
#define GV3_NATIVE_BUNDLE_H
#include "gv3_lang_sense_types.h"
#include "gv3_lang_synth.h"
#include "gv3_py_synth.h"

#define GV3_BUNDLE_ABI 1u
typedef struct {
    GlFocus focus;
    u64 turns;
    u64 tokens;
} Gv3BundleState;

enum { GV3_BUNDLE_REJECTED = -3 };
/* Token admission + actual lexical selection form one state transition.
   A resource rejection or invalid input leaves caller state unchanged.
   Unknown/ambiguous valid turns count as turns and follow selector semantics.
   Input must be NUL terminated, with valid NUL terminated dictionary fields. */
int gv3_bundle_turn(Gv3BundleState *state, const GlSyn *syn, u32 nsy,
                    const GlSense *senses, u32 ns, const char *text,
                    u64 token_cap, GlResult *result);
/* Validate a caller-provided saved focus without resetting the counters. */
int gv3_bundle_restore(Gv3BundleState *state, const GlSense *senses, u32 ns,
                      const char *subject, const char *label,
                      u64 turns, u64 tokens, u64 token_cap);
/* Exact lexical page boundary; not a persisted RAMF episode/page. */
int gv3_bundle_page(const char *s, u64 len, u64 from, u64 cap, u64 *end, u64 *count);
/* Explicit synthesis routes, using linked production implementation. */
int gv3_bundle_synth(const char *spec, const char *lang, char *out, u32 cap);
int gv3_bundle_synth_nl(const char *query, char *out, u32 cap, char *why, u32 wcap);
/* Versioned portable focus checkpoint, not a RAMF episode.
   Exact size; little endian; canonical text fields; accidental-corruption
   checksum. Callers persist the bytes and own crash consistency.
   Input/output buffers must not overlap caller state. */
#define GV3_BUNDLE_CHECKPOINT_BYTES 92u
int gv3_bundle_checkpoint_encode(const Gv3BundleState *state, u8 *out, u32 n);
int gv3_bundle_checkpoint_decode(Gv3BundleState *state, const GlSense *senses, u32 ns,
                                const u8 *data, u32 n, u64 token_cap);
#endif
