/* Language-specific source emitters for the shared bounded SynProg IR.
   Kernel32 only, no CRT. Isolated from gv3_synth_emit / CODE01.

   Emits honest C, optional C++ (extern "C" wrappers around the same integer
   functions), and x64 MASM from one SynProg or a bounded module of SynProg
   functions. Unsupported languages fail closed.

   This is not unrestricted multilingual generation. Python, Rust, Java,
   JavaScript, Go, and any unnamed language return SEM_UNKNOWN with an empty
   buffer.

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. */
#ifndef GV3_EMIT_LANG_H
#define GV3_EMIT_LANG_H
#include "gv3_synthesis.h"

enum {
    GV3_ELANG_C = SYN_LANG_C,
    GV3_ELANG_CPP = SYN_LANG_CPP,
    GV3_ELANG_MASM = SYN_LANG_MASM
};

/* Resolve a language token. Returns SEM_OK and writes *lang, or SEM_UNKNOWN. */
int gv3_emit_lang_id(const char *name, u32 *lang);

/* Emit one function. On failure, out is emptied when out and cap allow. */
int gv3_emit_lang(const SynProg *p, u32 lang, char *out, u32 cap);

/* Emit a module of 1..SYN_FN_MAX functions that share one language. */
int gv3_emit_lang_many(const SynProg *fns, u32 nfn, u32 lang, char *out, u32 cap);

/* Named-language entry points. Unknown names fail closed. */
int gv3_emit_lang_named(const SynProg *p, const char *lang, char *out, u32 cap);
int gv3_emit_lang_named_many(const SynProg *fns, u32 nfn, const char *lang, char *out, u32 cap);

#endif
