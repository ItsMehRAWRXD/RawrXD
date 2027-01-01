/* Bounded C++ frontend and emitter. Kernel32 only, no CRT.
   Parses a real C++ subset: integer functions, extern "C" wrappers, and simple
   integer class methods. Emission reuses gv3_xlate, gv3_emit_lang, and
   gv3_synth_oo. Unsupported C++ fails closed.

   This is not unrestricted C++. Templates, inheritance, virtual methods,
   floats, pointers, references, exceptions, and Vector3::Length-style float
   methods are rejected.

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. Isolated PASS is not Mind completion. */
#ifndef GV3_LANG_CPP_H
#define GV3_LANG_CPP_H
#include "gv3_sem.h"
#include "gv3_synthesis.h"

enum {
    GV3_CPP_OK = 0,
    GV3_CPP_ARGS = 1,
    GV3_CPP_PARSE = 2,
    GV3_CPP_UNSUPPORTED = 3,
    GV3_CPP_CAPACITY = 4,
    GV3_CPP_VERIFY = 5
};

enum {
    GV3_CPP_KIND_NONE = 0,
    GV3_CPP_KIND_FN = 1,
    GV3_CPP_KIND_CLASS = 2
};

enum {
    GV3_CPP_SRC_MAX = 8192,
    GV3_CPP_OUT_MAX = 16384,
    GV3_CPP_NAME = 32,
    GV3_CPP_FN_MAX = 4,
    GV3_CPP_PARAM_MAX = 4,
    GV3_CPP_FIELD_MAX = 8,
    GV3_CPP_METHOD_MAX = 8
};

/* Classify a translation unit. Returns GV3_CPP_OK and writes *kind. */
int gv3_lang_cpp_kind(const char *src, u32 *kind);

/* Parse and validate the bounded subset. Fail closed on unsupported C++. */
int gv3_lang_cpp_parse(const char *src);

/* Parse src and emit equivalent bounded C++.
   Integer functions are emitted through gv3_xlate as extern "C" wrappers.
   Classes are lowered to a synth_oo spec and emitted by gv3_synth_oo. */
int gv3_lang_cpp_emit(const char *src, char *out, u32 cap);

/* Emit C++ from SynProg through gv3_emit_lang. */
int gv3_lang_cpp_emit_prog(const SynProg *p, char *out, u32 cap);
int gv3_lang_cpp_emit_prog_many(const SynProg *fns, u32 nfn, char *out, u32 cap);

/* Integer-function metadata. Requires a function translation unit. */
int gv3_lang_cpp_nfn(const char *src, u32 *nfn);
int gv3_lang_cpp_fname(const char *src, u32 index, char *name, u32 cap);
int gv3_lang_cpp_nparam(const char *src, u32 index, u32 *nparam);

/* Evaluate one integer function on args.
   Uses the lowered C subset through gv3_xlate_eval after C++ parse.
   Requires exactly one function. */
int gv3_lang_cpp_eval(const char *src, const i64 *args, u32 nargs, i64 *out);

/* Independent AST evaluation of the lowered integer C subset. */
int gv3_lang_cpp_eval_ast(const char *src, const i64 *args, u32 nargs, i64 *out);

/* Class metadata and method evaluation. fields_out may be null. */
int gv3_lang_cpp_class_name(const char *src, char *name, u32 cap);
int gv3_lang_cpp_class_nfield(const char *src, u32 *nfield);
int gv3_lang_cpp_class_field(const char *src, u32 index, char *name, u32 cap, i64 *init);
int gv3_lang_cpp_class_nmethod(const char *src, u32 *nmethod);
int gv3_lang_cpp_class_method(const char *src, u32 index, char *name, u32 cap, u32 *nparam);
int gv3_lang_cpp_eval_method(const char *src, const char *method,
                             const i64 *fields, u32 nfield,
                             const i64 *args, u32 nargs,
                             i64 *out, i64 *fields_out);

#endif
