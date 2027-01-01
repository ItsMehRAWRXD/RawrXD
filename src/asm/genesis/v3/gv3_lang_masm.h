/* Bounded x64 MASM integer-function frontend and emitter.
   Kernel32 only, no CRT.

   Parses a real but bounded Microsoft x64 MASM subset into the shared
   SynProg representation, then emits MASM through gv3_emit_lang (CODE13)
   rather than duplicating that emitter.

   Supported:
     grammar     option/casemap, .code, PUBLIC, PROC/ENDP, END, labels,
                 ; comments, decimal and MASM hex immediates
     types       32-bit and 64-bit integer registers; i64 / int / u32
     memory/ABI  rcx/rdx/r8/r9 arguments; optional rbp frame; QWORD/DWORD
                 PTR [rbp+/-disp] locals; push/pop expression stack
     integer ops mov, movsxd, lea [rbp], add, sub, imul, inc, dec, neg,
                 idiv, cqo, cdq, cmp, test, xor reg,reg, sete/setcc, ret
     control     jmp, jcc, structured if/else and while recovered from
                 labels; same-module call with Microsoft x64 integer ABI
     fail-closed unknown opcodes, SIMD, syscall/int, invoke, macros,
                 .data, rsp-relative or indexed memory, unstructured jumps

   This is not a general MASM assembler or a full ISA decompiler.
   Isolated PASS is not Mind completion. Parent CMake/Mind wiring is
   required before canonical genesis.exe can expose these APIs. */
#ifndef GV3_LANG_MASM_H
#define GV3_LANG_MASM_H
#include "gv3_synthesis.h"
#include "gv3_emit_lang.h"

enum {
    GV3_LM_SRC_MAX = 16384,
    GV3_LM_OUT_MAX = 32768
};

/* Parse 1..SYN_FN_MAX integer PROCs into fns[0..*nfn). */
int gv3_lang_masm_parse(const char *src, SynProg *fns, u32 cap, u32 *nfn);

/* Emit MASM from SynProg via gv3_emit_lang. */
int gv3_lang_masm_emit(const SynProg *p, char *out, u32 cap);
int gv3_lang_masm_emit_many(const SynProg *fns, u32 nfn, char *out, u32 cap);

/* Parse source and emit equivalent MASM from the recovered SynProg. */
int gv3_lang_masm_roundtrip(const char *src, char *out, u32 cap);

/* SEM_OK if every mnemonic/directive is in the supported subset. */
int gv3_lang_masm_supported(const char *src);

#endif
