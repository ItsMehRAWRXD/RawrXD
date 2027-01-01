/* Independent verification of generated source. Kernel32 only, no CRT.
   Compilation is never reported PASS unless a toolchain actually ran. */
#ifndef GV3_LANG_VERIFY_H
#define GV3_LANG_VERIFY_H
#include "gv3_lang_schema.h"

enum {
    UL_COMPILE_FAIL = 0,
    UL_COMPILE_PASS = 1,
    UL_COMPILE_NOT_RUN = 2
};

int gv3_lang_verify_roundtrip(const UlLangDef *d, const AixdIr *ir,
                              const i64 *args, u32 nargs, i64 expect);
int gv3_lang_verify_roundtrip_sum(const UlLangDef *d, const AixdIr *ir,
                                  const i64 *vals, u32 n, i64 expect);
int gv3_lang_verify_toolchain_present(const UlLangDef *d);
int gv3_lang_verify_compile_run(const UlLangDef *d, const char *src,
                                const char *workdir, const char *driver,
                                i64 expect, u32 *compile_state);
int gv3_lang_verify_closed(const UlLangDef *d, const char *src);
int gv3_lang_verify_compile_honest(const UlLangDef *d, u32 compile_state);

#endif
