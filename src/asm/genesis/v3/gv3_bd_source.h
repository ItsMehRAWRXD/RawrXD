/* BigDaddyG2 BD04 source intelligence. Kernel32 only, no CRT.
   Parses held-out source, extracts algorithms, dependencies, and reusable
   programming principles. Reuses gv3_repository, gv3_program_ir, gv3_aixd_ir,
   and gv3_algorithm_extract. Isolated PASS is not Mind completion. */
#ifndef GV3_BD_SOURCE_H
#define GV3_BD_SOURCE_H
#include "gv3_program_ir.h"
#include "gv3_digest.h"

#define BD_SRC_PATH 260
#define BD_SRC_TEXT 8192
#define BD_SRC_RAISE 4096
#define BD_SRC_LIST 2048

int gv3_bd_source_banned_path(const char *path);
int gv3_bd_source_banned_text(const char *text);
int gv3_bd_source_index(const char *root);
int gv3_bd_source_find(const char *symbol, char *file, u32 cap, u32 *hits);
u32 gv3_bd_source_files(void);
u32 gv3_bd_source_symbols(void);
int gv3_bd_source_read(const char *path, char *out, u32 cap, u32 *n);
int gv3_bd_source_parse(const char *src, SemGraph *g);
int gv3_bd_source_extract_fn(const char *src, const char *name, char *out, u32 cap);
int gv3_bd_source_lower(const SemGraph *g, AixdIr *ir);
int gv3_bd_source_eval(const AixdIr *ir, const i64 *args, u32 nargs, i64 *out);
int gv3_bd_source_raise(const AixdIr *ir, char *out, u32 cap);
int gv3_bd_source_algorithms(const SemGraph *g, char *out, u32 cap, u32 *n);
int gv3_bd_source_model_algorithms(GdRec *r, char *out, u32 cap, u32 *n);
int gv3_bd_source_deps(const char *src, const SemGraph *g, char *out, u32 cap, u32 *n);
int gv3_bd_source_principles(const SemGraph *g, char *out, u32 cap, u32 *n);
int gv3_bd_source_reconstruct(const char *path, const char *fn, AixdIr *ir, char *raise, u32 rcap);

#endif
