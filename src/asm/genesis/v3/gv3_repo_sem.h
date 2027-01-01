/* Bounded repository semantic facts for C source trees.
   Kernel32 only, no CRT. Isolated from gv3_repository.c.

   Reads a bounded source tree or an explicit file list and records:
     files, functions, types, includes, cross-file
     declaration/definition relationships, cross-file call sites,
     and cross-file type uses.

   Supported language: C (.c / .h). Any other recognized source language
   in the admitted set fails closed. Oversize trees, oversize files, and
   unreadable files fail closed. Partial facts are not returned on error.

   This is not unrestricted repository understanding. It does not parse
   C++, Python, Rust, assembly, or preprocessor expansion, and it does
   not claim whole-program dataflow or alias analysis.

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. Isolated harness PASS is not Mind completion.
*/
#ifndef GV3_REPO_SEM_H
#define GV3_REPO_SEM_H
#include "gv3.h"

enum {
    GV3_RS_OK = 1,
    GV3_RS_UNKNOWN = 0,
    GV3_RS_INVALID = -1,
    GV3_RS_CAPACITY = -2,
    GV3_RS_CONFLICT = -3,
    GV3_RS_UNSUPPORTED = -4,
    GV3_RS_IO = -5
};

enum {
    GV3_RS_LANG_NONE = 0,
    GV3_RS_LANG_C = 1
};

enum {
    GV3_RS_TY_NONE = 0,
    GV3_RS_TY_STRUCT = 1,
    GV3_RS_TY_ENUM = 2,
    GV3_RS_TY_UNION = 3,
    GV3_RS_TY_TYPEDEF = 4
};

enum {
    GV3_RS_REL_FN = 1,
    GV3_RS_REL_TYPE = 2,
    GV3_RS_REL_CALL = 3,
    GV3_RS_REL_USE = 4
};

#define GV3_RS_MAX_FILES 32
#define GV3_RS_MAX_FN 128
#define GV3_RS_MAX_TYPE 64
#define GV3_RS_MAX_INC 64
#define GV3_RS_MAX_REL 128
#define GV3_RS_MAX_CALL 128
#define GV3_RS_MAX_USE 64
#define GV3_RS_NAME 48
#define GV3_RS_PATH 192
#define GV3_RS_FILE_BYTES 65536
#define GV3_RS_TREE_BYTES 524288
#define GV3_RS_WALK_MAX 256
#define GV3_RS_DEPTH_MAX 8
#define GV3_RS_FMT 8192

typedef struct {
    char path[GV3_RS_PATH];
    u32 lang;
    u32 bytes;
    u32 nfn;
    u32 ntype;
    u32 ninc;
} Gv3RsFile;

typedef struct {
    char name[GV3_RS_NAME];
    char file[GV3_RS_PATH];
    u32 line;
    u32 is_decl;
    u32 is_def;
    u32 is_static;
} Gv3RsFn;

typedef struct {
    char name[GV3_RS_NAME];
    char file[GV3_RS_PATH];
    u32 line;
    u32 kind;
    u32 is_decl;
    u32 is_def;
} Gv3RsType;

typedef struct {
    char from[GV3_RS_PATH];
    char target[GV3_RS_PATH];
    u32 line;
    u32 sys;
} Gv3RsInc;

typedef struct {
    char name[GV3_RS_NAME];
    char decl_file[GV3_RS_PATH];
    char def_file[GV3_RS_PATH];
    u32 kind;
} Gv3RsRel;

typedef struct {
    char name[GV3_RS_NAME];
    char file[GV3_RS_PATH];
    u32 line;
} Gv3RsCall;

typedef struct {
    char name[GV3_RS_NAME];
    char file[GV3_RS_PATH];
    u32 line;
} Gv3RsUse;

typedef struct {
    u32 nfile;
    u32 nfn;
    u32 ntype;
    u32 ninc;
    u32 nrel;
    u32 bytes;
    u32 lang;
    u32 ncall;
    u32 nuse;
    Gv3RsFile file[GV3_RS_MAX_FILES];
    Gv3RsFn fn[GV3_RS_MAX_FN];
    Gv3RsType type[GV3_RS_MAX_TYPE];
    Gv3RsInc inc[GV3_RS_MAX_INC];
    Gv3RsRel rel[GV3_RS_MAX_REL];
    Gv3RsCall call[GV3_RS_MAX_CALL];
    Gv3RsUse use[GV3_RS_MAX_USE];
} Gv3RsFacts;

int gv3_repo_sem_clear(Gv3RsFacts *out);
int gv3_repo_sem_scan_tree(const char *root, Gv3RsFacts *out);
int gv3_repo_sem_scan_list(const char *root, const char *const *paths, u32 n, Gv3RsFacts *out);
int gv3_repo_sem_scan_file(const char *path, Gv3RsFacts *out);
int gv3_repo_sem_find_fn(const Gv3RsFacts *f, const char *name, u32 *idx);
int gv3_repo_sem_find_rel(const Gv3RsFacts *f, const char *name, u32 kind, u32 *idx);
int gv3_repo_sem_format(const Gv3RsFacts *f, char *out, u32 cap);
int gv3_repo_sem_persist(const wchar_t *root, const char *formatted);
int gv3_repo_sem_load(const wchar_t *root, char *out, u32 cap);
/* Ground a unique name in persisted facts. A header DECL plus matching source
   DEF is one function; prefer the DEF record. Two distinct DEF files conflict.
   Unique TYPE, RELFN, or RELCALL facts are returned when no function matches. */
int gv3_repo_sem_query(const char *facts, const char *name, char *answer, u32 cap);
int gv3_repo_sem_complete(const char *facts, const char *prefix, char *out, u32 cap);
const char *gv3_repo_sem_status(int rc);

#endif
