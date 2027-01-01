/* BigDaddyG2 drive inventory. Kernel32 only, no CRT.
   Enumerates authorized local fixed drives, classifies files by type, and
   records incremental discovery with a resume checkpoint.

   Reuses Genesis SHA-256 (gv3_sha.c) and the existing RAMF store (gv3_ramf.c)
   for the inventory summary. The append-only catalog lives beside that store
   because a full drive listing can exceed RAMF capacity. Fabric remains the
   model-shard runtime and is not replaced here.

   Source trees are opened read-only. Inventory files are written only under
   the caller-supplied store directory. Secrets, credential stores, and
   held-out frontier_parity dataset answers are excluded from the catalog.

   Isolated inventory is not Mind wiring, not CMake wiring, and not a
   certification result.
*/
#ifndef GV3_BD_INVENTORY_H
#define GV3_BD_INVENTORY_H
#include "gv3.h"

enum {
    GV3_BD_OK = 0,
    GV3_BD_ARGS = 1,
    GV3_BD_IO = 2,
    GV3_BD_CAPACITY = 7,
    GV3_BD_DENIED = 8,
    GV3_BD_INTERRUPTED = 11
};

enum {
    GV3_BD_KIND_UNKNOWN = 0,
    GV3_BD_KIND_SOURCE_C = 1,
    GV3_BD_KIND_SOURCE_H = 2,
    GV3_BD_KIND_SOURCE_CPP = 3,
    GV3_BD_KIND_SOURCE_ASM = 4,
    GV3_BD_KIND_SOURCE_PY = 5,
    GV3_BD_KIND_SOURCE_PS = 6,
    GV3_BD_KIND_SOURCE_JS = 7,
    GV3_BD_KIND_SOURCE_TS = 8,
    GV3_BD_KIND_SOURCE_RUST = 9,
    GV3_BD_KIND_SOURCE_CS = 10,
    GV3_BD_KIND_SOURCE_JAVA = 11,
    GV3_BD_KIND_SOURCE_GO = 12,
    GV3_BD_KIND_TEXT = 13,
    GV3_BD_KIND_MARKDOWN = 14,
    GV3_BD_KIND_JSON = 15,
    GV3_BD_KIND_XML = 16,
    GV3_BD_KIND_YAML = 17,
    GV3_BD_KIND_CMAKE = 18,
    GV3_BD_KIND_IMAGE = 19,
    GV3_BD_KIND_AUDIO = 20,
    GV3_BD_KIND_VIDEO = 21,
    GV3_BD_KIND_GGUF = 22,
    GV3_BD_KIND_ONNX = 23,
    GV3_BD_KIND_SAFETENSORS = 24,
    GV3_BD_KIND_ARCHIVE = 25,
    GV3_BD_KIND_PE = 26,
    GV3_BD_KIND_OBJECT = 27,
    GV3_BD_KIND_BINARY = 28,
    GV3_BD_KIND_EXCLUDED = 29,
    GV3_BD_KIND_COUNT = 30
};

enum {
    GV3_BD_STATE_IDLE = 0,
    GV3_BD_STATE_RUN = 1,
    GV3_BD_STATE_INTERRUPTED = 2,
    GV3_BD_STATE_DONE = 3
};

enum {
    GV3_BD_PATH = 1024,
    GV3_BD_DEPTH = 48,
    GV3_BD_DRIVE_MAX = 26,
    GV3_BD_SEEN = 131072,
    GV3_BD_KIND_NAME = 24
};

typedef struct {
    wchar_t root[8];
    u32 type;
    u32 authorized;
    u64 total_bytes;
    u64 free_bytes;
    char fs_name[16];
    char label[64];
} Gv3BdDrive;

typedef struct {
    u32 magic;
    u32 state;
    u32 files;
    u32 dirs;
    u32 skip_denied;
    u32 skip_reparse;
    u32 skip_io;
    u32 skip_depth;
    u32 skip_seen;
    u64 bytes;
    u32 kinds[GV3_BD_KIND_COUNT];
    char root[GV3_BD_PATH];
    char catalog_sha[65];
} Gv3BdCheckpoint;

typedef struct {
    HANDLE find[GV3_BD_DEPTH];
    WIN32_FIND_DATAW fd[GV3_BD_DEPTH];
    u32 path_len[GV3_BD_DEPTH];
    int depth;
    int walking;
    u32 budget;
    u32 produced;
    wchar_t root[GV3_BD_PATH];
    wchar_t store[GV3_BD_PATH];
    wchar_t path[GV3_BD_PATH];
    wchar_t catalog_path[GV3_BD_PATH];
    wchar_t checkpoint_path[GV3_BD_PATH];
    wchar_t ramf_path[GV3_BD_PATH];
    HANDLE catalog;
    u64 *seen;
    u32 seen_n;
    Gv3BdCheckpoint ckpt;
} Gv3BdInv;

const char *gv3_bd_kind_name(u32 kind);
u32 gv3_bd_classify_name(const wchar_t *name);
u32 gv3_bd_classify_file(const wchar_t *path);
int gv3_bd_path_denied(const wchar_t *path);
int gv3_bd_enum_drives(Gv3BdDrive *out, u32 cap, u32 *n);
int gv3_bd_drive_authorized(const Gv3BdDrive *d);

int gv3_bd_inventory_open(Gv3BdInv *inv, const wchar_t *root, const wchar_t *store, int resume);
int gv3_bd_inventory_pump(Gv3BdInv *inv, u32 file_budget);
int gv3_bd_inventory_run(Gv3BdInv *inv);
int gv3_bd_inventory_close(Gv3BdInv *inv);
int gv3_bd_checkpoint_load(const wchar_t *store, Gv3BdCheckpoint *out);
int gv3_bd_ramf_read_summary(const wchar_t *store, char *out, u32 cap, u32 *n);

#endif
