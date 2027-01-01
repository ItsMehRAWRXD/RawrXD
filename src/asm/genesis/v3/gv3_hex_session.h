/* Isolated Hex Mag specialist sessions. Kernel32 only, no CRT.
   Each session owns its own marker, source, result and timing.
   Concurrent batches launch one Kernel32 thread per session and call
   gv3_hex_prog inside that session's slot. Parent sessions may delegate
   a child session. This is not Mind/CLI wiring and does not claim HexMag
   MASM reentrancy. */
#ifndef GV3_HEX_SESSION_H
#define GV3_HEX_SESSION_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "gv3_hex_prog.h"

enum {
    GV3_HS_OK = 0,
    GV3_HS_ARGS = 1,
    GV3_HS_NOT_INIT = 2,
    GV3_HS_CAPACITY = 3,
    GV3_HS_BUSY = 4,
    GV3_HS_NOT_FOUND = 5,
    GV3_HS_DEPTH = 6,
    GV3_HS_CHILD = 7,
    GV3_HS_PROG = 8
};

enum {
    GV3_HS_MAX = 8,
    GV3_HS_MARK = 16,
    GV3_HS_DEPTH_MAX = 4
};

typedef struct {
    u32 id;
    u32 live;
    u32 busy;
    u32 parent_id;
    u32 child_id;
    u32 depth;
    u32 tid;
    u32 hp_status;
    u32 accepted;
    u32 canary;
    u64 start_us;
    u64 end_us;
    char marker[GV3_HS_MARK];
    char src[GV3_HP_SRC];
    GvHexProgResult result;
} GvHexSessionView;

typedef struct {
    u32 n;
    u32 concurrent;
    u32 accepted;
    u32 overlap_pairs;
    u32 distinct_tids;
    u64 wall_us;
    u32 id[GV3_HS_MAX];
    u32 tid[GV3_HS_MAX];
    u32 status[GV3_HS_MAX];
    u64 start_us[GV3_HS_MAX];
    u64 end_us[GV3_HS_MAX];
} GvHexBatch;

int gv3_hex_session_init(void);
void gv3_hex_session_shutdown(void);
int gv3_hex_session_ready(void);

int gv3_hex_session_open(const char *marker, u32 *id_out);
int gv3_hex_session_close(u32 id);
int gv3_hex_session_set_marker(u32 id, const char *marker);
int gv3_hex_session_view(u32 id, GvHexSessionView *out);

/* Run gv3_hex_prog inside this session's isolated buffers. */
int gv3_hex_session_run(u32 id, const char *spec);

/* Serial (concurrent=0) or concurrent (concurrent=1) batch of live sessions. */
int gv3_hex_session_batch(u32 n, const u32 *ids, const char *const *specs,
                          u32 concurrent, GvHexBatch *out);

/* Parent specialist delegates a child session on a separate thread.
   start launches the child; join waits and records the child id on the parent. */
int gv3_hex_session_delegate_start(u32 parent_id, const char *child_marker,
                                   const char *child_spec, u32 *child_id_out);
int gv3_hex_session_delegate_join(u32 parent_id, u32 child_id);

u64 gv3_hex_session_now_us(void);
u32 gv3_hex_session_overlap(u64 a0, u64 a1, u64 b0, u64 b1);

#endif
