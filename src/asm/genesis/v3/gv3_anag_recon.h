/* Anagenesis reconstruction of retained intelligence for a query.
   Kernel32 only, no CRT. Isolated from Mind, CLI, and gv3_engine.

   Reconstructs only the retained facts required by a held-out query from a
   digest-sealed compressed/retained store, then independently checks those
   reconstructed facts against the original retained set.

   Store format:
     ANAG1
     SHA256=<64 lowercase hex of the retained body>
     <retained body: fact/rule/procedure/concept lines, optional GD1 records>

   Fail closed on missing store, corrupt digest, oversize reconstruction,
   malformed records, and queries that cannot be grounded in the retained set.

   This is not general lossless reconstruction of arbitrary knowledge.
   Parent Mind / CLI / IDE wiring is not part of this package.
*/
#ifndef GV3_ANAG_RECON_H
#define GV3_ANAG_RECON_H
#include "gv3.h"

#define AR_STORE_MAX 65536u
#define AR_BODY_MAX 65000u
#define AR_OUT_MAX 8192u
#define AR_QUERY_MAX 256u
#define AR_LINE_MAX 512u
#define AR_TOK_MAX 32u
#define AR_TOK_LEN 48u

enum {
    AR_OK = 1,
    AR_UNKNOWN = 0,
    AR_INVALID = -1,
    AR_MISSING = -2,
    AR_CORRUPT = -3,
    AR_OVERSIZE = -4,
    AR_UNGROUNDED = -5,
    AR_MISMATCH = -6
};

void gv3_anag_clear(void);
int gv3_anag_seal(const char *body, u32 n, char *out, u32 cap, u32 *outn);
int gv3_anag_bind_mem(const char *store, u32 n);
int gv3_anag_bind_file(const wchar_t *path);
int gv3_anag_bound(void);
u32 gv3_anag_store_bytes(void);
int gv3_anag_recon(const char *query, char *out, u32 cap, u32 *n);
int gv3_anag_verify(const char *query, const char *recon);
int gv3_anag_ask(const char *query, char *out, u32 cap, u32 *n);
const char *gv3_anag_error(int code);
#endif
