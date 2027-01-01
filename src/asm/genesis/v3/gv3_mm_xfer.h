/* Bounded cross-modal semantic transfer: image features <-> textual record.
   Kernel32 only, no CRT.

   Recovers one semantic label from extracted image features, writes that
   label into a textual record, parses the record back, and back-checks that
   the recovered label matches.

   This is not a general multimodal model and does not claim photorealism.
   Parent wiring is not part of this package.

   Fail closed:
     Null or incomplete features -> GV3_MM_XF_INVALID
     Unrecognized or truncated record -> GV3_MM_XF_INVALID
     Label mismatch on back-check -> GV3_MM_XF_REJECT
*/
#ifndef GV3_MM_XFER_H
#define GV3_MM_XFER_H
#include "gv3_mm_image.h"

enum {
    GV3_MM_XF_OK = 1,
    GV3_MM_XF_UNKNOWN = 0,
    GV3_MM_XF_INVALID = -1,
    GV3_MM_XF_CAPACITY = -2,
    GV3_MM_XF_UNSUPPORTED = -4,
    GV3_MM_XF_REJECT = -9
};

enum {
    GV3_MM_XF_LABEL = 48,
    GV3_MM_XF_TEXT = 192
};

typedef struct {
    char label[GV3_MM_XF_LABEL];
    u32 w;
    u32 h;
    u32 n_red;
    u32 n_blue;
    i64 red_cx;
    i64 blue_cx;
    u32 valid;
} Gv3MmXferRec;

int gv3_mm_xf_clear(Gv3MmXferRec *rec);
int gv3_mm_xf_from_image(const Gv3MmImgFeat *feat, Gv3MmXferRec *rec);
int gv3_mm_xf_to_text(const Gv3MmXferRec *rec, char *out, u32 cap, u32 *n_out);
int gv3_mm_xf_from_text(const char *text, Gv3MmXferRec *rec);
int gv3_mm_xf_backcheck(const Gv3MmXferRec *a, const Gv3MmXferRec *b);
int gv3_mm_xf_save_text_file(const char *text, const char *path);

#endif
