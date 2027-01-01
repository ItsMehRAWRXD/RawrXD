/* Mind-callable Genesis V3 media measurement adapter. Kernel32 only, no CRT.
   Reads a workspace file, interprets it with existing decode/stats APIs, and
   fills Gv3MediaSem. Measurements only: no class labels, no color names, no
   speech-word identity, no simulated vision or speech understanding.

   Speech matching remains on gv3_wav_measure feat[8]:
     feat[0] duration_ms, feat[1] mean_abs, feat[2] zero crossings, feat[3] peak,
     feat[4..7] four equal-time band abs-sums.
   Do not replace that path with Gv3MediaSem: band sums are not stored there.

   Fail-closed: any missing file, path escape, unknown kind, truncated
   JPEG/PNG/BMP/PPM/WAV/PCM, or incomplete measurement returns 0 and zeros sem.
*/
#ifndef GV3_MEDIA_ASK_H
#define GV3_MEDIA_ASK_H
#include "gv3_media_sem.h"

enum { GV3_MEDIA_ASK_MAX = 16u << 20 };

int gv3_media_ask_clear(Gv3MediaSem *sem);
int gv3_media_ask_mem(const u8 *in, u32 n, Gv3MediaSem *sem);
int gv3_media_ask_pcm_mem(const u8 *pcm, u32 n, u32 rate, u32 channels, u32 bits, Gv3MediaSem *sem);
int gv3_media_ask(const char *workspace, const char *path, Gv3MediaSem *sem);
int gv3_media_ask_pcm(const char *workspace, const char *path, u32 rate, u32 channels, u32 bits, Gv3MediaSem *sem);
int gv3_media_ask_format(const Gv3MediaSem *sem, char *out, u32 cap, u32 *n);

#endif
