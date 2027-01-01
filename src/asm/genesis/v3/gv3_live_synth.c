/* Synthesis control for Genesis Live. Kernel32 only, no CRT.
   Every clip is generated from the current reply text through gv3_wav_speak.
   No prerecorded response templates. */
#include "gv3_live.h"

int gv3_live_synth_from_text(const char *text, u8 *wav, u32 cap, u32 *n)
{
    if (!text || !text[0] || !wav || !n || cap < 44)
        return GV3_LIVE_INVALID;
    *n = 0;
    if (!gv3_wav_speak(text, wav, cap, n) || !*n)
        return GV3_LIVE_CAPACITY;
    return GV3_LIVE_OK;
}

int gv3_live_synth_measure(const u8 *wav, u32 n, u32 feat[8])
{
    if (!wav || !n || !feat)
        return GV3_LIVE_INVALID;
    if (!gv3_wav_measure(wav, n, feat))
        return GV3_LIVE_REJECT;
    return GV3_LIVE_OK;
}
