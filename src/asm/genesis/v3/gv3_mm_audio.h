/* Bounded multimodal PCM waveform representation and event recovery.
   Kernel32 only, no CRT. Integer sample math only.

   Represents a bounded 16-bit mono waveform, synthesizes a quiet prefix
   followed by a burst, and recovers onset index and peak amplitude.

   This is not a speech recognizer, not a general audio reasoner, and not a
   music model. Parent wiring is not part of this package.

   Fail closed:
     Null, empty, or oversize buffers -> GV3_MM_AUD_INVALID / CAPACITY
     Unsupported rate, bits, or channels -> GV3_MM_AUD_UNSUPPORTED
     No onset above threshold -> GV3_MM_AUD_REJECT
*/
#ifndef GV3_MM_AUDIO_H
#define GV3_MM_AUDIO_H
#include "gv3.h"

typedef short i16;

enum {
    GV3_MM_AUD_OK = 1,
    GV3_MM_AUD_UNKNOWN = 0,
    GV3_MM_AUD_INVALID = -1,
    GV3_MM_AUD_CAPACITY = -2,
    GV3_MM_AUD_UNSUPPORTED = -4,
    GV3_MM_AUD_OOM = -5,
    GV3_MM_AUD_REJECT = -9
};

enum {
    GV3_MM_AUD_MAX_SAMPLES = 16000,
    GV3_MM_AUD_RATE = 8000,
    GV3_MM_AUD_BITS = 16,
    GV3_MM_AUD_CHANNELS = 1,
    GV3_MM_AUD_MAX_FILE = 65536
};

typedef struct {
    u32 rate;
    u32 channels;
    u32 bits;
    u32 n;
    i16 *pcm;
    u32 owned;
} Gv3MmWave;

typedef struct {
    u32 onset;
    u32 peak_index;
    u32 peak_abs;
    u32 threshold;
    u32 found_onset;
    u32 found_peak;
} Gv3MmAudEvent;

int gv3_mm_aud_clear(Gv3MmWave *w);
int gv3_mm_aud_create(Gv3MmWave *w, u32 n, u32 rate);
void gv3_mm_aud_destroy(Gv3MmWave *w);
int gv3_mm_aud_set(Gv3MmWave *w, u32 i, i16 sample);
int gv3_mm_aud_get(const Gv3MmWave *w, u32 i, i16 *sample);

/* Bounded synthesis: silence, then a square burst of given amplitude. */
int gv3_mm_aud_synth_burst(Gv3MmWave *w, u32 n, u32 onset, u32 duration, i16 amp);

int gv3_mm_aud_recover_event(const Gv3MmWave *w, u32 threshold, Gv3MmAudEvent *out);
int gv3_mm_aud_save_wav_file(const Gv3MmWave *w, const char *path);
int gv3_mm_aud_save_raw_file(const Gv3MmWave *w, const char *path);

#endif
