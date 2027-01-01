/* Shared Genesis V3 media measurement record and APIs. Kernel32 only, no CRT.
   Parent Mind wiring includes this header. gv3.h is intentionally unchanged.

   kind: 1=PNG 2=JPEG 3=BMP 4=PPM 5=WAV 6=PCM 7=decoded RGB payload
   Images fill width/height/mean/luma/unique/edges/objects.
   Audio fills rate/channels/bits/samples/duration_ms/rms/peak/zc/mean_abs.
   sha256 hashes the interpreted source bytes (container, RGB, or PCM).
   measured=1 only after a complete decode and measurement.

   gv3_wav_measure feat[8] layout is frozen for speech matching:
     feat[0] = duration_ms
     feat[1] = mean_abs of first-channel 16-bit samples
     feat[2] = zero-crossing count
     feat[3] = peak absolute amplitude
     feat[4..7] = sum of absolute amplitudes in four equal time bands
   Do not replace feat[8] with Gv3MediaSem: band sums are not stored there.
*/
#ifndef GV3_MEDIA_SEM_H
#define GV3_MEDIA_SEM_H
#include "gv3.h"

typedef struct {
    u32 kind, width, height, rate, channels, bits, samples, duration_ms;
    u32 mean_r, mean_g, mean_b, min_luma, max_luma, mean_luma;
    u32 unique, edges, objects, rms, peak, zc, mean_abs, measured;
    u8 sha256[32];
} Gv3MediaSem;

enum {
    GV3_MK_NONE = 0, GV3_MK_PNG = 1, GV3_MK_JPEG = 2, GV3_MK_BMP = 3,
    GV3_MK_PPM = 4, GV3_MK_WAV = 5, GV3_MK_PCM = 6, GV3_MK_RGB = 7
};

int gv3_png_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h);
int gv3_jpeg_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h);
int gv3_bmp_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h);
int gv3_ppm_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h);
int gv3_image_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h);
int gv3_png_encode(const u8 *rgb, u32 w, u32 h, u8 *out, u32 cap, u32 *n);
int gv3_wav_measure(const u8 *in, u32 n, u32 feat[8]);
int gv3_wav_speak(const char *text, u8 *out, u32 cap, u32 *n);
int gv3_media_kind(const u8 *in, u32 n);
int gv3_image_stats(const u8 *rgb, u32 w, u32 h, Gv3MediaSem *sem);
int gv3_wav_stats(const u8 *in, u32 n, Gv3MediaSem *sem);
int gv3_pcm_measure(const u8 *pcm, u32 nbytes, u32 rate, u32 channels, u32 bits,
                    u32 *duration_ms, u32 *rms, u32 *peak, u32 *samples, u32 *zc, u32 *mean_abs);
int gv3_pcm_stats(const u8 *pcm, u32 nbytes, u32 rate, u32 channels, u32 bits, Gv3MediaSem *sem);
int gv3_image_interpret_rgb(const u8 *rgb, u32 w, u32 h, Gv3MediaSem *sem);
int gv3_media_interpret(const u8 *in, u32 n, Gv3MediaSem *sem);
int gv3_vision_objects_rgb(const u8 *rgb, u32 w, u32 h, u32 *objects);
int gv3_vision_features_rgb(const u8 *rgb, u32 w, u32 h, u32 *objects, u32 *edges, u32 *unique);
int gv3_vision_interpret(const u8 *in, u32 n, void *sem_out, u32 sem_bytes);

#endif
