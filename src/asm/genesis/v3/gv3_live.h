/* Genesis Live: modality-independent conversational interface onto the same
   Genesis intelligence. Kernel32 only, no CRT. Voice is not a second engine.

   Typed text and bounded local speech share one turn machine, one persisted
   context, and one reply path. Speech input is template matching over
   gv3_wav_measure feat[8], not general ASR. Speech output is gv3_wav_speak
   formant synthesis of the current reply text, not a canned clip and not
   ChatGPT Voice.

   Fail closed:
     Null, empty, oversize, or unsupported audio -> INVALID / CAPACITY / UNSUPPORTED
     Unknown speech with no close template -> REJECT
     Interrupted in-flight speech is discarded and cannot be taken
*/
#ifndef GV3_LIVE_H
#define GV3_LIVE_H
#include "gv3.h"

typedef short i16;

enum {
    GV3_LIVE_OK = 1,
    GV3_LIVE_IDLE = 0,
    GV3_LIVE_INVALID = -1,
    GV3_LIVE_CAPACITY = -2,
    GV3_LIVE_INTERRUPT = -3,
    GV3_LIVE_UNSUPPORTED = -4,
    GV3_LIVE_OOM = -5,
    GV3_LIVE_REJECT = -9
};

enum {
    GV3_LIVE_MOD_NONE = 0,
    GV3_LIVE_MOD_TYPED = 1,
    GV3_LIVE_MOD_SPOKEN = 2
};

enum {
    GV3_LIVE_ST_IDLE = 0,
    GV3_LIVE_ST_LISTEN = 1,
    GV3_LIVE_ST_UTTER = 2,
    GV3_LIVE_ST_THINK = 3,
    GV3_LIVE_ST_SPEAK = 4,
    GV3_LIVE_ST_INTERRUPTED = 5
};

enum {
    GV3_LIVE_REPLY_WRITTEN = 1,
    GV3_LIVE_REPLY_SPOKEN = 2,
    GV3_LIVE_REPLY_BOTH = 3
};

enum {
    GV3_LIVE_RATE = 8000,
    GV3_LIVE_TEXT = 512,
    GV3_LIVE_TURNS = 32,
    GV3_LIVE_TEMPLATES = 32,
    GV3_LIVE_WAV_CAP = 1u << 18,
    GV3_LIVE_PCM_MAX = 80000,
    GV3_LIVE_HANGOVER = 2400,
    GV3_LIVE_VAD_RMS = 400,
    GV3_LIVE_VAD_PEAK = 1200,
    GV3_LIVE_ASR_MAX_DIST = 250000
};

typedef int (*Gv3LiveMindFn)(void *ctx, const wchar_t *root, const char *request, char *reply, u32 cap);
typedef void (*Gv3LiveAsrHook)(void *ctx, const char *partial, int final_flag);

typedef struct {
    u32 gen;
    u32 interrupted;
    u32 wav_n;
    char text[GV3_LIVE_TEXT];
    u8 wav[GV3_LIVE_WAV_CAP];
} Gv3LiveSpeech;

typedef struct {
    u32 slot;
    u32 state;
    u32 last_mod;
    u32 nturns;
    u32 speech_gen;
    u32 in_flight;
    u32 synth_pos;
    u32 synth_n;
    u32 voiced;
    u32 silence;
    u32 pcm_n;
    u32 persist_ok;
    char persist_path[260];
    char last_user[GV3_LIVE_TEXT];
    char last_reply[GV3_LIVE_TEXT];
    char user[GV3_LIVE_TURNS][GV3_LIVE_TEXT];
    char reply[GV3_LIVE_TURNS][GV3_LIVE_TEXT];
    u32 user_mod[GV3_LIVE_TURNS];
    Gv3LiveMindFn mind;
    void *mind_ctx;
    Gv3LiveAsrHook asr_hook;
    void *asr_ctx;
    wchar_t mind_root[260];
    i16 *pcm;
    u8 synth_wav[GV3_LIVE_WAV_CAP];
} Gv3Live;

int gv3_live_init(Gv3Live *s, u32 slot, const char *persist_path);
void gv3_live_shutdown(Gv3Live *s);
int gv3_live_bind_mind(Gv3Live *s, Gv3LiveMindFn fn, void *ctx, const wchar_t *root);
int gv3_live_set_asr_hook(Gv3Live *s, Gv3LiveAsrHook hook, void *ctx);

int gv3_live_listen(Gv3Live *s);
int gv3_live_typed(Gv3Live *s, const char *text, u32 reply_mode);
int gv3_live_feed_pcm(Gv3Live *s, const i16 *pcm, u32 n, u32 rate);
int gv3_live_end_utterance(Gv3Live *s, u32 reply_mode);

int gv3_live_interrupt_typed(Gv3Live *s, const char *text, u32 reply_mode);
int gv3_live_interrupt_speech(Gv3Live *s);
int gv3_live_speech_take(Gv3Live *s, Gv3LiveSpeech *out);
int gv3_live_speech_advance(Gv3Live *s, u32 samples);
int gv3_live_speech_busy(const Gv3Live *s);
int gv3_live_speech_invalidate(Gv3Live *s);

u32 gv3_live_state(const Gv3Live *s);
u32 gv3_live_turns(const Gv3Live *s);
u32 gv3_live_last_mod(const Gv3Live *s);
int gv3_live_last_user(const Gv3Live *s, char *out, u32 cap);
int gv3_live_last_reply(const Gv3Live *s, char *out, u32 cap);
int gv3_live_turn_user(const Gv3Live *s, u32 i, char *out, u32 cap, u32 *mod);
int gv3_live_turn_reply(const Gv3Live *s, u32 i, char *out, u32 cap);
int gv3_live_persist(Gv3Live *s);
int gv3_live_restore(Gv3Live *s);

int gv3_live_asr_clear(void);
int gv3_live_asr_teach(const char *word, const u8 *wav, u32 n);
int gv3_live_asr_teach_word(const char *word);
u32 gv3_live_asr_templates(void);
int gv3_live_asr_recognize(const u8 *wav, u32 n, char *out, u32 cap, u32 *distance);
int gv3_live_pcm_to_wav(const i16 *pcm, u32 n, u8 *wav, u32 cap, u32 *out_n);

int gv3_live_vad_frame(const i16 *pcm, u32 n, u32 *rms, u32 *peak, int *voiced);
int gv3_live_synth_from_text(const char *text, u8 *wav, u32 cap, u32 *n);
int gv3_live_synth_measure(const u8 *wav, u32 n, u32 feat[8]);

#endif
