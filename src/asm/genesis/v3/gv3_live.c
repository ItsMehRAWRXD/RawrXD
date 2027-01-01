/* Genesis Live turn machine: mixed typed/spoken turns, interruption,
   persisted context, spoken or written replies. Kernel32 only, no CRT.
   Reply generation calls the bound Genesis mind when present. Without a
   bound mind the isolated adapter still emits a reply constructed from
   the current user text and persisted turns, never a canned clip. */
#include "gv3_live.h"
#include "gv3_session_state.h"

static void live_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1 < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static void live_cat(char *d, u32 cap, const char *s)
{
    u32 n;
    if (!d || !cap || !s)
        return;
    n = gv_len(d);
    live_copy(d + n, cap - n, s);
}

static void live_u32(char *d, u32 cap, u32 v)
{
    char t[12];
    u32 i = 11;
    if (!d || !cap)
        return;
    t[11] = 0;
    do {
        t[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v && i);
    live_copy(d, cap, t + i);
}

static int live_ieq(const char *a, const char *b)
{
    return gv_ieq(a, b);
}

static int live_trim_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0, j = 0;
    if (!d || !cap || !s)
        return 0;
    while (s[i] && gv_isspace((int)(unsigned char)s[i]))
        i++;
    while (s[i] && j + 1 < cap) {
        d[j++] = s[i++];
    }
    while (j && gv_isspace((int)(unsigned char)d[j - 1]))
        j--;
    d[j] = 0;
    return j != 0;
}

static void live_zero_turns(Gv3Live *s)
{
    u32 i;
    s->nturns = 0;
    s->last_mod = GV3_LIVE_MOD_NONE;
    s->last_user[0] = 0;
    s->last_reply[0] = 0;
    for (i = 0; i < GV3_LIVE_TURNS; i++) {
        s->user[i][0] = 0;
        s->reply[i][0] = 0;
        s->user_mod[i] = GV3_LIVE_MOD_NONE;
    }
}

static int live_append_turn(Gv3Live *s, const char *user, const char *reply, u32 mod)
{
    if (s->nturns >= GV3_LIVE_TURNS)
        return GV3_LIVE_CAPACITY;
    live_copy(s->user[s->nturns], GV3_LIVE_TEXT, user);
    live_copy(s->reply[s->nturns], GV3_LIVE_TEXT, reply);
    s->user_mod[s->nturns] = mod;
    s->nturns++;
    live_copy(s->last_user, GV3_LIVE_TEXT, user);
    live_copy(s->last_reply, GV3_LIVE_TEXT, reply);
    s->last_mod = mod;
    return GV3_LIVE_OK;
}

static int live_compose(Gv3Live *s, const char *user, u32 mod, char *reply, u32 cap)
{
    char req[GV3_LIVE_TEXT];
    char num[16];
    const char *modn = mod == GV3_LIVE_MOD_SPOKEN ? "spoken" : "typed";
    if (!user || !user[0] || !reply || cap < 8)
        return GV3_LIVE_INVALID;
    reply[0] = 0;
    if (s->mind) {
        live_copy(req, sizeof req, user);
        s->mind(s->mind_ctx, s->mind_root[0] ? s->mind_root : 0, req, reply, cap);
        if (!reply[0])
            return GV3_LIVE_REJECT;
        return GV3_LIVE_OK;
    }
    if (live_ieq(user, "recall")) {
        u32 i = s->nturns;
        while (i) {
            i--;
            if (s->user[i][0] && !live_ieq(s->user[i], "recall")) {
                live_copy(reply, cap, s->user[i]);
                return GV3_LIVE_OK;
            }
        }
        live_copy(reply, cap, "none");
        return GV3_LIVE_OK;
    }
    live_copy(reply, cap, "live-reply user=");
    live_cat(reply, cap, user);
    live_cat(reply, cap, " prior=");
    live_cat(reply, cap, s->last_user[0] ? s->last_user : "none");
    live_cat(reply, cap, " turns=");
    live_u32(num, sizeof num, s->nturns);
    live_cat(reply, cap, num);
    live_cat(reply, cap, " modality=");
    live_cat(reply, cap, modn);
    return GV3_LIVE_OK;
}

static int live_begin_speech(Gv3Live *s, const char *text)
{
    u32 n = 0;
    int rc;
    rc = gv3_live_synth_from_text(text, s->synth_wav, GV3_LIVE_WAV_CAP, &n);
    if (rc != GV3_LIVE_OK)
        return rc;
    s->speech_gen++;
    if (!s->speech_gen)
        s->speech_gen = 1;
    s->in_flight = 1;
    s->synth_n = n;
    s->synth_pos = 44;
    s->state = GV3_LIVE_ST_SPEAK;
    gv3_ss_clear_cancel(s->slot);
    return GV3_LIVE_OK;
}

int gv3_live_speech_invalidate(Gv3Live *s)
{
    if (!s)
        return GV3_LIVE_INVALID;
    if (s->in_flight) {
        s->in_flight = 0;
        s->synth_n = 0;
        s->synth_pos = 0;
        gv3_ss_cancel_slot(s->slot);
        gv3_ss_bump_evidence(s->slot);
    }
    if (s->state == GV3_LIVE_ST_SPEAK || s->state == GV3_LIVE_ST_THINK)
        s->state = GV3_LIVE_ST_INTERRUPTED;
    return GV3_LIVE_OK;
}

static int live_commit(Gv3Live *s, const char *user, u32 mod, u32 reply_mode)
{
    char reply[GV3_LIVE_TEXT];
    int rc;
    if (!reply_mode)
        reply_mode = GV3_LIVE_REPLY_WRITTEN;
    s->state = GV3_LIVE_ST_THINK;
    rc = live_compose(s, user, mod, reply, sizeof reply);
    if (rc != GV3_LIVE_OK) {
        s->state = GV3_LIVE_ST_IDLE;
        return rc;
    }
    rc = live_append_turn(s, user, reply, mod);
    if (rc != GV3_LIVE_OK) {
        s->state = GV3_LIVE_ST_IDLE;
        return rc;
    }
    if (s->persist_path[0])
        gv3_live_persist(s);
    if (reply_mode & GV3_LIVE_REPLY_SPOKEN)
        return live_begin_speech(s, reply);
    s->state = GV3_LIVE_ST_IDLE;
    return GV3_LIVE_OK;
}

int gv3_live_init(Gv3Live *s, u32 slot, const char *persist_path)
{
    if (!s || slot >= GV3_SS_MAX)
        return GV3_LIVE_INVALID;
    gv_zero(s, sizeof *s);
    if (!gv3_ss_init())
        return GV3_LIVE_OOM;
    s->slot = slot;
    s->state = GV3_LIVE_ST_IDLE;
    gv3_ss_set_cur(slot);
    gv3_ss_bind_name(slot, "genesis-live");
    s->pcm = (i16 *)gv_alloc((u64)GV3_LIVE_PCM_MAX * 2u);
    if (!s->pcm)
        return GV3_LIVE_OOM;
    gv_zero(s->pcm, (u64)GV3_LIVE_PCM_MAX * 2u);
    if (persist_path && persist_path[0]) {
        live_copy(s->persist_path, sizeof s->persist_path, persist_path);
        gv3_live_restore(s);
    }
    return GV3_LIVE_OK;
}

void gv3_live_shutdown(Gv3Live *s)
{
    if (!s)
        return;
    gv3_live_speech_invalidate(s);
    if (s->pcm) {
        gv_free(s->pcm);
        s->pcm = 0;
    }
    s->state = GV3_LIVE_ST_IDLE;
}

int gv3_live_bind_mind(Gv3Live *s, Gv3LiveMindFn fn, void *ctx, const wchar_t *root)
{
    u32 i = 0;
    if (!s)
        return GV3_LIVE_INVALID;
    s->mind = fn;
    s->mind_ctx = ctx;
    s->mind_root[0] = 0;
    if (root) {
        while (root[i] && i + 1 < 260) {
            s->mind_root[i] = root[i];
            i++;
        }
        s->mind_root[i] = 0;
    }
    return GV3_LIVE_OK;
}

int gv3_live_set_asr_hook(Gv3Live *s, Gv3LiveAsrHook hook, void *ctx)
{
    if (!s)
        return GV3_LIVE_INVALID;
    s->asr_hook = hook;
    s->asr_ctx = ctx;
    return GV3_LIVE_OK;
}

int gv3_live_listen(Gv3Live *s)
{
    if (!s)
        return GV3_LIVE_INVALID;
    if (s->in_flight)
        gv3_live_speech_invalidate(s);
    s->pcm_n = 0;
    s->voiced = 0;
    s->silence = 0;
    s->state = GV3_LIVE_ST_LISTEN;
    return GV3_LIVE_OK;
}

int gv3_live_typed(Gv3Live *s, const char *text, u32 reply_mode)
{
    char user[GV3_LIVE_TEXT];
    if (!s || !text)
        return GV3_LIVE_INVALID;
    if (s->in_flight || s->state == GV3_LIVE_ST_SPEAK)
        gv3_live_speech_invalidate(s);
    if (!live_trim_copy(user, sizeof user, text))
        return GV3_LIVE_INVALID;
    s->pcm_n = 0;
    s->voiced = 0;
    s->silence = 0;
    return live_commit(s, user, GV3_LIVE_MOD_TYPED, reply_mode);
}

int gv3_live_interrupt_typed(Gv3Live *s, const char *text, u32 reply_mode)
{
    if (!s)
        return GV3_LIVE_INVALID;
    gv3_live_speech_invalidate(s);
    return gv3_live_typed(s, text, reply_mode);
}

int gv3_live_interrupt_speech(Gv3Live *s)
{
    if (!s)
        return GV3_LIVE_INVALID;
    gv3_live_speech_invalidate(s);
    s->pcm_n = 0;
    s->voiced = 0;
    s->silence = 0;
    s->state = GV3_LIVE_ST_LISTEN;
    return GV3_LIVE_OK;
}

int gv3_live_feed_pcm(Gv3Live *s, const i16 *pcm, u32 n, u32 rate)
{
    u32 i, rms = 0, peak = 0;
    int voiced = 0, rc;
    if (!s || !pcm || !n)
        return GV3_LIVE_INVALID;
    if (rate != GV3_LIVE_RATE)
        return GV3_LIVE_UNSUPPORTED;
    if (!s->pcm)
        return GV3_LIVE_OOM;
    rc = gv3_live_vad_frame(pcm, n, &rms, &peak, &voiced);
    if (rc != GV3_LIVE_OK)
        return rc;
    if (s->in_flight || s->state == GV3_LIVE_ST_SPEAK) {
        if (voiced)
            return gv3_live_interrupt_speech(s);
        return GV3_LIVE_OK;
    }
    if (s->state != GV3_LIVE_ST_LISTEN && s->state != GV3_LIVE_ST_UTTER && s->state != GV3_LIVE_ST_IDLE)
        return GV3_LIVE_INVALID;
    if (s->state == GV3_LIVE_ST_IDLE)
        s->state = GV3_LIVE_ST_LISTEN;
    if (voiced) {
        s->voiced = 1;
        s->silence = 0;
        s->state = GV3_LIVE_ST_UTTER;
        if (s->asr_hook)
            s->asr_hook(s->asr_ctx, "speech", 0);
    } else if (s->voiced) {
        s->silence += n;
    }
    if (voiced) {
        if (s->pcm_n + n > GV3_LIVE_PCM_MAX)
            return GV3_LIVE_CAPACITY;
        for (i = 0; i < n; i++)
            s->pcm[s->pcm_n++] = pcm[i];
    }
    if (s->voiced && s->silence >= GV3_LIVE_HANGOVER)
        return gv3_live_end_utterance(s, GV3_LIVE_REPLY_BOTH);
    return GV3_LIVE_OK;
}

int gv3_live_end_utterance(Gv3Live *s, u32 reply_mode)
{
    u8 *wav;
    u32 wn = 0, dist = 0;
    char word[GV3_LIVE_TEXT];
    int rc;
    if (!s)
        return GV3_LIVE_INVALID;
    if (!s->voiced || !s->pcm_n)
        return GV3_LIVE_REJECT;
    wav = (u8 *)gv_alloc(GV3_LIVE_WAV_CAP);
    if (!wav)
        return GV3_LIVE_OOM;
    rc = gv3_live_pcm_to_wav(s->pcm, s->pcm_n, wav, GV3_LIVE_WAV_CAP, &wn);
    if (rc != GV3_LIVE_OK) {
        gv_free(wav);
        return rc;
    }
    rc = gv3_live_asr_recognize(wav, wn, word, sizeof word, &dist);
    gv_free(wav);
    if (s->asr_hook)
        s->asr_hook(s->asr_ctx, rc == GV3_LIVE_OK ? word : "", 1);
    s->pcm_n = 0;
    s->voiced = 0;
    s->silence = 0;
    if (rc != GV3_LIVE_OK) {
        s->state = GV3_LIVE_ST_LISTEN;
        return rc;
    }
    return live_commit(s, word, GV3_LIVE_MOD_SPOKEN, reply_mode);
}

int gv3_live_speech_busy(const Gv3Live *s)
{
    return s && s->in_flight ? 1 : 0;
}

int gv3_live_speech_take(Gv3Live *s, Gv3LiveSpeech *out)
{
    if (!s || !out)
        return GV3_LIVE_INVALID;
    gv_zero(out, sizeof *out);
    if (!s->in_flight || !s->synth_n) {
        out->interrupted = (s->state == GV3_LIVE_ST_INTERRUPTED) ? 1u : 0u;
        return GV3_LIVE_INTERRUPT;
    }
    if (gv3_ss_cancelled(s->slot)) {
        gv3_live_speech_invalidate(s);
        out->interrupted = 1;
        return GV3_LIVE_INTERRUPT;
    }
    out->gen = s->speech_gen;
    out->interrupted = 0;
    out->wav_n = s->synth_n;
    live_copy(out->text, GV3_LIVE_TEXT, s->last_reply);
    gv_copy(out->wav, s->synth_wav, s->synth_n);
    return GV3_LIVE_OK;
}

int gv3_live_speech_advance(Gv3Live *s, u32 samples)
{
    u32 bytes;
    if (!s)
        return GV3_LIVE_INVALID;
    if (!s->in_flight)
        return GV3_LIVE_INTERRUPT;
    if (gv3_ss_cancelled(s->slot)) {
        gv3_live_speech_invalidate(s);
        return GV3_LIVE_INTERRUPT;
    }
    bytes = samples * 2u;
    if (s->synth_pos + bytes >= s->synth_n) {
        s->in_flight = 0;
        s->synth_pos = s->synth_n;
        s->state = GV3_LIVE_ST_IDLE;
        return GV3_LIVE_OK;
    }
    s->synth_pos += bytes;
    return GV3_LIVE_OK;
}

u32 gv3_live_state(const Gv3Live *s) { return s ? s->state : GV3_LIVE_ST_IDLE; }
u32 gv3_live_turns(const Gv3Live *s) { return s ? s->nturns : 0; }
u32 gv3_live_last_mod(const Gv3Live *s) { return s ? s->last_mod : GV3_LIVE_MOD_NONE; }

int gv3_live_last_user(const Gv3Live *s, char *out, u32 cap)
{
    if (!s || !out || !cap)
        return GV3_LIVE_INVALID;
    live_copy(out, cap, s->last_user);
    return GV3_LIVE_OK;
}

int gv3_live_last_reply(const Gv3Live *s, char *out, u32 cap)
{
    if (!s || !out || !cap)
        return GV3_LIVE_INVALID;
    live_copy(out, cap, s->last_reply);
    return GV3_LIVE_OK;
}

int gv3_live_turn_user(const Gv3Live *s, u32 i, char *out, u32 cap, u32 *mod)
{
    if (!s || !out || !cap || i >= s->nturns)
        return GV3_LIVE_INVALID;
    live_copy(out, cap, s->user[i]);
    if (mod)
        *mod = s->user_mod[i];
    return GV3_LIVE_OK;
}

int gv3_live_turn_reply(const Gv3Live *s, u32 i, char *out, u32 cap)
{
    if (!s || !out || !cap || i >= s->nturns)
        return GV3_LIVE_INVALID;
    live_copy(out, cap, s->reply[i]);
    return GV3_LIVE_OK;
}

static int live_write_file(const char *path, const char *data, u32 n)
{
    HANDLE h;
    DWORD wrote = 0;
    if (!path || !path[0] || !data)
        return 0;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!WriteFile(h, data, n, &wrote, 0) || wrote != n) {
        CloseHandle(h);
        return 0;
    }
    return CloseHandle(h) ? 1 : 0;
}

static char *live_read_file(const char *path, u32 *n)
{
    HANDLE h;
    LARGE_INTEGER sz;
    char *b;
    DWORD got = 0;
    if (!path || !path[0] || !n)
        return 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 1 << 20) {
        CloseHandle(h);
        return 0;
    }
    b = (char *)gv_alloc((u64)sz.QuadPart + 1);
    if (!b || !ReadFile(h, b, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart) {
        gv_free(b);
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    b[got] = 0;
    *n = got;
    return b;
}

int gv3_live_persist(Gv3Live *s)
{
    char *buf;
    u32 cap, n = 0, i;
    char num[16];
    if (!s || !s->persist_path[0])
        return GV3_LIVE_INVALID;
    cap = 64u + s->nturns * (GV3_LIVE_TEXT * 2u + 16u);
    buf = (char *)gv_alloc(cap);
    if (!buf)
        return GV3_LIVE_OOM;
    buf[0] = 0;
    live_cat(buf, cap, "LIVE1\n");
    live_u32(num, sizeof num, s->nturns);
    live_cat(buf, cap, num);
    live_cat(buf, cap, "\n");
    for (i = 0; i < s->nturns; i++) {
        live_u32(num, sizeof num, s->user_mod[i]);
        live_cat(buf, cap, num);
        live_cat(buf, cap, "|");
        live_cat(buf, cap, s->user[i]);
        live_cat(buf, cap, "|");
        live_cat(buf, cap, s->reply[i]);
        live_cat(buf, cap, "\n");
    }
    n = gv_len(buf);
    s->persist_ok = live_write_file(s->persist_path, buf, n) ? 1u : 0u;
    gv_free(buf);
    return s->persist_ok ? GV3_LIVE_OK : GV3_LIVE_INVALID;
}

int gv3_live_restore(Gv3Live *s)
{
    char *b, *p, *line;
    u32 n = 0, nturns, i, mod;
    char user[GV3_LIVE_TEXT], reply[GV3_LIVE_TEXT];
    if (!s || !s->persist_path[0])
        return GV3_LIVE_INVALID;
    b = live_read_file(s->persist_path, &n);
    if (!b)
        return GV3_LIVE_IDLE;
    p = b;
    line = gv_line(&p);
    if (!line || !gv_eq(line, "LIVE1")) {
        gv_free(b);
        return GV3_LIVE_REJECT;
    }
    line = gv_line(&p);
    if (!line || !gv_u32(line, &nturns) || nturns > GV3_LIVE_TURNS) {
        gv_free(b);
        return GV3_LIVE_REJECT;
    }
    live_zero_turns(s);
    for (i = 0; i < nturns; i++) {
        char *a, *c, *d;
        line = gv_line(&p);
        if (!line) {
            gv_free(b);
            live_zero_turns(s);
            return GV3_LIVE_REJECT;
        }
        a = line;
        c = a;
        while (*c && *c != '|')
            c++;
        if (*c != '|') {
            gv_free(b);
            live_zero_turns(s);
            return GV3_LIVE_REJECT;
        }
        *c++ = 0;
        d = c;
        while (*d && *d != '|')
            d++;
        if (*d != '|') {
            gv_free(b);
            live_zero_turns(s);
            return GV3_LIVE_REJECT;
        }
        *d++ = 0;
        if (!gv_u32(a, &mod) || (mod != GV3_LIVE_MOD_TYPED && mod != GV3_LIVE_MOD_SPOKEN)) {
            gv_free(b);
            live_zero_turns(s);
            return GV3_LIVE_REJECT;
        }
        live_copy(user, sizeof user, c);
        live_copy(reply, sizeof reply, d);
        if (live_append_turn(s, user, reply, mod) != GV3_LIVE_OK) {
            gv_free(b);
            live_zero_turns(s);
            return GV3_LIVE_CAPACITY;
        }
    }
    gv_free(b);
    s->persist_ok = 1;
    s->state = GV3_LIVE_ST_IDLE;
    return GV3_LIVE_OK;
}
