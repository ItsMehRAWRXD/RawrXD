/* Wave 1 Mind wiring. Kernel32 only, no CRT.
   Isolated PASS of each package is not Mind completion. This module binds
   those packages onto --mind without replacing existing commands. */
#include "gv3_mind_w1.h"
#include "gv3_qscore.h"
#include "gv3_live.h"
#include "gv3_svg_gen.h"
#include "gv3_svg_eval.h"
#include "gv3_dm.h"
#include "gv3_gpwr.h"
#include "gv3_gppr.h"
#include "gv3_gppr_mat.h"
#include "gv3_gppr_geom_call.h"

static Gv3MindW1AnswerFn s_answer;
static Gv3Live s_live;
static u32 s_live_ok;
static DmWorld s_world;
static u32 s_world_ok;
static u32 s_place;
static u32 s_weather;
static u32 s_season;
static char s_root8[GPWR_PATH];

static void w1_copy(char *d, u32 cap, const char *s)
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

static int w1_cat(char *d, u32 cap, const char *s)
{
    u32 n, i = 0;
    if (!d || !cap || !s)
        return 0;
    n = gv_len(d);
    while (s[i] && n + 1 < cap) {
        d[n++] = s[i++];
    }
    d[n] = 0;
    return s[i] == 0;
}

static int w1_cat_u(char *d, u32 cap, u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    do {
        t[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v && i);
    return w1_cat(d, cap, t + i);
}

static int w1_ks(char *out, u32 cap, const char *k, const char *v)
{
    return w1_cat(out, cap, k) && w1_cat(out, cap, " ") &&
           w1_cat(out, cap, v ? v : "") && w1_cat(out, cap, "\n");
}

static int w1_ku(char *out, u32 cap, const char *k, u32 v)
{
    return w1_cat(out, cap, k) && w1_cat(out, cap, " ") &&
           w1_cat_u(out, cap, v) && w1_cat(out, cap, "\n");
}

static void w1_fail(char *why, u32 why_cap, const char *msg)
{
    w1_copy(why, why_cap, msg);
}

static int w1_wide8(const wchar_t *w, char *out, u32 cap)
{
    int n;
    if (!w || !out || cap < 2)
        return 0;
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, 0, 0);
    return n > 1;
}

static int w1_join(char *out, u32 cap, const char *a, const char *b)
{
    u32 n;
    if (!out || !cap || !a || !b)
        return 0;
    w1_copy(out, cap, a);
    n = gv_len(out);
    if (n && out[n - 1] != '\\' && out[n - 1] != '/') {
        if (!w1_cat(out, cap, "\\"))
            return 0;
    }
    return w1_cat(out, cap, b);
}

static char *w1_tok(char **pp)
{
    char *p, *s;
    if (!pp || !*pp)
        return 0;
    p = *pp;
    while (*p == ' ' || *p == '\t')
        p++;
    if (!*p || *p == '\n') {
        *pp = p;
        return 0;
    }
    s = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '\n')
        p++;
    if (*p) {
        *p++ = 0;
        while (*p == ' ' || *p == '\t')
            p++;
    }
    *pp = p;
    return s;
}

static int w1_parse_u(const char *s, u32 *out)
{
    u32 v = 0;
    if (!s || !s[0] || !out)
        return 0;
    while (*s) {
        if (*s < '0' || *s > '9')
            return 0;
        v = v * 10u + (u32)(*s - '0');
        s++;
    }
    *out = v;
    return 1;
}

static u32 w1_place_id(const char *name)
{
    u32 i;
    if (!name || !s_world_ok)
        return 0xffffffffu;
    for (i = 0; i < s_world.nplace; i++) {
        if (gv_eq(s_world.place[i].name, name))
            return i;
    }
    return 0xffffffffu;
}

static u32 w1_npc_id(const char *name)
{
    u32 i;
    if (!name || !s_world_ok)
        return 0xffffffffu;
    for (i = 0; i < s_world.nnpc; i++) {
        if (gv_eq(s_world.npc[i].name, name))
            return i;
    }
    return 0xffffffffu;
}

static int w1_bind_paths(const wchar_t *root)
{
    char ramf[GPWR_PATH], cache[GPWR_PATH], persist[GPWR_PATH];
    wchar_t ramfw[GPWR_PATH];
    if (!w1_wide8(root, s_root8, sizeof s_root8))
        return 0;
    if (!w1_join(cache, sizeof cache, s_root8, "gpwr"))
        return 0;
    if (!w1_join(ramf, sizeof ramf, s_root8, "dm.ramf"))
        return 0;
    if (!w1_join(persist, sizeof persist, s_root8, "live.persist"))
        return 0;
    MultiByteToWideChar(CP_UTF8, 0, ramf, -1, ramfw, GPWR_PATH);
    if (gv3_dm_init() != DM_OK)
        return 0;
    if (gv3_dm_bind(ramfw) != DM_OK)
        return 0;
    if (gv3_gpwr_init() != GPWR_OK)
        return 0;
    if (gv3_gpwr_bind(cache) != GPWR_OK)
        return 0;
    if (!s_live_ok) {
        if (gv3_live_init(&s_live, 1, persist) != GV3_LIVE_OK)
            return 0;
        gv3_live_asr_teach_word("recall");
        gv3_live_asr_teach_word("mill");
        gv3_live_asr_teach_word("ford");
        gv3_live_asr_teach_word("help");
        s_live_ok = 1;
    }
    return 1;
}

static void w1_rpg_save_state(void)
{
    char path[GPWR_PATH], buf[64];
    HANDLE h;
    DWORD wrote = 0;
    if (!w1_join(path, sizeof path, s_root8, "rpg.state"))
        return;
    buf[0] = 0;
    w1_cat(buf, sizeof buf, "place ");
    w1_cat_u(buf, sizeof buf, s_place);
    w1_cat(buf, sizeof buf, " weather ");
    w1_cat_u(buf, sizeof buf, s_weather);
    w1_cat(buf, sizeof buf, " season ");
    w1_cat_u(buf, sizeof buf, s_season);
    w1_cat(buf, sizeof buf, "\n");
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return;
    WriteFile(h, buf, gv_len(buf), &wrote, 0);
    CloseHandle(h);
}

static void w1_rpg_load_state(void)
{
    char path[GPWR_PATH], buf[64];
    HANDLE h;
    DWORD got = 0;
    u32 i = 0, v = 0, field = 0;
    if (!w1_join(path, sizeof path, s_root8, "rpg.state"))
        return;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return;
    if (!ReadFile(h, buf, sizeof buf - 1, &got, 0)) {
        CloseHandle(h);
        return;
    }
    CloseHandle(h);
    buf[got] = 0;
    while (buf[i]) {
        if (buf[i] >= '0' && buf[i] <= '9') {
            v = 0;
            while (buf[i] >= '0' && buf[i] <= '9') {
                v = v * 10u + (u32)(buf[i] - '0');
                i++;
            }
            if (field == 0 && v < DM_PLACE_N)
                s_place = v;
            else if (field == 1 && v <= GPWR_WX_NIGHT)
                s_weather = v;
            else if (field == 2)
                s_season = v;
            field++;
        } else
            i++;
    }
}

static int w1_ensure_world(u32 seed)
{
    if (s_world_ok)
        return 1;
    if (gv3_dm_load(&s_world) == DM_OK) {
        s_world_ok = 1;
        w1_rpg_load_state();
        return 1;
    }
    if (gv3_dm_world_seed(&s_world, seed ? seed : 1u) != DM_OK)
        return 0;
    s_world_ok = 1;
    s_place = 0;
    gv3_dm_save(&s_world);
    w1_rpg_save_state();
    return 1;
}

static int live_mind_cb(void *ctx, const wchar_t *root, const char *request, char *reply, u32 cap)
{
    (void)ctx;
    (void)root;
    if (!reply || cap < 2)
        return 0;
    reply[0] = 0;
    if (s_answer && s_answer(request, reply, cap) && reply[0])
        return 1;
    w1_copy(reply, cap, "ABSTAIN: Genesis did not produce a bound live answer");
    return 1;
}

void gv3_mind_w1_set_answer(Gv3MindW1AnswerFn fn)
{
    s_answer = fn;
}

int gv3_mind_w1_known(const char *head)
{
    return head && (gv_eq(head, "qscore") || gv_eq(head, "live") || gv_eq(head, "svg") ||
                    gv_eq(head, "dm") || gv_eq(head, "gpwr") || gv_eq(head, "rpg") ||
                    gv_eq(head, "gppr"));
}

static int w1_qscore(char *args, char *out, u32 cap, int *accepted, char *why, u32 why_cap)
{
    char *op, *kind, *rest, *bar;
    Gv3QsWeights w;
    Gv3QsItem item;
    Gv3QsResult r;
    char hist[GPWR_PATH];
    char ans[GV3_QS_A_MAX];
    u32 i, n = 0, ok_n = 0, sum = 0;
    static const char *bank_q[6] = {
        "what is 2+2", "what is 12+7", "what is 9*6", "what is 15-4",
        "what is the capital of France", "who wrote Hamlet"
    };
    static const char *bank_k[6] = { "4", "19", "54", "11", "Paris", "Shakespeare" };
    static const gv3_qs_u32 bank_kind[6] = {
        GV3_QS_KIND_OBJ_ARITH, GV3_QS_KIND_OBJ_ARITH, GV3_QS_KIND_OBJ_ARITH, GV3_QS_KIND_OBJ_ARITH,
        GV3_QS_KIND_OBJ_KEY, GV3_QS_KIND_OBJ_KEY
    };
    gv3_qs_weights_default(&w);
    w1_ks(out, cap, "genesis_self_score", "ignored");
    w1_ks(out, cap, "genesis_score_label", gv3_qs_genesis_score_label());
    if (!args || !args[0] || gv_eq(args, "status")) {
        w1_ks(out, cap, "qscore_wired", "1");
        *accepted = 1;
        return 1;
    }
    op = args;
    rest = args;
    while (*rest && *rest != ' ' && *rest != '\t' && *rest != '\n')
        rest++;
    if (*rest) {
        *rest++ = 0;
        while (*rest == ' ' || *rest == '\t')
            rest++;
    }
    if (gv_eq(op, "eval")) {
        kind = w1_tok(&rest);
        if (!kind || !rest[0]) {
            w1_fail(why, why_cap, "qscore eval needs kind question | answer");
            *accepted = 0;
            return 1;
        }
        bar = rest;
        while (*bar && !(bar[0] == '|' || (bar[0] == ' ' && bar[1] == '|')))
            bar++;
        if (!*bar) {
            w1_fail(why, why_cap, "qscore eval needs a | separator before the answer");
            *accepted = 0;
            return 1;
        }
        if (*bar == ' ')
            *bar++ = 0;
        *bar++ = 0;
        while (*bar == ' ' || *bar == '\t' || *bar == '|')
            bar++;
        while (rest[0] && (rest[gv_len(rest) - 1] == ' '))
            rest[gv_len(rest) - 1] = 0;
        gv3_qs_item_clear(&item);
        if (gv_eq(kind, "arith"))
            gv3_qs_item_set(&item, GV3_QS_KIND_OBJ_ARITH, GV3_QS_INST_NONE, rest, bar);
        else if (gv_eq(kind, "key")) {
            gv3_qs_item_set(&item, GV3_QS_KIND_OBJ_KEY, GV3_QS_INST_NONE, rest, bar);
            w1_copy(item.key, GV3_QS_E_MAX, bar);
        } else {
            w1_fail(why, why_cap, "qscore eval kind must be arith or key");
            *accepted = 0;
            return 1;
        }
        if (gv_eq(kind, "key")) {
            /* Independent key is supplied separately: qscore eval key Q | ANSWER | KEY */
            char *kbar = bar;
            while (*kbar && *kbar != '|')
                kbar++;
            if (*kbar == '|') {
                *kbar++ = 0;
                while (*kbar == ' ' || *kbar == '\t')
                    kbar++;
                while (bar[0] && bar[gv_len(bar) - 1] == ' ')
                    bar[gv_len(bar) - 1] = 0;
                w1_copy(item.answer, GV3_QS_A_MAX, bar);
                w1_copy(item.key, GV3_QS_E_MAX, kbar);
            }
        }
        if (gv3_qs_score(&w, &item, &r) != GV3_QS_OK) {
            w1_fail(why, why_cap, r.errors[0] ? r.errors : "independent scoring rejected the item");
            *accepted = 0;
            return 1;
        }
        w1_ku(out, cap, "total", r.total);
        w1_ku(out, cap, "correctness", r.dim_correctness);
        w1_ks(out, cap, "expected", r.expected);
        w1_ks(out, cap, "claim_ignored", r.claim_ignored ? "1" : "0");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(op, "genesis")) {
        if (!s_answer) {
            w1_fail(why, why_cap, "Genesis answer callback is not bound");
            *accepted = 0;
            return 1;
        }
        for (i = 0; i < 6u; i++) {
            ans[0] = 0;
            s_answer(bank_q[i], ans, sizeof ans);
            gv3_qs_item_clear(&item);
            gv3_qs_item_set(&item, bank_kind[i], GV3_QS_INST_NONE, bank_q[i], ans[0] ? ans : "ABSTAIN");
            if (bank_kind[i] == GV3_QS_KIND_OBJ_KEY)
                w1_copy(item.key, GV3_QS_E_MAX, bank_k[i]);
            if (gv3_qs_score(&w, &item, &r) == GV3_QS_OK) {
                n++;
                sum += r.total;
                if (r.dim_correctness >= 100u)
                    ok_n++;
                gv3_qs_hist_add(&r);
            }
        }
        if (w1_join(hist, sizeof hist, s_root8, "qscore_history.txt"))
            gv3_qs_hist_save(hist);
        w1_ku(out, cap, "genesis_bank_n", n);
        w1_ku(out, cap, "genesis_bank_correct", ok_n);
        w1_ku(out, cap, "genesis_bank_mean", n ? (sum / n) : 0);
        w1_ks(out, cap, "genesis_score", n ? "MEASURED_BANK" : "UNMEASURED");
        w1_ks(out, cap, "independent_scorer", "gv3_qscore");
        *accepted = n ? 1 : 0;
        if (!n)
            w1_fail(why, why_cap, "Genesis bank produced no independently scored items");
        return 1;
    }
    w1_fail(why, why_cap, "qscore needs status, eval, or genesis");
    *accepted = 0;
    return 1;
}

static int w1_live(const wchar_t *root, char *args, char *out, u32 cap, int *accepted, char *why, u32 why_cap)
{
    char *op, *rest;
    char reply[GV3_LIVE_TEXT];
    u8 *wav;
    HANDLE h;
    LARGE_INTEGER sz;
    DWORD got = 0;
    i16 *pcm;
    u32 samples, i;
    if (!s_live_ok) {
        w1_fail(why, why_cap, "live session is not ready");
        *accepted = 0;
        return 1;
    }
    gv3_live_bind_mind(&s_live, live_mind_cb, 0, root);
    if (!args || !args[0] || gv_eq(args, "status")) {
        w1_ks(out, cap, "live_wired", "1");
        w1_ku(out, cap, "live_turns", gv3_live_turns(&s_live));
        w1_ks(out, cap, "mind_bound", s_live.mind ? "1" : "0");
        *accepted = 1;
        return 1;
    }
    op = args;
    rest = args;
    while (*rest && *rest != ' ' && *rest != '\t' && *rest != '\n')
        rest++;
    if (*rest) {
        *rest++ = 0;
        while (*rest == ' ' || *rest == '\t')
            rest++;
    }
    if (gv_eq(op, "typed")) {
        if (!rest[0]) {
            w1_fail(why, why_cap, "live typed needs text");
            *accepted = 0;
            return 1;
        }
        if (gv3_live_typed(&s_live, rest, GV3_LIVE_REPLY_BOTH) != GV3_LIVE_OK) {
            w1_fail(why, why_cap, "live typed turn was rejected");
            *accepted = 0;
            return 1;
        }
        gv3_live_last_reply(&s_live, reply, sizeof reply);
        w1_ks(out, cap, "answer", reply);
        w1_ks(out, cap, "final_answer", reply);
        w1_ks(out, cap, "modality", "typed");
        w1_ku(out, cap, "live_turns", gv3_live_turns(&s_live));
        *accepted = 1;
        return 1;
    }
    if (gv_eq(op, "recall")) {
        Gv3LiveMindFn saved = s_live.mind;
        s_live.mind = 0;
        if (gv3_live_typed(&s_live, "recall", GV3_LIVE_REPLY_WRITTEN) != GV3_LIVE_OK) {
            s_live.mind = saved;
            w1_fail(why, why_cap, "live recall failed");
            *accepted = 0;
            return 1;
        }
        s_live.mind = saved;
        gv3_live_last_reply(&s_live, reply, sizeof reply);
        w1_ks(out, cap, "answer", reply);
        *accepted = 1;
        return 1;
    }
    if (gv_eq(op, "interrupt")) {
        gv3_live_interrupt_speech(&s_live);
        w1_ks(out, cap, "interrupted", "1");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(op, "wav")) {
        if (!rest[0]) {
            w1_fail(why, why_cap, "live wav needs a WAVE path");
            *accepted = 0;
            return 1;
        }
        h = CreateFileA(rest, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
        if (h == INVALID_HANDLE_VALUE) {
            w1_fail(why, why_cap, "live wav path could not be opened");
            *accepted = 0;
            return 1;
        }
        if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 46 || sz.QuadPart > (1 << 20)) {
            CloseHandle(h);
            w1_fail(why, why_cap, "live wav size is unsupported");
            *accepted = 0;
            return 1;
        }
        wav = (u8 *)gv_alloc((u64)sz.QuadPart);
        if (!wav || !ReadFile(h, wav, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart) {
            gv_free(wav);
            CloseHandle(h);
            w1_fail(why, why_cap, "live wav could not be read");
            *accepted = 0;
            return 1;
        }
        CloseHandle(h);
        samples = (got - 44u) / 2u;
        pcm = (i16 *)gv_alloc((u64)samples * 2u);
        if (!pcm) {
            gv_free(wav);
            w1_fail(why, why_cap, "live wav ran out of memory");
            *accepted = 0;
            return 1;
        }
        for (i = 0; i < samples; i++)
            pcm[i] = (i16)(wav[44 + i * 2] | ((u32)wav[45 + i * 2] << 8));
        gv_free(wav);
        gv3_live_listen(&s_live);
        if (gv3_live_feed_pcm(&s_live, pcm, samples, GV3_LIVE_RATE) != GV3_LIVE_OK) {
            gv_free(pcm);
            w1_fail(why, why_cap, "spoken PCM was rejected");
            *accepted = 0;
            return 1;
        }
        gv_free(pcm);
        if (gv3_live_end_utterance(&s_live, GV3_LIVE_REPLY_BOTH) != GV3_LIVE_OK) {
            gv3_live_last_reply(&s_live, reply, sizeof reply);
            if (!reply[0]) {
                w1_fail(why, why_cap, "spoken utterance was rejected by bounded ASR");
                *accepted = 0;
                return 1;
            }
        }
        gv3_live_last_user(&s_live, reply, sizeof reply);
        w1_ks(out, cap, "recognized", reply);
        gv3_live_last_reply(&s_live, reply, sizeof reply);
        w1_ks(out, cap, "answer", reply);
        w1_ks(out, cap, "modality", "spoken");
        if (gv3_live_speech_busy(&s_live)) {
            Gv3LiveSpeech *sp = (Gv3LiveSpeech *)gv_alloc(sizeof(Gv3LiveSpeech));
            char wav_path[GPWR_PATH];
            if (sp && gv3_live_speech_take(&s_live, sp) == GV3_LIVE_OK &&
                w1_join(wav_path, sizeof wav_path, s_root8, "live_reply.wav")) {
                HANDLE wh = CreateFileA(wav_path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
                if (wh != INVALID_HANDLE_VALUE) {
                    DWORD wrote = 0;
                    WriteFile(wh, sp->wav, sp->wav_n, &wrote, 0);
                    CloseHandle(wh);
                    w1_ks(out, cap, "wav_path", wav_path);
                }
            }
            gv_free(sp);
        }
        *accepted = 1;
        return 1;
    }
    w1_fail(why, why_cap, "live needs status, typed, recall, interrupt, or wav");
    *accepted = 0;
    return 1;
}

static int w1_svg(char *args, char *out, u32 cap, int *accepted, char *why, u32 why_cap)
{
    Gv3SvgResult gen;
    Gv3SvgScore score;
    char dir[GPWR_PATH];
    if (!args || !args[0]) {
        w1_fail(why, why_cap, "svg needs a prompt");
        *accepted = 0;
        return 1;
    }
    if (!w1_join(dir, sizeof dir, s_root8, "svg")) {
        w1_fail(why, why_cap, "svg output directory is invalid");
        *accepted = 0;
        return 1;
    }
    CreateDirectoryA(dir, 0);
    gv3_svg_result_clear(&gen);
    if (gv3_svg_from_prompt(args, dir, &gen) != GV3_SVG_OK) {
        gv3_svg_result_destroy(&gen);
        w1_fail(why, why_cap, gen.reason[0] ? gen.reason : "svg generation abstained");
        *accepted = 0;
        return 1;
    }
    gv_zero(&score, sizeof score);
    gv3_svg_eval_files(gen.svg_path, gen.html_path, gen.rgb, gen.w, gen.h, &score);
    w1_ks(out, cap, "svg_path", gen.svg_path);
    w1_ks(out, cap, "html_path", gen.html_path);
    w1_ku(out, cap, "svg_score", score.engineering_score);
    w1_ks(out, cap, "answer", gen.svg_path);
    gv3_svg_result_destroy(&gen);
    *accepted = 1;
    return 1;
}

static int w1_rpg_scene(char *out, u32 cap, int predict)
{
    char *svg;
    GpwrAsset asset;
    u32 npred = 0;
    char place[DM_NAME];
    svg = (char *)gv_alloc(GPWR_SVG_MAX);
    if (!svg)
        return 0;
    if (gv3_gpwr_generate(&s_world, s_place, GPWR_VIEW_FRONT, s_weather, s_season,
                          svg, GPWR_SVG_MAX, &asset) != GPWR_OK) {
        gv_free(svg);
        return 0;
    }
    w1_copy(place, sizeof place, s_world.place[s_place].name);
    w1_ks(out, cap, "place", place);
    w1_ks(out, cap, "env", gv3_gpwr_env_name(asset.env));
    w1_ks(out, cap, "svg_path", asset.svg_path);
    w1_ku(out, cap, "svg_hash_lo", (u32)asset.svg_hash);
    w1_ks(out, cap, "sunshine_required", gv3_gpwr_sunshine_required() ? "1" : "0");
    w1_ks(out, cap, "unrestricted_3d", gv3_gpwr_unrestricted_3d_claimed() ? "1" : "0");
    if (predict) {
        if (gv3_gpwr_predict(&s_world, s_place, s_weather, s_season, &npred) == GPWR_OK)
            w1_ku(out, cap, "predicted", npred);
        else
            w1_ks(out, cap, "predicted", "0");
    }
    gv3_gpwr_save(0);
    gv3_dm_save(&s_world);
    w1_rpg_save_state();
    w1_ks(out, cap, "answer", asset.svg_path);
    gv_free(svg);
    return 1;
}

static int w1_dm(char *head, char *args, char *out, u32 cap, int *accepted, char *why, u32 why_cap)
{
    char *op, *rest;
    char buf[DM_TEXT];
    DmQuest q;
    u32 id, act;
    int rc;
    if (!w1_ensure_world(1)) {
        w1_fail(why, why_cap, "Dungeon Master world could not be reconstructed");
        *accepted = 0;
        return 1;
    }
    if (!args)
        args = (char *)"";
    if (gv_eq(head, "gpwr") || gv_eq(head, "rpg")) {
        if (!args[0] || gv_eq(args, "scene") || gv_eq(args, "status")) {
            if (!w1_rpg_scene(out, cap, 1)) {
                w1_fail(why, why_cap, "live scene compositing failed");
                *accepted = 0;
                return 1;
            }
            *accepted = 1;
            return 1;
        }
        op = args;
        rest = args;
        while (*rest && *rest != ' ' && *rest != '\t' && *rest != '\n')
            rest++;
        if (*rest) {
            *rest++ = 0;
            while (*rest == ' ' || *rest == '\t')
                rest++;
        }
        if (gv_eq(op, "enter") || gv_eq(op, "go")) {
            id = w1_place_id(rest);
            if (id == 0xffffffffu) {
                w1_fail(why, why_cap, "unknown place");
                *accepted = 0;
                return 1;
            }
        s_place = id;
        s_world.place[s_place].revealed = 1;
        w1_rpg_save_state();
        if (!w1_rpg_scene(out, cap, 1)) {
            w1_fail(why, why_cap, "live scene compositing failed");
            *accepted = 0;
            return 1;
        }
        *accepted = 1;
        return 1;
    }
    if (gv_eq(op, "predict")) {
            u32 npred = 0;
            rc = gv3_gpwr_predict(&s_world, s_place, s_weather, s_season, &npred);
            w1_ku(out, cap, "predicted", npred);
            *accepted = rc == GPWR_OK;
            if (!*accepted)
                w1_fail(why, why_cap, "predictive generation failed");
            return 1;
        }
        if (gv_eq(op, "revisit")) {
            char *svg = (char *)gv_alloc(GPWR_SVG_MAX);
            GpwrAsset asset;
            if (!svg) {
                w1_fail(why, why_cap, "revisit ran out of memory");
                *accepted = 0;
                return 1;
            }
            rc = gv3_gpwr_revisit(&s_world, s_place, GPWR_VIEW_FRONT, s_weather, s_season,
                                  svg, GPWR_SVG_MAX, &asset);
            gv_free(svg);
            if (rc != GPWR_OK) {
                w1_fail(why, why_cap, "revisit reconstruction failed");
                *accepted = 0;
                return 1;
            }
            w1_ks(out, cap, "svg_path", asset.svg_path);
            w1_ks(out, cap, "answer", asset.svg_path);
            *accepted = 1;
            return 1;
        }
        if (gv_eq(op, "weather") && rest[0]) {
            if (gv_eq(rest, "rain"))
                s_weather = GPWR_WX_RAIN;
            else if (gv_eq(rest, "fog"))
                s_weather = GPWR_WX_FOG;
            else if (gv_eq(rest, "night"))
                s_weather = GPWR_WX_NIGHT;
            else
                s_weather = GPWR_WX_CLEAR;
            w1_rpg_save_state();
            if (!w1_rpg_scene(out, cap, 1)) {
                w1_fail(why, why_cap, "weather scene regeneration failed");
                *accepted = 0;
                return 1;
            }
            *accepted = 1;
            return 1;
        }
        if (gv_eq(op, "map") || gv_eq(head, "gpwr") && gv_eq(op, "map")) {
            char *svg = (char *)gv_alloc(GPWR_SVG_MAX);
            char path[GPWR_PATH];
            HANDLE h;
            DWORD wrote = 0;
            if (!svg) {
                w1_fail(why, why_cap, "map ran out of memory");
                *accepted = 0;
                return 1;
            }
            if (gv3_gpwr_map(&s_world, svg, GPWR_SVG_MAX) != GPWR_OK ||
                !w1_join(path, sizeof path, s_root8, "gpwr\\map.svg")) {
                gv_free(svg);
                w1_fail(why, why_cap, "map generation failed");
                *accepted = 0;
                return 1;
            }
            h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
            if (h == INVALID_HANDLE_VALUE) {
                gv_free(svg);
                w1_fail(why, why_cap, "map file could not be written");
                *accepted = 0;
                return 1;
            }
            WriteFile(h, svg, gv_len(svg), &wrote, 0);
            CloseHandle(h);
            gv_free(svg);
            w1_ks(out, cap, "svg_path", path);
            w1_ks(out, cap, "answer", path);
            *accepted = 1;
            return 1;
        }
        if (gv_eq(op, "portrait")) {
            char *svg = (char *)gv_alloc(GPWR_SVG_MAX);
            id = w1_npc_id(rest);
            if (!svg || id == 0xffffffffu ||
                gv3_gpwr_portrait(&s_world, id, svg, GPWR_SVG_MAX) != GPWR_OK) {
                gv_free(svg);
                w1_fail(why, why_cap, "portrait generation failed");
                *accepted = 0;
                return 1;
            }
            w1_ks(out, cap, "portrait_svg_bytes", svg[0] ? "1" : "0");
            gv_free(svg);
            *accepted = 1;
            return 1;
        }
        if (gv_eq(head, "rpg") && (gv_eq(op, "generate") || gv_eq(op, "meet") ||
                                   gv_eq(op, "decide") || gv_eq(op, "advance") || gv_eq(op, "ask"))) {
            /* Fall through to Dungeon Master command handling. */
            args = op;
            if (rest[0]) {
                /* rebuild "op rest" into args already pointing at op with rest after NUL */
            }
        } else if (!gv_eq(head, "dm")) {
            w1_fail(why, why_cap, "rpg needs enter, scene, predict, revisit, weather, map, or portrait");
            *accepted = 0;
            return 1;
        }
    }
    if (!args[0] || gv_eq(args, "status")) {
        gv3_dm_status(buf, sizeof buf);
        w1_ks(out, cap, "dm_status", buf);
        w1_ks(out, cap, "place", s_world.place[s_place].name);
        *accepted = 1;
        return 1;
    }
    op = args;
    rest = args;
    while (*rest && *rest != ' ' && *rest != '\t' && *rest != '\n')
        rest++;
    if (*rest) {
        *rest++ = 0;
        while (*rest == ' ' || *rest == '\t')
            rest++;
    }
    if (gv_eq(op, "seed")) {
        u32 seed = 1;
        if (rest[0] && !w1_parse_u(rest, &seed)) {
            w1_fail(why, why_cap, "dm seed needs an integer");
            *accepted = 0;
            return 1;
        }
        gv3_dm_world_seed(&s_world, seed);
        s_world_ok = 1;
        s_place = 0;
        gv3_dm_save(&s_world);
        w1_ku(out, cap, "seed", s_world.seed);
        *accepted = 1;
        return 1;
    }
    if (gv_eq(op, "generate")) {
        rc = gv3_dm_generate(&s_world, &q);
        if (rc != DM_OK) {
            w1_fail(why, why_cap, "no reconstructable quest matches current world state");
            *accepted = 0;
            return 1;
        }
        w1_ks(out, cap, "quest", q.title);
        w1_ks(out, cap, "objective", q.objective);
        w1_ks(out, cap, "answer", q.title);
        w1_rpg_scene(out, cap, 1);
        *accepted = 1;
        return 1;
    }
    if (gv_eq(op, "meet")) {
        id = w1_npc_id(rest);
        if (id == 0xffffffffu || gv3_dm_meet(&s_world, id, buf, sizeof buf) != DM_OK) {
            w1_fail(why, why_cap, "dm meet needs a known NPC");
            *accepted = 0;
            return 1;
        }
        w1_ks(out, cap, "encounter", buf);
        w1_ks(out, cap, "answer", buf);
        *accepted = 1;
        return 1;
    }
    if (gv_eq(op, "decide")) {
        act = DM_ACT_NONE;
        if (gv_eq(rest, "help"))
            act = DM_ACT_HELP;
        else if (gv_eq(rest, "refuse"))
            act = DM_ACT_REFUSE;
        else if (gv_eq(rest, "deliver"))
            act = DM_ACT_DELIVER;
        else if (gv_eq(rest, "withhold"))
            act = DM_ACT_WITHHOLD;
        if (act == DM_ACT_NONE || gv3_dm_decide(&s_world, act) != DM_OK) {
            w1_fail(why, why_cap, "dm decide needs help, refuse, deliver, or withhold");
            *accepted = 0;
            return 1;
        }
        w1_ks(out, cap, "decision_act", rest);
        *accepted = 1;
        return 1;
    }
    if (gv_eq(op, "advance")) {
        if (gv3_dm_advance(&s_world, buf, sizeof buf) != DM_OK) {
            w1_fail(why, why_cap, "dm advance failed");
            *accepted = 0;
            return 1;
        }
        w1_ks(out, cap, "consequence", buf);
        w1_ks(out, cap, "answer", buf);
        w1_rpg_scene(out, cap, 1);
        *accepted = 1;
        return 1;
    }
    if (gv_eq(op, "ask")) {
        rc = gv3_dm_ask(&s_world, rest, buf, sizeof buf);
        w1_ks(out, cap, "answer", buf);
        *accepted = rc == DM_OK;
        if (!*accepted)
            w1_fail(why, why_cap, buf[0] ? buf : "Dungeon Master abstained");
        return 1;
    }
    if (gv_eq(op, "enter") || gv_eq(op, "go")) {
        id = w1_place_id(rest);
        if (id == 0xffffffffu) {
            w1_fail(why, why_cap, "unknown place");
            *accepted = 0;
            return 1;
        }
        s_place = id;
        s_world.place[s_place].revealed = 1;
        w1_rpg_save_state();
        if (!w1_rpg_scene(out, cap, 1)) {
            w1_fail(why, why_cap, "live scene compositing failed");
            *accepted = 0;
            return 1;
        }
        *accepted = 1;
        return 1;
    }
    w1_fail(why, why_cap, "dm needs status, seed, generate, meet, decide, advance, ask, or enter");
    *accepted = 0;
    return 1;
}

static void w1_hex64(u64 v, char *out)
{
    static const char d[] = "0123456789abcdef";
    u32 i;
    for (i = 0; i < 16; i++)
        out[i] = d[(v >> (60 - 4 * i)) & 15u];
    out[16] = 0;
}

static void w1_hex32(const u8 *in, char *out)
{
    static const char d[] = "0123456789abcdef";
    u32 i;
    for (i = 0; i < 32; i++) {
        out[i * 2] = d[(in[i] >> 4) & 15u];
        out[i * 2 + 1] = d[in[i] & 15u];
    }
    out[64] = 0;
}

static int w1_gppr_maps(u32 seed, u32 kind, u32 wet, char *sethex)
{
    Gv3GpprMatDesc desc;
    Gv3GpprMatMaps maps;
    Gv3GpprMatHash h;
    if (gv3_gppr_mat_desc_default(kind, seed, &desc) != GV3_GPPR_MAT_OK)
        return 0;
    desc.wetness = wet;
    gv3_gppr_mat_maps_zero(&maps);
    if (gv3_gppr_mat_generate(&desc, 64, 64, &maps) != GV3_GPPR_MAT_OK)
        return 0;
    if (gv3_gppr_mat_hash_maps(&maps, &h) != GV3_GPPR_MAT_OK) {
        gv3_gppr_mat_maps_destroy(&maps);
        return 0;
    }
    w1_hex64(h.set, sethex);
    gv3_gppr_mat_maps_destroy(&maps);
    return 1;
}

static int w1_gppr(char *args, char *out, u32 cap, int *accepted, char *why, u32 why_cap)
{
    char *op, *rest;
    u32 seed = 12648430u;
    u32 nv = 0, nt = 0, np = 0, ni = 0, biome = 0;
    u32 nv2 = 0, nt2 = 0, np2 = 0, ni2 = 0, biome2 = 0;
    char geom_a[80], geom_b[80];
    char stone[20], moss[20], sand[20], wet[20], water[20];
    char dir[GPWR_PATH], bmp[GPWR_PATH], ppm[GPWR_PATH];
    char framehex[68];
    u8 framesha[32];
    GpprCam cam;
    GpprFb fb;
    int rc;
    if (!args)
        args = (char *)"";
    op = args;
    rest = args;
    while (*rest && *rest != ' ' && *rest != '\t' && *rest != '\n')
        rest++;
    if (*rest) {
        *rest++ = 0;
        while (*rest == ' ' || *rest == '\t')
            rest++;
    }
    if (op[0] && !gv_eq(op, "seed") && !gv_eq(op, "render") && !gv_eq(op, "status")) {
        if (!w1_parse_u(op, &seed)) {
            w1_fail(why, why_cap, "gppr needs seed, render, status, or a numeric seed");
            *accepted = 0;
            return 1;
        }
    } else if (rest[0]) {
        if (!w1_parse_u(rest, &seed)) {
            w1_fail(why, why_cap, "gppr seed must be an unsigned integer");
            *accepted = 0;
            return 1;
        }
    }
    if (gv3_gppr_geom_call_generate(seed, geom_a, (u32)sizeof geom_a, &nv, &nt, &np, &ni, &biome) != 1) {
        w1_fail(why, why_cap, "gppr geometry generation failed closed");
        *accepted = 0;
        return 1;
    }
    if (gv3_gppr_geom_call_generate(seed, geom_b, (u32)sizeof geom_b, &nv2, &nt2, &np2, &ni2, &biome2) != 1 ||
        !gv_eq(geom_a, geom_b) || nv != nv2 || nt != nt2) {
        w1_fail(why, why_cap, "gppr geometry reconstruction mismatch");
        *accepted = 0;
        return 1;
    }
    if (!w1_gppr_maps(seed, GV3_GPPR_KIND_STONE, 0, stone) ||
        !w1_gppr_maps(seed, GV3_GPPR_KIND_MOSS, 80, moss) ||
        !w1_gppr_maps(seed, GV3_GPPR_KIND_SAND, 0, sand) ||
        !w1_gppr_maps(seed, GV3_GPPR_KIND_WET_STONE, 200, wet) ||
        !w1_gppr_maps(seed, GV3_GPPR_KIND_WATER_SURFACE, 255, water)) {
        w1_fail(why, why_cap, "gppr material generation failed closed");
        *accepted = 0;
        return 1;
    }
    if (gv3_gppr_init() != GPPR_OK || gv3_gppr_default_cam(&cam, 320, 180) != GPPR_OK) {
        w1_fail(why, why_cap, "gppr renderer init failed closed");
        *accepted = 0;
        return 1;
    }
    fb.w = 0;
    fb.h = 0;
    fb.bpp = 0;
    fb.bytes = 0;
    fb.px = 0;
    fb.owned = 0;
    rc = gv3_gppr_render(seed, GPPR_MODE_PREDICTIVE, &cam, 320, 180, &fb);
    if (rc != GPPR_OK) {
        gv3_gppr_fb_destroy(&fb);
        w1_fail(why, why_cap, "gppr predictive render failed closed");
        *accepted = 0;
        return 1;
    }
    if (gv3_gppr_frame_sha256(&fb, framesha) != GPPR_OK) {
        gv3_gppr_fb_destroy(&fb);
        w1_fail(why, why_cap, "gppr frame hash failed closed");
        *accepted = 0;
        return 1;
    }
    w1_hex32(framesha, framehex);
    if (!w1_join(dir, sizeof dir, s_root8, "gppr")) {
        gv3_gppr_fb_destroy(&fb);
        w1_fail(why, why_cap, "gppr output path overflow");
        *accepted = 0;
        return 1;
    }
    CreateDirectoryA(dir, 0);
    if (!w1_join(bmp, sizeof bmp, dir, "predictive.bmp") ||
        !w1_join(ppm, sizeof ppm, dir, "predictive.ppm") ||
        gv3_gppr_write_bmp(bmp, &fb) != GPPR_OK ||
        gv3_gppr_write_ppm(ppm, &fb) != GPPR_OK) {
        gv3_gppr_fb_destroy(&fb);
        w1_fail(why, why_cap, "gppr frame write failed closed");
        *accepted = 0;
        return 1;
    }
    gv3_gppr_fb_destroy(&fb);
    out[0] = 0;
    if (!w1_ku(out, cap, "seed", seed) ||
        !w1_ks(out, cap, "geom_sha256", geom_a) ||
        !w1_ks(out, cap, "geom_rebuild_match", "1") ||
        !w1_ku(out, cap, "verts", nv) ||
        !w1_ku(out, cap, "tris", nt) ||
        !w1_ku(out, cap, "parts", np) ||
        !w1_ku(out, cap, "instances", ni) ||
        !w1_ku(out, cap, "biome", biome) ||
        !w1_ks(out, cap, "stone_set", stone) ||
        !w1_ks(out, cap, "moss_set", moss) ||
        !w1_ks(out, cap, "sand_set", sand) ||
        !w1_ks(out, cap, "wet_stone_set", wet) ||
        !w1_ks(out, cap, "water_set", water) ||
        !w1_ks(out, cap, "frame_sha256", framehex) ||
        !w1_ks(out, cap, "predictive_bmp", bmp) ||
        !w1_ks(out, cap, "photoreal_claimed", "0") ||
        !w1_ks(out, cap, "geom_mesh_in_renderer", gv3_gppr_geom_mesh_in_renderer() ? "1" : "0") ||
        !w1_ks(out, cap, "material_maps_in_renderer", gv3_gppr_mat_maps_in_renderer() ? "1" : "0") ||
        !w1_ks(out, cap, "gpu_required", "0")) {
        w1_fail(why, why_cap, "gppr status output overflow");
        *accepted = 0;
        return 1;
    }
    *accepted = 1;
    return 1;
}

int gv3_mind_w1(const wchar_t *root, const char *head, const char *args,
                char *out, u32 cap, int *accepted, char *why, u32 why_cap)
{
    char local[1024];
    if (!gv3_mind_w1_known(head) || !out || cap < 32 || !accepted || !why)
        return 0;
    out[0] = 0;
    why[0] = 0;
    *accepted = 0;
    if (!w1_bind_paths(root)) {
        w1_fail(why, why_cap, "Wave 1 packages could not bind to the mind root");
        return 1;
    }
    w1_copy(local, sizeof local, args ? args : "");
    if (gv_eq(head, "qscore"))
        return w1_qscore(local, out, cap, accepted, why, why_cap);
    if (gv_eq(head, "live"))
        return w1_live(root, local, out, cap, accepted, why, why_cap);
    if (gv_eq(head, "svg"))
        return w1_svg(local, out, cap, accepted, why, why_cap);
    if (gv_eq(head, "gppr"))
        return w1_gppr(local, out, cap, accepted, why, why_cap);
    return w1_dm((char *)head, local, out, cap, accepted, why, why_cap);
}
