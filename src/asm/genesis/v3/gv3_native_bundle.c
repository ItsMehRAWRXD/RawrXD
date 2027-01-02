#include "gv3_native_bundle.h"
#include "gv3_lang_senses.h"
#include "gv3_context_tokens.h"

int gv3_bundle_turn(Gv3BundleState *state, const GlSyn *syn, u32 nsy,
                    const GlSense *senses, u32 ns, const char *text,
                    u64 token_cap, GlResult *result) {
    GlFocus next;
    u64 len=0, added=0;
    int rc;
    if (!result) return GL_INVALID;
    result->index=-1; result->cues=0; result->changed=0;
    if (!state || !text || !senses || ns>GL_SENSES || nsy>GL_SYNS ||
        (nsy && !syn)) return GL_INVALID;
    if (state->turns==(u64)-1) return GV3_BUNDLE_REJECTED;
    /* Explicit volatile byte reads avoid a hosted compiler substituting
       a CRT strlen call in the native bridge. */
    { const volatile char *scan=text; while (scan[len]) ++len; }
    if (!cx_lex_admit(text,len,state->tokens,0,token_cap,&added))
        return GV3_BUNDLE_REJECTED;
    next=state->focus;
    rc=gl_select(syn,nsy,senses,ns,text,&next,result);
    if (rc==GL_INVALID) return rc;
    state->focus=next;
    state->tokens+=added;
    ++state->turns;
    return rc;
}

int gv3_bundle_restore(Gv3BundleState *state, const GlSense *senses, u32 ns,
                      const char *subject, const char *label,
                      u64 turns, u64 tokens, u64 token_cap) {
    GlFocus next={{0},{0}};
    if (!state || !subject || !label || tokens>token_cap) return 0;
    if (*subject || *label) {
        if (!*subject || !gl_focus_restore(&next,senses,ns,subject,label)) return 0;
    }
    state->focus=next;
    state->turns=turns;
    state->tokens=tokens;
    return 1;
}

int gv3_bundle_page(const char *s, u64 len, u64 from, u64 cap, u64 *end, u64 *count) {
    return cx_lex_page(s,len,from,cap,end,count);
}

int gv3_bundle_synth(const char *spec, const char *lang, char *out, u32 cap) {
    return gv3_lang_synth(spec,lang,out,cap);
}

int gv3_bundle_synth_nl(const char *query, char *out, u32 cap, char *why, u32 wcap) {
    return gv3_py_synth_nl(query,out,cap,why,wcap);
}

/* Stable byte layout independent of compiler packing and pointer size.
   0..3 magic, 4..7 version, 8..23 counters, 24..87 two canonical strings,
   88..91 FNV-1a checksum for accidental corruption (not authentication). */
static void bundle_put_le(u8 *p, u64 v, u32 n) {
    for (u32 i=0;i<n;++i) { p[i]=(u8)v; v>>=8; }
}
static u64 bundle_get_le(const u8 *p, u32 n) {
    u64 v=0;
    for (u32 i=0;i<n;++i) v|=(u64)p[i]<<(8*i);
    return v;
}
static u32 bundle_checksum(const u8 *p, u32 n) {
    u32 v=2166136261u;
    for (u32 i=0;i<n;++i) v=(v^p[i])*16777619u;
    return v;
}
static int bundle_pack_word(u8 *dst, const char *src) {
    u32 i=0;
    while (i<GL_WORD && src[i]) { dst[i]=(u8)src[i]; ++i; }
    if (i==GL_WORD) return 0;
    while (i<GL_WORD) dst[i++]=0;
    return 1;
}
static int bundle_unpack_word(char *dst, const u8 *src) {
    u32 end=0;
    while (end<GL_WORD && src[end]) ++end;
    if (end==GL_WORD) return 0;
    for (u32 i=end;i<GL_WORD;++i) if (src[i]) return 0;
    for (u32 i=0;i<GL_WORD;++i) dst[i]=(char)src[i];
    return 1;
}
int gv3_bundle_checkpoint_encode(const Gv3BundleState *state, u8 *out, u32 n) {
    u8 b[GV3_BUNDLE_CHECKPOINT_BYTES];
    if (!state || !out || n!=GV3_BUNDLE_CHECKPOINT_BYTES ||
        (!state->focus.subject[0] && state->focus.label[0])) return 0;
    b[0]='G'; b[1]='V'; b[2]='B'; b[3]='C';
    bundle_put_le(b+4,1,4);
    bundle_put_le(b+8,state->turns,8);
    bundle_put_le(b+16,state->tokens,8);
    if (!bundle_pack_word(b+24,state->focus.subject) ||
        !bundle_pack_word(b+56,state->focus.label)) return 0;
    bundle_put_le(b+88,bundle_checksum(b,88),4);
    for (u32 i=0;i<n;++i) out[i]=b[i];
    return 1;
}
int gv3_bundle_checkpoint_decode(Gv3BundleState *state, const GlSense *senses, u32 ns,
                                const u8 *data, u32 n, u64 token_cap) {
    char subject[GL_WORD], label[GL_WORD];
    if (!state || !senses || ns>GL_SENSES || !data || n!=GV3_BUNDLE_CHECKPOINT_BYTES ||
        data[0]!='G' || data[1]!='V' || data[2]!='B' || data[3]!='C' ||
        bundle_get_le(data+4,4)!=1 || bundle_get_le(data+88,4)!=bundle_checksum(data,88) ||
        !bundle_unpack_word(subject,data+24) || !bundle_unpack_word(label,data+56)) return 0;
    return gv3_bundle_restore(state,senses,ns,subject,label,bundle_get_le(data+8,8),
                              bundle_get_le(data+16,8),token_cap);
}
