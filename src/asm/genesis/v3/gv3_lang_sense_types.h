#ifndef GV3_LANG_SENSE_TYPES_H
#define GV3_LANG_SENSE_TYPES_H
#define GL_WORD 32u
#define GL_SYNS 128u
#define GL_SENSES 48u
#define GL_CUES 8u
#define GL_TOKENS 96u

typedef struct { char a[GL_WORD], b[GL_WORD]; } GlSyn;
typedef struct { char word[GL_WORD], sense[GL_WORD], cue[GL_CUES][GL_WORD]; unsigned ncue; } GlSense;
typedef struct { char subject[GL_WORD], label[GL_WORD]; } GlFocus;
typedef struct { int index; unsigned cues; int changed; } GlResult;
enum { GL_UNKNOWN=0, GL_MATCH=1, GL_AMBIG=-1, GL_INVALID=-2 };

#endif
