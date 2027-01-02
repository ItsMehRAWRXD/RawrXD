/* Portable, allocation-free semantic selection for the native gv3_lang
   runtime. Scope: learned single-word lemmas, labels and lexical cues.
   Explicit subject selection and cue evidence are separate. */
#ifndef GV3_LANG_SENSES_H
#define GV3_LANG_SENSES_H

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

typedef struct {
    char word[GL_SYNS*2][GL_WORD];
    unsigned parent[GL_SYNS*2], n;
} GlMap;

static char gl_low(char c) { return c>='A' && c<='Z' ? (char)(c+32) : c; }
static int gl_equal(const char *a,const char *b) {
    while (*a && *b && gl_low(*a)==gl_low(*b)) { ++a; ++b; }
    return !*a && !*b;
}
static int gl_copy(char dst[GL_WORD],const char *src) {
    unsigned n=0;
    while (src[n]) {
        if (n+1>=GL_WORD) return 0;
        ++n;
    }
    for (unsigned i=0;i<n;++i) dst[i]=gl_low(src[i]);
    dst[n]=0;
    return 1;
}
static int gl_wordch(char c) {
    c=gl_low(c); return (c>='a' && c<='z') || (c>='0' && c<='9') || c=='_';
}
static int gl_tokens(const char *s,char t[GL_TOKENS][GL_WORD]) {
    unsigned n=0;
    while (*s) {
        unsigned j=0;
        while (*s && !gl_wordch(*s)) ++s;
        if (!*s) break;
        if (n>=GL_TOKENS) return -1;
        while (gl_wordch(*s)) {
            if (j+1>=GL_WORD) return -1;
            t[n][j++]=gl_low(*s++);
        }
        t[n++][j]=0;
    }
    return (int)n;
}
static int gl_map_id(GlMap *m,const char *word,int add) {
    for (unsigned i=0;i<m->n;++i) if (gl_equal(m->word[i],word)) return (int)i;
    if (!add || !*word || m->n>=GL_SYNS*2 || !gl_copy(m->word[m->n],word)) return -1;
    m->parent[m->n]=m->n;
    return (int)m->n++;
}
static unsigned gl_root(GlMap *m,unsigned i) {
    unsigned r=i;
    while (m->parent[r]!=r) r=m->parent[r];
    while (m->parent[i]!=i) { unsigned next=m->parent[i]; m->parent[i]=r; i=next; }
    return r;
}
static int gl_map_init(GlMap *m,const GlSyn *syn,unsigned n) {
    m->n=0;
    if (n>GL_SYNS || (n && !syn)) return 0;
    for (unsigned i=0;i<n;++i) {
        int a=gl_map_id(m,syn[i].a,1), b=gl_map_id(m,syn[i].b,1);
        if (a<0 || b<0) continue; /* invalid/empty legacy records add no equivalence */
        m->parent[gl_root(m,(unsigned)a)]=gl_root(m,(unsigned)b);
    }
    return 1;
}
static int gl_equiv(GlMap *m,const char *a,const char *b) {
    int x,y;
    if (gl_equal(a,b)) return 1;
    x=gl_map_id(m,a,0); y=gl_map_id(m,b,0);
    return x>=0 && y>=0 && gl_root(m,(unsigned)x)==gl_root(m,(unsigned)y);
}
static int gl_lemma(GlMap *m,const GlSense *s,unsigned ns,const char *w) {
    int hit=-1;
    for (unsigned i=0;i<ns;++i) if (*s[i].word && gl_equal(s[i].word,w)) return (int)i;
    for (unsigned i=0;i<ns;++i) if (*s[i].word && gl_equiv(m,s[i].word,w)) {
        if (hit>=0 && !gl_equal(s[hit].word,s[i].word)) return -2; /* alias collides */
        hit=(int)i;
    }
    return hit;
}
static int gl_has(char t[GL_TOKENS][GL_WORD],int n,GlMap *m,const char *w) {
    for (int i=0;i<n;++i) if (gl_equiv(m,t[i],w)) return 1;
    return 0;
}
static unsigned gl_score(const GlSense *s,char t[GL_TOKENS][GL_WORD],int n,GlMap *m) {
    unsigned score=0,nc=s->ncue<GL_CUES ? s->ncue : GL_CUES;
    for (unsigned i=0;i<nc;++i) {
        int dup=0;
        if (!*s->cue[i] || gl_equiv(m,s->word,s->cue[i])) continue;
        for (unsigned j=0;j<i;++j) if (gl_equiv(m,s->cue[j],s->cue[i])) { dup=1; break; }
        if (!dup && gl_has(t,n,m,s->cue[i])) ++score;
    }
    /* A learned label is also usable when the user names that meaning.
       Only a literal token match counts, and never twice when also a cue. */
    if (!gl_equiv(m,s->word,s->sense)) {
        int seen=0, named=0;
        for (unsigned i=0;i<nc;++i)
            if (gl_equiv(m,s->cue[i],s->sense)) { seen=1; break; }
        for (int i=0;i<n;++i) if (gl_equal(t[i],s->sense)) { named=1; break; }
        if (!seen && named) ++score;
    }
    return score;
}
static int gl_focus_same(const GlFocus *a,const GlFocus *b) {
    return gl_equal(a->subject,b->subject) && gl_equal(a->label,b->label);
}
/* Restore only a learned subject and (if present) its learned label. */
static int gl_focus_restore(GlFocus *focus,const GlSense *s,unsigned ns,
                            const char *subject,const char *label) {
    if (!focus || !s || ns>GL_SENSES || !subject || !label) return 0;
    for (unsigned i=0;i<ns;++i) {
        if (gl_equal(s[i].word,subject) && (!*label || gl_equal(s[i].sense,label))) {
            GlFocus next={{0},{0}};
            if (!gl_copy(next.subject,s[i].word) || !gl_copy(next.label,label)) return 0;
            *focus=next; return 1;
        }
    }
    return 0;
}
static void gl_set(GlFocus *f,const char *sub,const char *label) {
    gl_copy(f->subject,sub); gl_copy(f->label,label);
}
static int gl_is(char t[GL_TOKENS][GL_WORD],int n,int i,const char *w) {
    return i<n && gl_equal(t[i],w);
}
/* Anaphoric questions ask about the established sense, not a new lemma.
   These are bounded English constructions, not a general pronoun parser.
   Pure explanation and pronoun questions may mention secondary cue words. */
static int gl_pronoun(char t[GL_TOKENS][GL_WORD],int n,int i) {
    return gl_is(t,n,i,"it") || gl_is(t,n,i,"that") || gl_is(t,n,i,"this") ||
           gl_is(t,n,i,"they");
}
static int gl_anaphora(char t[GL_TOKENS][GL_WORD],int n,int p) {
    int aux;
    if ((gl_is(t,n,p,"what") || gl_is(t,n,p,"how") || gl_is(t,n,p,"why") ||
         gl_is(t,n,p,"where") || gl_is(t,n,p,"when")) && p+2<n) {
        aux=gl_is(t,n,p+1,"is") || gl_is(t,n,p+1,"are") ||
            gl_is(t,n,p+1,"does") || gl_is(t,n,p+1,"do") ||
            gl_is(t,n,p+1,"can") || gl_is(t,n,p+1,"could") ||
            gl_is(t,n,p+1,"would") || gl_is(t,n,p+1,"was");
        if (aux && gl_pronoun(t,n,p+2)) return 1;
    }
    return (p+1==n && (gl_is(t,n,p,"why") || gl_is(t,n,p,"how") ||
                       gl_is(t,n,p,"elaborate"))) ||
           (p+2==n && ((gl_is(t,n,p,"how") && gl_is(t,n,p+1,"so")) ||
                       (gl_is(t,n,p,"go") && gl_is(t,n,p+1,"on")) ||
                       (gl_is(t,n,p,"explain") && gl_is(t,n,p+1,"more"))));
}
static int gl_select(const GlSyn *syn,unsigned nsy,const GlSense *s,unsigned ns,
                     const char *text,GlFocus *focus,GlResult *out) {
    GlMap map;
    char t[GL_TOKENS][GL_WORD];
    GlFocus old,next;
    int n,p=0,topic=-1,forced=0,follow=0,explain=0,anaphora=0,correction=0,best=-1,tie=0;
    unsigned best_score=0;
    if (!out) return GL_INVALID;
    out->index=-1; out->cues=0; out->changed=0;
    if (!s || ns>GL_SENSES || !text || !focus || !gl_map_init(&map,syn,nsy)) return GL_INVALID;
    old=*focus; next=*focus;
    n=gl_tokens(text,t);
    if (n<1) return n<0 ? GL_INVALID : GL_UNKNOWN;
    if (gl_is(t,n,p,"please")) ++p;
    if (p>=n) return GL_UNKNOWN;
    /* Do not let an introductory conjunction conceal an explicit question.
       Leave "and in ..." / "and for ..." as domain follow-ups. */
    if ((gl_is(t,n,p,"now") || gl_is(t,n,p,"and")) &&
        (gl_is(t,n,p+1,"what") || gl_is(t,n,p+1,"how") ||
         gl_is(t,n,p+1,"why") || gl_is(t,n,p+1,"explain") ||
         gl_is(t,n,p+1,"tell") || gl_is(t,n,p+1,"define"))) ++p;
    /* Only a syntactically named topic overrides active discourse. */
    if (gl_anaphora(t,n,p)) {
        follow=1; anaphora=1;
    } else if (gl_is(t,n,p,"define") && p+1<n) {
        forced=1; topic=gl_lemma(&map,s,ns,t[p+1]);
    } else if (gl_is(t,n,p,"what") && gl_is(t,n,p+1,"does") && p+3<n &&
               gl_is(t,n,p+3,"mean")) {
        forced=1; topic=gl_lemma(&map,s,ns,t[p+2]);
    } else if (gl_is(t,n,p,"what") && gl_is(t,n,p+1,"is") && p+2<n) {
        int j=p+2;
        if (gl_is(t,n,j,"a") || gl_is(t,n,j,"an") || gl_is(t,n,j,"the")) ++j;
        if (j<n && !gl_is(t,n,j,"it") && !gl_is(t,n,j,"that")) {
            forced=1; topic=gl_lemma(&map,s,ns,t[j]);
        }
    } else if (gl_is(t,n,p,"tell") && gl_is(t,n,p+1,"me") &&
               gl_is(t,n,p+2,"what") && p+4<n &&
               (gl_is(t,n,p+4,"means") || gl_is(t,n,p+4,"mean"))) {
        forced=1; topic=gl_lemma(&map,s,ns,t[p+3]);
    } else if (gl_is(t,n,p,"tell") && gl_is(t,n,p+1,"me") && gl_is(t,n,p+2,"about") && p+3<n) {
        forced=1; topic=gl_lemma(&map,s,ns,t[p+3]);
    } else if (gl_is(t,n,p,"what") && gl_is(t,n,p+1,"about")) {
        int j=p+2;
        follow=1;
        if (gl_is(t,n,j,"a") || gl_is(t,n,j,"an") || gl_is(t,n,j,"the")) ++j;
        if (j<n && (j+1==n || gl_is(t,n,j+1,"in") || gl_is(t,n,j+1,"with") ||
                    gl_is(t,n,j+1,"for") || gl_is(t,n,j+1,"of")) && !gl_is(t,n,j,"in") &&
                    !gl_is(t,n,j,"with") && !gl_is(t,n,j,"it")) {
            int named=gl_lemma(&map,s,ns,t[j]);
            if (named>=0) { forced=1; topic=named; }
        }
    } else if (gl_is(t,n,p,"and") || gl_is(t,n,p,"in") || gl_is(t,n,p,"with") ||
               (gl_is(t,n,p,"how") && gl_is(t,n,p+1,"does") && gl_is(t,n,p+2,"it"))) {
        follow=1;
    } else if (gl_is(t,n,p,"no") || (gl_is(t,n,p,"i") && gl_is(t,n,p+1,"meant"))) {
        int j=p;
        follow=1; correction=1;
        if (gl_is(t,n,j,"no")) ++j;
        if (gl_is(t,n,j,"i") && gl_is(t,n,j+1,"meant")) {
            j+=2;
            if (gl_is(t,n,j,"a") || gl_is(t,n,j,"an") || gl_is(t,n,j,"the")) ++j;
            if (j<n && (j+1==n || gl_is(t,n,j+1,"in") || gl_is(t,n,j+1,"with"))) {
                int named=gl_lemma(&map,s,ns,t[j]);
                if (named>=0) { forced=1; topic=named; }
            }
        }
    } else if ((gl_is(t,n,p,"explain") &&
                (gl_is(t,n,p+1,"that") || gl_is(t,n,p+1,"it"))) ||
               (gl_is(t,n,p,"tell") && gl_is(t,n,p+1,"me") && gl_is(t,n,p+2,"more"))) {
        follow=1; explain=1;
    } else if (gl_is(t,n,p,"explain") && p+1<n) {
        int j=p+1;
        if (gl_is(t,n,j,"a") || gl_is(t,n,j,"an") || gl_is(t,n,j,"the")) ++j;
        if (j<n) {
            forced=1; topic=gl_lemma(&map,s,ns,t[j]);
        }
    }
    if (forced) {
        if (topic<0) { gl_set(&next,"",""); goto done; }
        if (correction || !gl_equal(next.subject,s[topic].word)) gl_set(&next,s[topic].word,"");
    } else if (follow) {
        if (!next.subject[0]) goto done;
        topic=gl_lemma(&map,s,ns,next.subject);
        if (topic<0) goto done;
        if (correction) next.label[0]=0;
    }
    /* Pure explanatory ellipsis is not new evidence. A cue named
       "meaning" or "more" must not hijack a follow-up about the active sense. */
    if ((explain || anaphora) && topic>=0 && next.label[0]) {
        int pure=1;
        for (int i=p;!anaphora && i<n;++i) {
            if (!gl_is(t,n,i,"explain") && !gl_is(t,n,i,"that") &&
                !gl_is(t,n,i,"it") && !gl_is(t,n,i,"meaning") &&
                !gl_is(t,n,i,"more") && !gl_is(t,n,i,"tell") &&
                !gl_is(t,n,i,"me") && !gl_is(t,n,i,"please") &&
                !gl_is(t,n,i,"in") && !gl_is(t,n,i,"detail")) { pure=0; break; }
        }
        if (pure) for (unsigned i=0;i<ns;++i) {
            if (gl_equal(s[i].word,s[topic].word) && gl_equal(s[i].sense,next.label)) {
                out->index=(int)i; goto done;
            }
        }
    }
    if (anaphora) goto done; /* no verified antecedent: abstain */
    /* A named/follow-up topic is a hard filter. A fresh sentence may
       contain several lemmas; all compete, but a tie is an abstention. */
    for (unsigned i=0;i<ns;++i) {
        unsigned score;
        if (!*s[i].word || !*s[i].sense) continue;
        if (topic>=0) { if (!gl_equal(s[i].word,s[topic].word)) continue; }
        else if (!gl_has(t+p,n-p,&map,s[i].word)) continue;
        score=gl_score(&s[i],t+p,n-p,&map);
        if (score>best_score) { best=(int)i; best_score=score; tie=0; }
        else if (score && score==best_score && best>=0 &&
                 (!gl_equal(s[best].word,s[i].word) || !gl_equal(s[best].sense,s[i].sense))) tie=1;
    }
    if (best>=0 && !tie) {
        gl_set(&next,s[best].word,s[best].sense);
        out->index=best; out->cues=best_score;
    } else if (forced) next.label[0]=0;
done:
    *focus=next; out->changed=!gl_focus_same(&old,&next);
    if (out->index>=0) return GL_MATCH;
    if (tie || topic>=0 || (forced && topic==-2)) return GL_AMBIG;
    return GL_UNKNOWN;
}
#endif
