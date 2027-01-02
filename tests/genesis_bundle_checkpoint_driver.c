/* Hosted executable driver ONLY. The adapter it links has no host I/O.
   Fixture dictionary is test input, not Genesis's production dictionary. */
#include "gv3_native_bundle.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

static const GlSense senses[] = {
    {"thread","material",{"sewing","needle"},2},
    {"thread","execution",{"scheduler","concurrent"},2},
    {"graph","chart",{"plot","sales"},2},
    {"graph","nodes",{"vertices","edges"},2},
    {"token","text",{"vocabulary","text"},2},
    {"token","coin",{"arcade","voucher"},2}
};
static const GlSyn aliases[]={{"fiber","thread"},{"vertex","vertices"}};
static Gv3BundleState state;
static char line[4096], out[GV3_LS_OUT_MAX], why[512];
static unsigned ns(void) { return sizeof(senses)/sizeof(senses[0]); }
static int number(const char *s,u64 *v) {
    char *end;
    if (!s || !*s || *s=='-') return 0;
    errno=0; *v=strtoull(s,&end,10);
    return !errno && !*end;
}
static void result(int rc,int index) {
    printf("%d\t%d\t%llu\t%llu\t%s\t%s\n",rc,index,state.turns,
           state.tokens,state.focus.subject,state.focus.label);
}
static void hexout(int rc) {
    printf("%d\t",rc);
    for (const unsigned char *p=(const unsigned char *)out;*p;++p)
        printf("%02x",(unsigned)*p);
    putchar('\n');
}
int main(int argc, char **argv) {
    if (argc!=2) return 2;
    while (fgets(line,sizeof line,stdin)) {
        size_t n=strlen(line);
        if (!n || line[n-1]!='\n') return 2;
        line[--n]=0;
        if (n && line[n-1]=='\r') line[--n]=0;
        if (n<2 || line[1]!='\t') return 2;
        char *arg=line+2,*p,*q,*r,*s; u64 a,b,c;
        switch (line[0]) {
        case 'C': {
            u8 b[GV3_BUNDLE_CHECKPOINT_BYTES];
            int rc=gv3_bundle_checkpoint_encode(&state,b,sizeof b);
            if (rc) {
                FILE *f=fopen(argv[1],"wb");
                if (!f) return 2;
                size_t wrote=fwrite(b,1,sizeof b,f);
                int closed=fclose(f);
                if (wrote!=sizeof b || closed) return 2;
            }
            result(rc,-1); break;
        }
        case 'L': {
            u8 b[GV3_BUNDLE_CHECKPOINT_BYTES+1];
            if (!number(arg,&a)) return 2;
            FILE *f=fopen(argv[1],"rb");
            if (!f) return 2;
            size_t got=fread(b,1,sizeof b,f);
            int err=ferror(f), closed=fclose(f);
            if (err || closed) return 2;
            result(gv3_bundle_checkpoint_decode(&state,senses,ns(),b,(u32)got,a),-1);
            break;
        }
        case 'T': {
            GlResult selected;
            p=strchr(arg,'\t'); if (!p) return 2; *p++=0;
            if (!number(arg,&a)) return 2;
            int rc=gv3_bundle_turn(&state,aliases,2,senses,ns(),p,a,&selected);
            result(rc,selected.index);
            break;
        }
        case 'R':
            p=strchr(arg,'\t'); if (!p) return 2; *p++=0;
            q=strchr(p,'\t'); if (!q) return 2; *q++=0;
            r=strchr(q,'\t'); if (!r) return 2; *r++=0;
            s=strchr(r,'\t'); if (!s) return 2; *s++=0;
            if (!number(arg,&a) || !number(p,&b) || !number(q,&c)) return 2;
            result(gv3_bundle_restore(&state,senses,ns(),r,s,a,b,c),-1);
            break;
        case 'P':
            p=strchr(arg,'\t'); if (!p) return 2; *p++=0;
            q=strchr(p,'\t'); if (!q) return 2; *q++=0;
            if (!number(arg,&a) || !number(p,&b)) return 2;
            { u64 end=0,count=0; int rc=gv3_bundle_page(q,strlen(q),a,b,&end,&count);
              printf("%d\t%llu\t%llu\n",rc,end,count); }
            break;
        case 'S':
            p=strchr(arg,'\t'); if (!p) return 2; *p++=0;
            out[0]=0; hexout(gv3_bundle_synth(p,arg,out,sizeof out)); break;
        case 'N':
            out[0]=0; hexout(gv3_bundle_synth_nl(arg,out,sizeof out,why,sizeof why)); break;
        default: return 2;
        }
    }
    return ferror(stdin) || ferror(stdout) ? 2 : 0;
}
