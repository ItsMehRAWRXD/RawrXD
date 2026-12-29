#include <stdint.h>
#include <stdio.h>
#include <math.h>
#include <assert.h>
#define ABI __attribute__((ms_abi))
typedef struct {uint32_t id; float weight;} Pick;
extern ABI int hx_route(const float*,uint32_t,uint32_t,Pick*);
extern ABI void hx_mix(float*,const float*,uint32_t,float);
extern ABI void hx_dense(float*,const float*,const float*,uint32_t,uint32_t);
typedef struct {const float *scores; const float **experts; const float *input; float *output,*scratch; Pick *picks; uint32_t n,k,in_dim,out_dim;} Job;
extern ABI int hx_forward(const Job*);
extern ABI void hx_swiglu(float*,const float*,uint32_t);
extern ABI void hx_project(float*,const float*,const float*,uint32_t,uint32_t);
int main(void){
 float g[201],u[201]; for(int i=0;i<201;i++){g[i]=(i-100)*.2f;u[i]=.75f;} hx_swiglu(g,u,201); for(int i=0;i<201;i++){double x=(i-100)*.2f;assert(fabs(g[i]-.75*x/(1+exp(-x)))<3e-6);} puts("SWIGLU=PASS 201");
 float xx[]={2,3},ww[]={1,2,3,4},ss[2];hx_project(ss,xx,ww,2,2);assert(ss[0]==8&&ss[1]==18);puts("ROUTER_PROJECTION=PASS");
 uint32_t seed=123; unsigned trials=0;
 for(unsigned t=0;t<10000;t++){
 float s[32]; Pick p[32]; unsigned n=1+t%32,k=1+(t/32)%n;
 for(unsigned i=0;i<n;i++){seed=seed*1664525u+1013904223u;s[i]=(float)(seed%101)/7-7;}
 assert(hx_route(s,n,k,p)==1); double sum=0,den=0; unsigned used=0;
 for(unsigned j=0;j<k;j++){unsigned best=32;for(unsigned i=0;i<n;i++)if(!(used&(1u<<i))&&(best==32||s[i]>s[best]))best=i;assert(p[j].id==best);used|=1u<<best;den+=exp((double)s[best]-s[p[0].id]);}
 for(unsigned j=0;j<k;j++){double ref=exp((double)s[p[j].id]-s[p[0].id])/den;assert(fabs(p[j].weight-ref)<2e-6);sum+=p[j].weight;}assert(fabs(sum-1)<2e-6);trials++;
 }
 float s[]={NAN,1};Pick p[2];assert(!hx_route(s,2,1,p));assert(!hx_route(s,2,0,p));
 float x[]={2,3},w[]={1,2,3,4},out[2]={0},mix[2]={0};hx_dense(out,x,w,2,2);assert(out[0]==8&&out[1]==18);hx_mix(mix,out,2,.25f);assert(mix[0]==2&&mix[1]==4.5f);
 float scores[]={0,0,-1},w2[]={2,0,0,2},scratch[2];const float *experts[]={w,w2,0};Pick picks[3];Job job={scores,experts,x,out,scratch,picks,3,2,2,2};assert(hx_forward(&job));assert(out[0]==6&&out[1]==12);job.k=3;assert(!hx_forward(&job));assert(out[0]==6&&out[1]==12);puts("SPARSE_FORWARD=PASS");
 printf("ROUTING_TRIALS=%u PASS\nINVALID_INPUT=PASS\nDENSE=PASS\nMIX=PASS\n",trials);
}
