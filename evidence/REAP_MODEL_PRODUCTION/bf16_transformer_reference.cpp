// Independent CPU transformer reference (batch 053-082). Pointer-free, independent
// math (RMSNorm/RoPE/GQA-softmax/SwiGLU) using ONLY the verified bit-shift BF16
// oracle for weight decode. Derives config from the REAP manifest. Produces logits
// + argmax for a fixed teacher-forced token sequence. No production transformer code.
//
// Batch 068-082 corrections:
//  - FIX: manifest metadata values are JSON *strings* (e.g. "22"); the previous
//    `int nL = md["llama.block_count"]` threw nlohmann type_error.302 -> terminate
//    -> Windows fast-fail 0xC0000409. Now parsed via jint/jdbl (string or number).
//  - Geometry audit (E/H/KV/headDim/FF/L/rope) validated against source metadata.
//  - Checked KV cache indexing (position-major, per-layer): index = pos*kvStride +
//    kvHead*headDim + dim, with explicit operation/layer/position diagnostics.
//  - Overflow-safe element-count math; per-tensor weight cache (no per-token reload).
//  - LM head resolved from GGUF "output.weight" (tied fallback preserved).
//  - Optional activation capture (REF_CAPTURE=<dir>) for the production differential.
#include "deep2/ReapTransformedWriter.hpp"
#include "ggml.h"
#include <nlohmann/json.hpp>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <charconv>
#include <cmath>
#include <vector>
#include <string>
#include <fstream>
#include <map>
#include <algorithm>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#pragma comment(lib,"psapi.lib")
#endif

using namespace Deep2::ReapTransform;
using json=nlohmann::json;

static float bf16o(uint16_t h){ uint32_t u=(uint32_t)h<<16; float f; std::memcpy(&f,&u,4); return f; }
static std::vector<uint8_t> rr(const std::string&p,uint64_t o,uint64_t n){
    std::ifstream in(p,std::ios::binary);
    if(!in){ std::printf("FATAL read open %s\n",p.c_str()); std::exit(4); }
    in.seekg((std::streamoff)o);
    std::vector<uint8_t>b((size_t)n);
    in.read((char*)b.data(),(std::streamsize)n);
    if((uint64_t)in.gcount()!=n){ std::printf("FATAL read short %s off=%llu n=%llu got=%lld\n",p.c_str(),(unsigned long long)o,(unsigned long long)n,(long long)in.gcount()); std::exit(4); }
    return b;
}

// ---------------------------------------------------------------------------
// Strict metadata scalar parsing lives in ref_metadata.hpp (shared with fixtures).
// ---------------------------------------------------------------------------
#include "ref_metadata.hpp"
static constexpr const char* META_CTX = "load";

// Fail-closed checked access. Reports operation, layer, token position, requested
// index, available elements and tensor identity, then exits (never fast-fails).
[[noreturn]] static void chkFail(const char* op,int layer,int pos,uint64_t idx,uint64_t avail,const char* who){
    std::printf("REF_CHECK_FAIL op=%s layer=%d pos=%d idx=%llu avail=%llu tensor=%s\n",
        op,layer,pos,(unsigned long long)idx,(unsigned long long)avail,who);
    std::fflush(stdout);
    std::exit(5);
}
static inline float chkGet(const std::vector<float>& v,uint64_t idx,const char* op,int layer,int pos,const char* who){
    if(idx>=v.size()) chkFail(op,layer,pos,idx,(uint64_t)v.size(),who);
    return v[(size_t)idx];
}

struct Ref {
    std::string gguf; std::vector<SrcTensor> T; uint64_t ds=0;
    int nL=0,nH=0,nKV=0,nE=0,nFF=0,ropeDim=0; double eps=1e-5, freqBase=10000.0; int bos=1;
    std::vector<uint16_t> vocab; int nV=0;
    std::string capDir; bool cap=false; uint64_t capCount=0;
    std::map<std::string,std::vector<float>> wcache;
    // Bounded weight cache (batch 074 memory correction): never materialize the
    // full model. Budget in bytes (REF_WCACHE_MB, default 1024). On overflow the
    // cache is evicted (bounded policy) and the tensor is reloaded on demand.
    uint64_t wcacheBudget=0, wcacheBytes=0, wcachePeak=0;
    uint64_t kvPeak=0, kvBytesCur=0;
    uint64_t wEvictions=0;

    const SrcTensor* find(const std::string&n){ for(auto&t:T) if(t.name==n) return &t; return nullptr; }

    std::vector<float> W(const std::string&n,uint64_t cnt){
        auto it=wcache.find(n); if(it!=wcache.end()) return it->second;
        const SrcTensor* t=find(n);
        if(!t){ std::printf("REF_WARN missing tensor %s\n",n.c_str()); return {}; }
        // Overflow-safe byte count.
        uint64_t needBytes=0;
        if(cnt!=0 && cnt > (~0ull)/sizeof(float)){ std::printf("REF_ALLOC_FAIL tensor %s cnt overflow\n",n.c_str()); std::exit(8); }
        needBytes=(uint64_t)cnt*sizeof(float);
        if(t->sizeBytes < cnt*(t->type==0?4:2)){
            std::printf("REF_WARN tensor %s too small: sizeBytes=%llu need>=%llu\n",n.c_str(),
                (unsigned long long)t->sizeBytes,(unsigned long long)(cnt*(t->type==0?4:2)));
        }
        // Bounded-memory enforcement: evict before exceeding budget.
        if(wcacheBudget>0 && wcacheBytes+needBytes > wcacheBudget && !wcache.empty()){
            wcache.clear(); wcacheBytes=0; ++wEvictions;
        }
        std::vector<float> w(cnt);
        if(t->type==0){ auto raw=rr(gguf,ds+t->relOffset,cnt*4); std::memcpy(w.data(),raw.data(),cnt*4); }
        else { auto raw=rr(gguf,ds+t->relOffset,cnt*2); for(uint64_t i=0;i<cnt;++i){uint16_t h=(uint16_t)(raw[i*2]|(raw[i*2+1]<<8)); w[i]=bf16o(h);} }
        wcache.emplace(n,w);
        wcacheBytes+=needBytes; if(wcacheBytes>wcachePeak) wcachePeak=wcacheBytes;
        return w;
    }

    void load(const std::string& g,const std::string& manifest){
        gguf=g; std::string err; uint64_t al=0,pf=0;
        if(!parseSource(g,T,ds,al,err,pf)){std::printf("REF_PARSE_FAIL %s\n",err.c_str());std::exit(1);}
        std::ifstream mi(manifest); if(!mi){std::printf("REF_MANIFEST_OPEN_FAIL %s\n",manifest.c_str());std::exit(1);} json m; mi>>m; auto md=m["metadata"];
        nL=(int)refJint(md,"llama.block_count","load",true);
        nH=(int)refJint(md,"llama.attention.head_count","load",true);
        nKV=(int)refJint(md,"llama.attention.head_count_kv","load",true);
        nE=(int)refJint(md,"llama.embedding_length","load",true);
        nFF=(int)refJint(md,"llama.feed_forward_length","load",true);
        ropeDim=(int)refJint(md,"llama.rope.dimension_count","load",true);
        freqBase=refJdbl(md,"llama.rope.freq_base","load",true,10000.0);
        eps=refJdbl(md,"llama.attention.layer_norm_rms_epsilon","load",true,1e-5);
        if(md.contains("tokenizer.ggml.bos_token_id")) bos=(int)refJint(md,"tokenizer.ggml.bos_token_id","load",false,1);
        // Reject negative dimensions explicitly.
        if(nL<0||nH<0||nKV<0||nE<0||nFF<0||ropeDim<0) refMetaFail("dimension","load","negative_dimension");
        const SrcTensor* te=find("token_embd.weight");
        if(!te){ std::printf("REF_NO_TOKEN_EMBD\n"); std::exit(1); }
        // GGUF stores shape ne0=row length (embedding dim), ne1=vocab. token_embd is
        // [nE, nV] row-major, so vocab = shape[1] (NOT shape[0]).
        if(te->shape.size()<2){ std::printf("REF_EMB_SHAPE_FAIL dims=%zu\n",te->shape.size()); std::exit(1); }
        if((int)te->shape[0]!=nE) std::printf("REF_WARN token_embd ne0=%lld != E=%d\n",(long long)te->shape[0],nE);
        nV=(int)te->shape[1];
        if(nV<=0) refMetaFail("vocab","load","nonpositive");
        const char* cd=std::getenv("REF_CAPTURE"); if(cd&&*cd){ capDir=cd; cap=true; }
        { const char* mb=std::getenv("REF_WCACHE_MB"); long long v=mb?std::atoll(mb):1024; if(v<0) v=0; wcacheBudget=(uint64_t)v*1024ull*1024ull; }
        geometryAudit();
    }

    void geometryAudit(){
        // Validate the full tensor geometry contract against authoritative metadata.
        int hd = (nH>0)? nE/nH : 0;
        int groups = (nKV>0)? nH/nKV : 0;
        int kvW = nKV*hd;
        bool ok=true;
        if(nE<=0||nH<=0||nKV<=0||nL<=0||nFF<=0){ ok=false; }
        if(nE % nH != 0){ ok=false; std::printf("REF_GEOM_FAIL E%%H=%d\n",nE%nH); }
        if(nH % nKV != 0){ ok=false; std::printf("REF_GEOM_FAIL H%%KV=%d\n",nH%nKV); }
        if(ropeDim<=0 || ropeDim%2!=0 || ropeDim>hd){ ok=false; std::printf("REF_GEOM_FAIL ropeDim=%d headDim=%d\n",ropeDim,hd); }
        std::printf("REF_GEOM E=%d H=%d KV=%d headDim=%d groups=%d kvWidth=%d FF=%d L=%d ropeDim=%d eps=%g freq=%g bos=%d vocab=%d\n",
            nE,nH,nKV,hd,groups,kvW,nFF,nL,ropeDim,eps,freqBase,bos,nV);
        if(!ok){ std::printf("REF_GEOMETRY_AUDIT_FAIL\n"); std::exit(6); }
        std::printf("REF_GEOMETRY_AUDIT_PASS\n"); std::fflush(stdout);
    }

    std::vector<float> rmsnorm(const std::vector<float>&x,const std::string&wn){
        int d=(int)x.size(); auto w=W(wn,(uint64_t)d);
        if((int)w.size()!=d){ std::printf("REF_NORM_SIZE_FAIL %s w=%zu d=%d\n",wn.c_str(),w.size(),d); std::exit(6); }
        double ss=0; for(float v:x) ss+=(double)v*v; double r=1.0/std::sqrt(ss/d+eps);
        std::vector<float> y(d); for(int i=0;i<d;++i) y[i]=(float)(x[i]*r*w[i]); return y;
    }

    // in-place interleaved RoPE on a [nHeads*headDim] buffer for position pos
    void rope(std::vector<float>&q,int nHeads,int pos,const char* who,int layer){
        int hd=(int)q.size()/nHeads;
        if(ropeDim>hd){ chkFail("rope_dim>headDim",layer,pos,(uint64_t)ropeDim,(uint64_t)hd,who); }
        for(int h=0;h<nHeads;++h) for(int i=0;i<ropeDim;i+=2){
            uint64_t i0=(uint64_t)h*hd+i, i1=i0+1;
            if(i1>=q.size()) chkFail("rope_index",layer,pos,i1,(uint64_t)q.size(),who);
            double th=(double)pos/std::pow(freqBase,(double)i/ropeDim); double c=std::cos(th),s=std::sin(th);
            float a=q[(size_t)i0],b=q[(size_t)i1]; q[(size_t)i0]=(float)(a*c-b*s); q[(size_t)i1]=(float)(a*s+b*c);
        }
    }

    void capWrite(const std::string& name,const std::vector<float>& v){
        if(!cap) return;
        std::ofstream o(capDir+"/"+name+".bin",std::ios::binary);
        o.write((const char*)v.data(),(std::streamsize)(v.size()*sizeof(float)));
        ++capCount;
    }

    std::vector<float> forward(const std::vector<int>& toks){
        int hd=nE/nH;          // head_dim = 64
        int groups=nH/nKV;     // query heads per KV head = 8
        int kvW=nKV*hd;        // KV projection width = 256
        int seq=(int)toks.size();
        // Sequence capacity check (context length from manifest is 2048; guard 4096).
        const int maxSeq=4096;
        if(seq>maxSeq){ chkFail("seq_capacity",-1,seq,(uint64_t)seq,(uint64_t)maxSeq,"tokens"); }
        auto emb=W("token_embd.weight",(uint64_t)nV*nE);
        if(emb.empty()){ std::printf("REF_EMB_FAIL\n"); std::exit(6); }
        std::vector<std::vector<float>> K(nL),V(nL); // per-layer cache, grows by kvW per token
        std::vector<float> h(nE);
        for(int t=0;t<seq;++t){
            int tok=toks[t];
            if(tok<0||tok>=nV) chkFail("token_id",-1,t,(uint64_t)tok,(uint64_t)nV,"token_embd");
            for(int i=0;i<nE;++i) h[i]=emb[(uint64_t)tok*nE+i];
            if(cap){ char b[64]; std::snprintf(b,sizeof b,"t%d_embed",t); capWrite(b,h); }
            for(int l=0;l<nL;++l){
                std::string pfx="blk."+std::to_string(l)+".";
                auto x=rmsnorm(h,pfx+"attn_norm.weight");
                if(cap){ char b[64]; std::snprintf(b,sizeof b,"t%d_l%d_attn_norm",t,l); capWrite(b,x); }
                // Q [nH*hd=nE], K [nKV*hd=kvW], V [nKV*hd=kvW]
                auto q=W(pfx+"attn_q.weight",(uint64_t)nE*nE);
                auto kw=W(pfx+"attn_k.weight",(uint64_t)nE*kvW);
                auto vw=W(pfx+"attn_v.weight",(uint64_t)nE*kvW);
                if((int)q.size()!=nE*nE||(int)kw.size()!=nE*kvW||(int)vw.size()!=nE*kvW){
                    std::printf("REF_QKV_SIZE_FAIL l=%d q=%zu kw=%zu vw=%zu\n",l,q.size(),kw.size(),vw.size()); std::exit(6);
                }
                std::vector<float> Q(nE,0),Kcur(kvW,0),Vcur(kvW,0);
                for(int r=0;r<nE;++r){ double a=0; const float* qr=&q[(size_t)r*nE]; for(int cc=0;cc<nE;++cc)a+=(double)qr[cc]*x[cc]; Q[r]=(float)a; }
                for(int r=0;r<kvW;++r){ double a=0,b=0; const float* kr=&kw[(size_t)r*nE]; const float* vr=&vw[(size_t)r*nE]; for(int cc=0;cc<nE;++cc){a+=(double)kr[cc]*x[cc]; b+=(double)vr[cc]*x[cc];} Kcur[r]=(float)a; Vcur[r]=(float)b; }
                if(cap){ char b[64]; std::snprintf(b,sizeof b,"t%d_l%d_Q",t,l); capWrite(b,Q); std::snprintf(b,sizeof b,"t%d_l%d_K",t,l); capWrite(b,Kcur); std::snprintf(b,sizeof b,"t%d_l%d_V",t,l); capWrite(b,Vcur); }
                rope(Q,nH,t,"Q",l); rope(Kcur,nKV,t,"K",l);
                // append to per-layer cache (position-major)
                K[l].insert(K[l].end(),Kcur.begin(),Kcur.end());
                V[l].insert(V[l].end(),Vcur.begin(),Vcur.end());
                // KV resident accounting (weights + KV tracked separately).
                kvBytesCur=(uint64_t)(K[l].size()+V[l].size())*sizeof(float);
                if(kvBytesCur>kvPeak) kvPeak=kvBytesCur;
                std::vector<float> attn(nE,0);
                for(int hh=0;hh<nH;++hh){
                    int kvh=hh/groups; // GQA: 32 query heads -> 4 KV heads (8 per head)
                    std::vector<float> sc(t+1);
                    for(int u=0;u<=t;++u){
                        double dot=0;
                        for(int d=0;d<hd;++d){
                            uint64_t idx=(uint64_t)u*kvW + (uint64_t)kvh*hd + d; // = 256u+64kvh+d
                            double kv=chkGet(K[l],idx,"attn_score_K",l,t,"Kcache");
                            dot+=(double)Q[hh*hd+d]*kv;
                        }
                        sc[u]=(float)(dot/std::sqrt((double)hd));
                    }
                    double mx=-1e30; for(float s:sc) mx=std::max(mx,(double)s); double sum=0; for(float&s:sc){s=(float)std::exp(s-mx);sum+=s;} for(float&s:sc)s/=(float)sum;
                    for(int d=0;d<hd;++d){
                        double acc=0;
                        for(int u=0;u<=t;++u){
                            uint64_t idx=(uint64_t)u*kvW + (uint64_t)kvh*hd + d;
                            double vv=chkGet(V[l],idx,"attn_value_V",l,t,"Vcache");
                            acc+=(double)sc[u]*vv;
                        }
                        attn[hh*hd+d]=(float)acc;
                    }
                }
                if(cap){ char b[64]; std::snprintf(b,sizeof b,"t%d_l%d_attn",t,l); capWrite(b,attn); }
                auto ow=W(pfx+"attn_output.weight",(uint64_t)nE*nE);
                std::vector<float> proj(nE,0); for(int r=0;r<nE;++r){double a=0;const float* o=&ow[(size_t)r*nE];for(int c=0;c<nE;++c)a+=(double)o[c]*attn[c]; proj[r]=(float)a;}
                for(int i=0;i<nE;++i) h[i]+=proj[i];
                if(cap){ char b[64]; std::snprintf(b,sizeof b,"t%d_l%d_proj",t,l); capWrite(b,proj); }
                auto x2=rmsnorm(h,pfx+"ffn_norm.weight");
                auto g=W(pfx+"ffn_gate.weight",(uint64_t)nFF*nE), up=W(pfx+"ffn_up.weight",(uint64_t)nFF*nE), dn=W(pfx+"ffn_down.weight",(uint64_t)nE*nFF);
                std::vector<float> mid(nFF);
                for(int r=0;r<nFF;++r){double a=0,b=0;const float* gr=&g[(size_t)r*nE];const float* ur=&up[(size_t)r*nE];for(int c=0;c<nE;++c){a+=(double)gr[c]*x2[c]; b+=(double)ur[c]*x2[c];} float gv=(float)a; float silu=(float)(gv/(1.0+std::exp(-(double)gv))); mid[r]=silu*(float)b;}
                std::vector<float> ff(nE,0); for(int r=0;r<nE;++r){double a=0;const float* dr=&dn[(size_t)r*nFF];for(int c=0;c<nFF;++c)a+=(double)dr[c]*mid[c]; ff[r]=(float)a;}
                for(int i=0;i<nE;++i) h[i]+=ff[i];
                if(cap){ char b[64]; std::snprintf(b,sizeof b,"t%d_l%d_ff",t,l); capWrite(b,ff); std::snprintf(b,sizeof b,"t%d_l%d_h",t,l); capWrite(b,h); }
            }
            if(cap){ char b[64]; std::snprintf(b,sizeof b,"t%d_final_h",t); capWrite(b,h); }
        }
        auto xf=rmsnorm(h,"output_norm.weight");
        // LM head: GGUF names it "output.weight"; "lm_head.weight" is a HF alias. Tied fallback.
        auto lm=W("output.weight",(uint64_t)nV*nE);
        if(lm.empty()) lm=W("lm_head.weight",(uint64_t)nV*nE);
        if(lm.empty()){ std::printf("REF_WARN lm head missing; tied to token_embd\n"); lm=emb; }
        if((int)lm.size()!=nV*nE){ std::printf("REF_LM_SIZE_FAIL lm=%zu want=%d\n",lm.size(),nV*nE); std::exit(6); }
        std::vector<float> z(nV);
        for(int v=0;v<nV;++v){double a=0;const float* l=&lm[(size_t)v*nE];for(int c=0;c<nE;++c)a+=(double)l[c]*xf[c]; z[v]=(float)a;}
        if(cap){ capWrite("final_norm",xf); capWrite("logits",z);
            // Capture completeness receipt: per position we emit embed(1)+per layer
            // (attn_norm,Q,K,V,attn,proj,ff,h = 8) + final_h(1) = 8*nL+2 per position,
            // plus final_norm+logits (2).
            uint64_t perPos=(uint64_t)(8*nL+2);
            uint64_t expected=perPos*(uint64_t)seq + 2;
            std::printf("REF_CAPTURE_COMPLETENESS positions=%d per_position=%llu expected=%llu actual=%llu %s\n",
                seq,(unsigned long long)perPos,(unsigned long long)expected,
                (unsigned long long)capCount, capCount==expected?"PASS":"FAIL");
        }
        // Memory receipt: separate accounting for weights / KV / capture.
        std::printf("REF_MEM weights_peak=%llu kv_peak=%llu wcache_budget=%llu evictions=%llu cap=%d\n",
            (unsigned long long)wcachePeak,(unsigned long long)kvPeak,
            (unsigned long long)wcacheBudget,(unsigned long long)wEvictions,(int)cap);
#ifdef _WIN32
        {
            PROCESS_MEMORY_COUNTERS_EX pmc; if(GetProcessMemoryInfo(GetCurrentProcess(),(PROCESS_MEMORY_COUNTERS*)&pmc,sizeof pmc)){
                std::printf("REF_TOTALMEM peak_working_set=%llu working_set=%llu private=%llu\n",
                    (unsigned long long)pmc.PeakWorkingSetSize,(unsigned long long)pmc.WorkingSetSize,
                    (unsigned long long)pmc.PrivateUsage);
            }
        }
#endif
        std::fflush(stdout);
        return z;
    }
};

int main(int argc,char**argv){
    if(argc<4){ std::printf("usage: bf16_transformer_reference <bf16.gguf> <manifest.json> <tok,ids,...>\n"); return 2; }
    Ref r; r.load(argv[1],argv[2]);
    std::printf("config L=%d H=%d KV=%d E=%d FF=%d rope=%d eps=%g freq=%g bos=%d vocab=%d\n",r.nL,r.nH,r.nKV,r.nE,r.nFF,r.ropeDim,r.eps,r.freqBase,r.bos,r.nV);
    std::fflush(stdout);
    std::vector<int> toks;
    { std::string s=argv[3]; size_t p=0; while(p<s.size()){ size_t q=s.find(',',p); std::string t=s.substr(p,q==std::string::npos?std::string::npos:q-p); if(!t.empty()){ try{ toks.push_back(std::stoi(t)); }catch(...){ std::printf("REF_TOK_PARSE_FAIL '%s'\n",t.c_str()); return 2; } } p=(q==std::string::npos)?s.size():q+1; } }
    if(toks.empty()){ std::printf("REF_NO_TOKENS\n"); return 2; }
    auto z=r.forward(toks);
    int best=0; for(int i=1;i<(int)z.size();++i) if(z[i]>z[best])best=i;
    std::printf("argmax=%d logit=%.6g\n",best,z[best]);
    std::printf("top5:"); std::vector<int> idx(z.size()); for(int i=0;i<(int)z.size();++i)idx[i]=i; std::sort(idx.begin(),idx.end(),[&](int a,int b){return z[a]>z[b];}); for(int i=0;i<5;++i)std::printf(" %d(%.4g)",idx[i],z[idx[i]]); std::printf("\n");
    std::printf("REF_DONE\n");
    return 0;
}