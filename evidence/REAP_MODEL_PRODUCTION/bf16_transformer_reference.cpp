// Independent CPU transformer reference (batch 053-064). Pointer-free, independent
// math (RMSNorm/RoPE/GQA-softmax/SwiGLU) using ONLY the verified bit-shift BF16
// oracle for weight decode. Derives config from the REAP manifest. Produces logits
// + argmax for a fixed teacher-forced token sequence. No production transformer code.
#include "deep2/ReapTransformedWriter.hpp"
#include "ggml.h"
#include <nlohmann/json.hpp>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cmath>
#include <vector>
#include <string>
#include <fstream>
#include <algorithm>

using namespace Deep2::ReapTransform;
using json=nlohmann::json;
static float bf16o(uint16_t h){ uint32_t u=(uint32_t)h<<16; float f; std::memcpy(&f,&u,4); return f; }
static std::vector<uint8_t> rr(const std::string&p,uint64_t o,uint64_t n){ std::ifstream in(p,std::ios::binary); in.seekg((std::streamoff)o); std::vector<uint8_t>b((size_t)n); in.read((char*)b.data(),(std::streamsize)n); return b; }

struct Ref {
    std::string gguf; std::vector<SrcTensor> T; uint64_t ds=0;
    int nL=0,nH=0,nKV=0,nE=0,nFF=0,ropeDim=0; double eps=1e-5, freqBase=10000.0; int bos=1;
    std::vector<uint16_t> vocab; int nV=0;
    const SrcTensor* find(const std::string&n){ for(auto&t:T) if(t.name==n) return &t; return nullptr; }
    std::vector<float> W(const std::string&n,uint64_t cnt){ const SrcTensor* t=find(n); if(!t){std::printf("missing %s\n",n.c_str());return{};} 
        if(t->type==0){ auto raw=rr(gguf,ds+t->relOffset,cnt*4); std::vector<float> w(cnt); std::memcpy(w.data(),raw.data(),cnt*4); return w; }
        auto raw=rr(gguf,ds+t->relOffset,cnt*2); std::vector<float> w(cnt); for(uint64_t i=0;i<cnt;++i){uint16_t h=(uint16_t)(raw[i*2]|(raw[i*2+1]<<8)); w[i]=bf16o(h);} return w; }
    void load(const std::string& g,const std::string& manifest){
        gguf=g; std::string err; uint64_t al=0,pf=0; if(!parseSource(g,T,ds,al,err,pf)){std::printf("parse %s\n",err.c_str());std::exit(1);} 
        std::ifstream mi(manifest); json m; mi>>m; auto md=m["metadata"];
        nL=md["llama.block_count"]; nH=md["llama.attention.head_count"]; nKV=md["llama.attention.head_count_kv"];
        nE=md["llama.embedding_length"]; nFF=md["llama.feed_forward_length"]; ropeDim=md["llama.rope.dimension_count"];
        freqBase=std::stod(std::string(md["llama.rope.freq_base"])); eps=std::stod(std::string(md["llama.layer_norm_rms_epsilon"]));
        if(md.contains("tokenizer.ggml.bos_token_id")) bos=md["tokenizer.ggml.bos_token_id"];
        const SrcTensor* te=find("token_embd.weight"); nV=(int)(te->shape[0]);
    }
    std::vector<float> rmsnorm(const std::vector<float>&x,const std::string&wn){
        int d=x.size(); auto w=W(wn,d); double ss=0; for(float v:x) ss+=(double)v*v; double r=1.0/std::sqrt(ss/d+eps);
        std::vector<float> y(d); for(int i=0;i<d;++i) y[i]=(float)(x[i]*r*w[i]); return y;
    }
    // in-place interleaved RoPE on a [nHeads*headDim] buffer for position pos
    void rope(std::vector<float>&q,int nHeads,int pos){
        int hd=q.size()/nHeads;
        for(int h=0;h<nHeads;++h) for(int i=0;i<ropeDim;i+=2){
            double th=(double)pos/std::pow(freqBase,(double)i/ropeDim); double c=std::cos(th),s=std::sin(th);
            float a=q[h*hd+i],b=q[h*hd+i+1]; q[h*hd+i]=(float)(a*c-b*s); q[h*hd+i+1]=(float)(a*s+b*c);
        }
    }
    std::vector<float> forward(const std::vector<int>& toks){
        int hd=nE/nH, kvd=nE/nH; // head_dim; kv projection width = nKV*hd
        int seq=toks.size();
        auto emb=W("token_embd.weight",(uint64_t)nV*nE);
        std::vector<std::vector<float>> K(nL),V(nL); // per-layer cache [nKV*hd]
        std::vector<float> h(nE);
        for(int t=0;t<seq;++t){
            int tok=toks[t]; for(int i=0;i<nE;++i) h[i]=emb[(uint64_t)tok*nE+i];
            for(int l=0;l<nL;++l){
                std::string pfx="blk."+std::to_string(l)+".";
                auto x=rmsnorm(h,pfx+"attn_norm.weight");
                // Q [nH*hd], K [nKV*hd], V [nKV*hd]
                auto q=W(pfx+"attn_q.weight",(uint64_t)nE*nE), kw=W(pfx+"attn_k.weight",(uint64_t)nE*nKV*hd), vw=W(pfx+"attn_v.weight",(uint64_t)nE*nKV*hd);
                std::vector<float> Q(nE,0),Kcur(nKV*hd,0),Vcur(nKV*hd,0);
                for(int r=0;r<nE;++r){ double a=0,b=0,c=0; for(int cc=0;cc<nE;++cc){a+=(double)q[r*nE+cc]*x[cc];} Q[r]=(float)a; }
                for(int r=0;r<nKV*hd;++r){ double a=0,b=0; for(int cc=0;cc<nE;++cc){a+=(double)kw[r*nE+cc]*x[cc]; b+=(double)vw[r*nE+cc]*x[cc];} Kcur[r]=(float)a; Vcur[r]=(float)b; }
                rope(Q,nH,t); rope(Kcur,nKV,t);
                // append to cache
                K[l].insert(K[l].end(),Kcur.begin(),Kcur.end()); V[l].insert(V[l].end(),Vcur.begin(),Vcur.end());
                int klen=(t+1)*nKV*hd;
                std::vector<float> attn(nE,0);
                int groups=nH/nKV;
                for(int hh=0;hh<nH;++hh){ int kvh=hh/groups;
                    std::vector<float> sc(t+1);
                    for(int u=0;u<=t;++u){ double dot=0; for(int d=0;d<hd;++d) dot+=(double)Q[hh*hd+d]*K[l][u*nKV*hd+kvh*hd+d]; sc[u]=(float)(dot/std::sqrt((double)hd)); }
                    double mx=-1e30; for(float s:sc) mx=std::max(mx,(double)s); double sum=0; for(float&s:sc){s=(float)std::exp(s-mx);sum+=s;} for(float&s:sc)s/=(float)sum;
                    for(int d=0;d<hd;++d){ double acc=0; for(int u=0;u<=t;++u) acc+=(double)sc[u]*V[l][u*nKV*hd+kvh*hd+d]; attn[hh*hd+d]=(float)acc; }
                }
                auto ow=W(pfx+"attn_output.weight",(uint64_t)nE*nE);
                std::vector<float> proj(nE,0); for(int r=0;r<nE;++r){double a=0;for(int c=0;c<nE;++c)a+=(double)ow[r*nE+c]*attn[c]; proj[r]=(float)a;}
                for(int i=0;i<nE;++i) h[i]+=proj[i];
                auto x2=rmsnorm(h,pfx+"ffn_norm.weight");
                auto g=W(pfx+"ffn_gate.weight",(uint64_t)nFF*nE), up=W(pfx+"ffn_up.weight",(uint64_t)nFF*nE), dn=W(pfx+"ffn_down.weight",(uint64_t)nE*nFF);
                std::vector<float> mid(nFF); for(int r=0;r<nFF;++r){double a=0,b=0;for(int c=0;c<nE;++c){a+=(double)g[r*nE+c]*x2[c]; b+=(double)up[r*nE+c]*x2[c];} float gv=(float)a; float silu=(float)(gv/(1.0+std::exp(-(double)gv))); mid[r]=silu*(float)b;}
                std::vector<float> ff(nE,0); for(int r=0;r<nE;++r){double a=0;for(int c=0;c<nFF;++c)a+=(double)dn[r*nFF+c]*mid[c]; ff[r]=(float)a;}
                for(int i=0;i<nE;++i) h[i]+=ff[i];
            }
        }
        auto xf=rmsnorm(h,"output_norm.weight");
        auto lm=W("lm_head.weight",(uint64_t)nV*nE); if(lm.empty()) lm=emb; // tied
        std::vector<float> z(nV); for(int v=0;v<nV;++v){double a=0;for(int c=0;c<nE;++c)a+=(double)lm[(uint64_t)v*nE+c]*xf[c]; z[v]=(float)a;}
        return z;
    }
};

int main(int argc,char**argv){
    if(argc<4){ std::printf("usage: bf16_transformer_reference <bf16.gguf> <manifest.json> <tok,ids,...>\n"); return 2; }
    Ref r; r.load(argv[1],argv[2]);
    std::printf("config L=%d H=%d KV=%d E=%d FF=%d rope=%d eps=%g freq=%g bos=%d vocab=%d\n",r.nL,r.nH,r.nKV,r.nE,r.nFF,r.ropeDim,r.eps,r.freqBase,r.bos,r.nV);
    std::vector<int> toks; { std::string s=argv[3]; size_t p=0; while(p<s.size()){ size_t q=s.find(',',p); std::string t=s.substr(p,q==std::string::npos?std::string::npos:q-p); if(!t.empty())toks.push_back(std::stoi(t)); p=(q==std::string::npos)?s.size():q+1; } }
    auto z=r.forward(toks);
    int best=0; for(int i=1;i<z.size();++i) if(z[i]>z[best])best=i;
    std::printf("argmax=%d logit=%.6g\n",best,z[best]);
    std::printf("top5:"); std::vector<int> idx(z.size()); for(int i=0;i<(int)z.size();++i)idx[i]=i; std::sort(idx.begin(),idx.end(),[&](int a,int b){return z[a]>z[b];}); for(int i=0;i<5;++i)std::printf(" %d(%.4g)",idx[i],z[idx[i]]); std::printf("\n");
    std::printf("REF_DONE\n");
    return 0;
}