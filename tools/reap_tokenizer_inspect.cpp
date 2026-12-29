// ============================================================================
// reap_tokenizer_inspect.cpp — streaming GGUF tokenizer/vocab inspector.
//
// Reads metadata + tensor directory only (bounded memory). Reports:
//  - n_vocab from token_embd/output tensor dims (embedding row count)
//  - tokenizer.ggml.tokens count and whether Harmony special tokens exist (by ID)
//  - tokenizer.ggml.token_type histogram and control/special token indices
//  - presence of tokenizer.chat_template
// Fail-closed: never invents token IDs.
//
// Usage: reap_tokenizer_inspect <model.gguf>
// ============================================================================
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <fstream>
#include <filesystem>

namespace fs = std::filesystem;

static uint64_t alignUp(uint64_t v, uint64_t a){ if(!a) return v; uint64_t r=v%a; return r? v+(a-r):v; }
static bool rd(std::ifstream&in,void*d,size_t n){ if(!n) return true; in.read((char*)d,(std::streamsize)n); return in.good(); }
static bool r32(std::ifstream&in,uint32_t&v){ return rd(in,&v,4); }
static bool r64(std::ifstream&in,uint64_t&v){ return rd(in,&v,8); }
static bool sk(std::ifstream&in,uint64_t n){ if(!n) return true; in.seekg((std::streamoff)n,std::ios::cur); return in.good(); }
static uint64_t ssz(uint32_t t){ switch(t){case 0:case 1:case 7:return 1;case 2:case 3:return 2;case 4:case 5:case 6:return 4;case 10:case 11:case 12:return 8;default:return 0;} }

// skip a value; if type==8 (string) and capture!=null, store it.
static bool skipVal(std::ifstream&in,uint32_t type,std::string*cap){
    uint64_t s=ssz(type); if(s) return sk(in,s);
    if(type==8){ uint64_t l; if(!r64(in,l)) return false; if(cap){ cap->resize((size_t)l); if(!rd(in,cap->data(),(size_t)l)) return false; } else if(!sk(in,l)) return false; return true; }
    if(type==9){ uint32_t et; uint64_t c; if(!r32(in,et)||!r64(in,c)) return false;
        if(et==8){ for(uint64_t i=0;i<c;++i){ uint64_t l; if(!r64(in,l)||!sk(in,l)) return false; } return true; }
        uint64_t e=ssz(et); if(!e) e=4; return sk(in,c*e); }
    return false;
}

int main(int argc,char**argv){
    if(argc<2){ std::fprintf(stderr,"usage: reap_tokenizer_inspect <model.gguf>\n"); return 2; }
    std::ifstream in(argv[1],std::ios::binary);
    if(!in){ std::printf("OPEN_FAILED\n"); return 1; }
    uint32_t magic=0,ver=0; uint64_t tc=0,mc=0;
    if(!r32(in,magic)||magic!=0x46554747u||!r32(in,ver)||!r64(in,tc)||!r64(in,mc)){ std::printf("BAD_HEADER\n"); return 1; }

    std::vector<std::string> tokens;
    std::vector<uint32_t> ttypes;
    bool haveChatTemplate=false;
    uint64_t align=32;
    for(uint64_t i=0;i<mc;++i){
        uint64_t kl; if(!r64(in,kl)) return 1; std::string key(kl,'\0'); if(!rd(in,key.data(),(size_t)kl)) return 1;
        uint32_t vt; if(!r32(in,vt)) return 1;
        if(key=="general.alignment"&&vt==4){ uint32_t a; if(!rd(in,&a,4)) return 1; align=a; continue; }
        if(key=="tokenizer.ggml.tokens"&&vt==9){
            uint32_t et; uint64_t c; if(!r32(in,et)||!r64(in,c)) return 1;
            if(et!=8){ std::fprintf(stderr,"tokens not string array\n"); return 1; }
            tokens.reserve((size_t)c);
            for(uint64_t k=0;k<c;++k){ uint64_t l; if(!r64(in,l)) return 1; std::string s(l,'\0'); if(!rd(in,s.data(),(size_t)l)) return 1; tokens.push_back(std::move(s)); }
            continue;
        }
        if(key=="tokenizer.ggml.token_type"&&vt==9){
            uint32_t et; uint64_t c; if(!r32(in,et)||!r64(in,c)) return 1;
            if(et!=4&&et!=5){ std::fprintf(stderr,"token_type not 4-byte array (et=%u)\n",et); return 1; }
            ttypes.reserve((size_t)c);
            for(uint64_t k=0;k<c;++k){ uint32_t x; if(!rd(in,&x,4)) return 1; ttypes.push_back(x); }
            continue;
        }
        if(key=="tokenizer.chat_template"){ haveChatTemplate=true; if(!skipVal(in,vt,nullptr)) return 1; continue; }
        if(!skipVal(in,vt,nullptr)) return 1;
    }

    // tensor dims for n_vocab
    uint64_t nVocabEmb=0,nVocabOut=0;
    for(uint64_t i=0;i<tc;++i){
        uint64_t nl; if(!r64(in,nl)) return 1; std::string name(nl,'\0'); if(!rd(in,name.data(),(size_t)nl)) return 1;
        uint32_t nd; if(!r32(in,nd)) return 1; std::vector<uint64_t> dims(nd);
        for(auto&d:dims) if(!r64(in,d)) return 1;
        uint32_t ty; if(!r32(in,ty)) return 1; uint64_t off; if(!r64(in,off)) return 1;
        if(name=="token_embd.weight"&&nd>=2) nVocabEmb=dims[1];
        if(name=="output.weight"&&nd>=2) nVocabOut=dims[1];
    }

    std::printf("TOKENIZER_INSPECT version=%u tokens=%zu token_type_entries=%zu chat_template=%s align=%llu\n",
        ver,tokens.size(),ttypes.size(),haveChatTemplate?"PRESENT":"ABSENT",(unsigned long long)align);
    std::printf("n_vocab token_embd.weight=%llu output.weight=%llu\n",(unsigned long long)nVocabEmb,(unsigned long long)nVocabOut);

    // token_type histogram
    std::map<uint32_t,uint64_t> hist;
    for(auto t:ttypes) hist[t]++;
    std::printf("token_type_histogram:");
    for(auto&kv:hist) std::printf(" type%llu=%llu",(unsigned long long)kv.first,(unsigned long long)kv.second);
    std::printf("\n");

    // Harmony special-token search (exact match)
    const char* harmony[]={"<|start|>","<|end|>","<|message|>","<|channel|>","<|constrain|>","<|return|>","<|call|>","<|start|>assistant","<|start|>user","<|start|>system","<|end|><|start|>"};
    std::printf("harmony_tokens:\n");
    for(auto h:harmony){
        bool found=false;
        for(size_t i=0;i<tokens.size();++i) if(tokens[i]==h){ std::printf("  %s = id %zu type=%u\n",h,i,i<ttypes.size()?ttypes[i]:0); found=true; break; }
        if(!found) std::printf("  %s = ABSENT\n",h);
    }
    // Also list any token containing "<|" for discovery
    std::printf("tokens_containing_<| (first 20):\n");
    int shown=0;
    for(size_t i=0;i<tokens.size()&&shown<20;++i){
        if(tokens[i].find("<|")!=std::string::npos){ std::printf("  id %zu type=%u : %s\n",i,i<ttypes.size()?ttypes[i]:0,tokens[i].c_str()); ++shown; }
    }
    if(shown==0) std::printf("  NONE\n");
    return 0;
}