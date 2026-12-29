// Automated activation-trace comparator (batch 078). Matches captures by identity
// (filename encodes model/seq/pos/layer/op/tensor), rejects missing/duplicate, and
// computes maxAbs, relative L2, RMSE, cosine, nonfinite. For logits it adds top-k
// agreement, argmax agreement, target-token NLL, KL divergence and perplexity.
// Exit 0 iff all compared tensors are within tolerance and no capture is missing.
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cmath>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <filesystem>
namespace fs=std::filesystem;

static std::vector<float> readF32(const std::string& p,bool& ok){
    std::FILE* f=std::fopen(p.c_str(),"rb"); ok=false;
    if(!f) return {};
    std::fseek(f,0,SEEK_END); long n=std::ftell(f); std::fseek(f,0,SEEK_SET);
    if(n<=0 || n%4!=0){ std::fclose(f); return {}; }
    std::vector<float> v((size_t)(n/4));
    size_t rd=std::fread(v.data(),4,v.size(),f); std::fclose(f);
    if(rd!=v.size()) return {};
    ok=true; return v;
}

struct Metrics { double maxAbs=0, relL2=0, rmse=0, cos=0; uint64_t nonfinite=0; bool finite=true; };

// Execution-order key: parse "t{pos}_l{layer}_{op}" / "t{pos}_embed" /
// "t{pos}_final_h" / "final_norm" / "logits". First divergence must follow
// numerical token position, then layer, then actual op execution order -- never
// lexicographic (which would order t10 before t2 or FFN before attention).
static int opRank(const std::string& op){
    if(op=="embed") return 0;
    if(op=="attn_norm") return 1;
    if(op=="Q") return 2;
    if(op=="K") return 3;
    if(op=="V") return 4;
    if(op=="attn") return 5;
    if(op=="proj") return 6;
    if(op=="ff") return 7;
    if(op=="h") return 8;
    if(op=="final_h") return 9;
    if(op=="final_norm") return 10;
    if(op=="logits") return 11;
    return 99;
}
struct Key { long pos; long layer; int rank; std::string name; };
static Key parseKey(const std::string& name){
    Key k; k.pos=1<<30; k.layer=1<<30; k.rank=99; k.name=name;
    // final_norm / logits -> last
    if(name=="final_norm"){ k.pos=1<<29; k.layer=1<<29; k.rank=10; return k; }
    if(name=="logits"){ k.pos=1<<29; k.layer=1<<29; k.rank=11; return k; }
    size_t p=0;
    if(name.rfind("t",0)==0){
        size_t us=name.find('_',p);
        if(us!=std::string::npos){ k.pos=std::atol(name.substr(1,us-1).c_str()); p=us+1; }
    }
    if(name.rfind("l",p)==0){
        size_t us=name.find('_',p);
        if(us!=std::string::npos){ k.layer=std::atol(name.substr(p+1,us-p-1).c_str()); p=us+1; }
    }
    k.rank=opRank(name.substr(p));
    return k;
}
static bool keyLess(const std::string& a,const std::string& b){
    Key ka=parseKey(a), kb=parseKey(b);
    if(ka.pos!=kb.pos) return ka.pos<kb.pos;
    if(ka.layer!=kb.layer) return ka.layer<kb.layer;
    if(ka.rank!=kb.rank) return ka.rank<kb.rank;
    return ka.name<kb.name;
}

static Metrics compare(const std::vector<float>& a,const std::vector<float>& b){
    Metrics m;
    if(a.size()!=b.size()){ m.finite=false; return m; }
    double se=0, na=0, nb=0, dot=0, maxd=0;
    for(size_t i=0;i<a.size();++i){
        double x=a[i], y=b[i];
        if(!std::isfinite(x)||!std::isfinite(y)){ m.nonfinite++; m.finite=false; continue; }
        double d=x-y; se+=d*d; na+=x*x; nb+=y*y; dot+=x*y; if(std::fabs(d)>maxd) maxd=std::fabs(d);
    }
    m.maxAbs=maxd;
    m.rmse=std::sqrt(se/a.size());
    m.relL2=(na>0)?std::sqrt(se/na):0.0;
    double dn=std::sqrt(na)*std::sqrt(nb); m.cos=(dn>0)?dot/dn:0.0;
    return m;
}

int main(int argc,char**argv){
    if(argc<3){ std::printf("usage: activation_compare <ref_dir> <prod_dir> [rel_tol] [abs_tol] [target_token] [scope=full|residuals]\n"); return 2; }
    std::string rd=argv[1], pd=argv[2];
    double relTol=(argc>3)?std::atof(argv[3]):1e-3;
    double absTol=(argc>4)?std::atof(argv[4]):1e-3;
    int target=(argc>5)?std::atoi(argv[5]):-1;
    std::string scope=(argc>6)?argv[6]:"full";
    // Residual-only scope compares just the per-layer residual records
    // (t{pos}_l{layer}_h) and excludes unrelated reference operations
    // (attn_norm/Q/K/V/attn/proj/ff, embed, final_norm, logits) from the
    // required-record set.  Full scope keeps strict completeness.
    auto inScope=[&](const std::string& n)->bool{
        if(scope=="full") return true;
        if(scope=="residuals"){
            if(n.size()<4) return false;
            if(n.compare(n.size()-2,2,"_h")!=0) return false;
            return n.find("_l")!=std::string::npos;
        }
        return true;
    };
    std::map<std::string,std::string> refFiles;
    for(auto& e: fs::directory_iterator(rd)) if(e.is_regular_file() && e.path().extension()==".bin") refFiles[e.path().stem().string()]=e.path().string();
    std::map<std::string,std::string> prodFiles;
    for(auto& e: fs::directory_iterator(pd)) if(e.is_regular_file() && e.path().extension()==".bin") prodFiles[e.path().stem().string()]=e.path().string();
    uint64_t compared=0, within=0, missing=0, dup=0, excluded=0, expected=0;
    for(auto& kv: refFiles) if(inScope(kv.first)) ++expected;
    double worstRel=0, worstAbs=0; std::string worstName;
    bool firstDiv=false; std::string firstDivName;
    // Deterministic op order for first-divergence reporting.
    std::vector<std::string> order;
    for(auto& kv: refFiles) order.push_back(kv.first);
    std::sort(order.begin(),order.end(),keyLess);
    for(const auto& name: order){
        if(!inScope(name)){ ++excluded; continue; }
        auto pi=prodFiles.find(name);
        if(pi==prodFiles.end()){ std::printf("MISSING prod capture: %s\n",name.c_str()); ++missing; continue; }
        bool ok1=false,ok2=false; auto a=readF32(refFiles[name],ok1); auto b=readF32(pi->second,ok2);
        if(!ok1||!ok2){ std::printf("READ_FAIL %s\n",name.c_str()); ++missing; continue; }
        Metrics m=compare(a,b); ++compared;
        bool ok = m.finite && m.maxAbs<=absTol && m.relL2<=relTol;
        if(ok) ++within;
        if(m.relL2>worstRel){ worstRel=m.relL2; worstName=name; }
        if(m.maxAbs>worstAbs) worstAbs=m.maxAbs;
        if(!ok && !firstDiv){ firstDiv=true; firstDivName=name; }
        std::printf("CMP %-28s n=%zu maxAbs=%.3e relL2=%.3e rmse=%.3e cos=%.6f nonfinite=%llu %s\n",
            name.c_str(),a.size(),m.maxAbs,m.relL2,m.rmse,m.cos,(unsigned long long)m.nonfinite, ok?"OK":"DIVERGE");
        // Logit-specific metrics.
        if(name=="logits" && a.size()==b.size() && target>=0 && target<(int)a.size()){
            // argmax agreement
            int amA=0,amB=0; for(size_t i=1;i<a.size();++i){ if(a[i]>a[amA])amA=(int)i; if(b[i]>b[amB])amB=(int)i; }
            // top-5 agreement
            std::vector<int> ia(a.size()),ib(a.size()); for(size_t i=0;i<a.size();++i){ia[i]=(int)i;ib[i]=(int)i;}
            auto cmpA=[&](int x,int y){return a[x]>a[y];}; auto cmpB=[&](int x,int y){return b[x]>b[y];};
            std::sort(ia.begin(),ia.end(),cmpA); std::sort(ib.begin(),ib.end(),cmpB);
            int topk=0; for(int i=0;i<5;++i) for(int j=0;j<5;++j) if(ia[i]==ib[j]) topk++;
            // softmax + NLL + KL + perplexity (over full vocab)
            double maxA=a[amA], maxB=b[amB];
            double sumA=0,sumB=0; for(size_t i=0;i<a.size();++i){ sumA+=std::exp(a[i]-maxA); sumB+=std::exp(b[i]-maxB); }
            double pA_t=std::exp(a[target]-maxA)/sumA, pB_t=std::exp(b[target]-maxB)/sumB;
            double nllA=-std::log(std::max(pA_t,1e-30)), nllB=-std::log(std::max(pB_t,1e-30));
            double kl=0; for(size_t i=0;i<a.size();++i){ double pa=std::exp(a[i]-maxA)/sumA; double pb=std::exp(b[i]-maxB)/sumB; if(pa>0) kl+=pa*std::log(pa/std::max(pb,1e-30)); }
            std::printf("LOGIT argmax_ref=%d argmax_prod=%d argmax_agree=%d top5_agree=%d/5 target=%d nll_ref=%.4f nll_prod=%.4f KL(ref||prod)=%.6e ppl_ref=%.4f ppl_prod=%.4f\n",
                amA,amB,(amA==amB)?1:0,topk,target,nllA,nllB,kl,std::exp(nllA),std::exp(nllB));
        }
    }
    for(auto& kv: prodFiles) if(!refFiles.count(kv.first) && inScope(kv.first)){ std::printf("EXTRA prod capture: %s\n",kv.first.c_str()); ++dup; }
    std::printf("CMP_SUMMARY scope=%s expected=%llu compared=%llu within=%llu missing=%llu extra=%llu excluded=%llu worst_rel=%.3e(%s) worst_abs=%.3e first_divergence=%s\n",
        scope.c_str(),(unsigned long long)expected,(unsigned long long)compared,(unsigned long long)within,(unsigned long long)missing,(unsigned long long)dup,(unsigned long long)excluded,
        worstRel,worstName.c_str(),worstAbs, firstDiv?firstDivName.c_str():"NONE");
    bool pass = (missing==0 && dup==0 && within==compared && compared>0 && compared==expected);
    if(scope=="residuals")
        std::printf("COMPARE_SCOPE=LAYER_RESIDUALS EXPECTED_RECORDS=%llu COMPARED_RECORDS=%llu WITHIN_TOLERANCE=%llu MISSING_REQUIRED_RECORDS=%llu EXCLUDED_REFERENCE_RECORDS=%llu FIRST_DIVERGENCE=%s WORST_REL=%.3e WORST_ABS=%.3e SCOPED_COMPARE_STATUS=%s\n",
            (unsigned long long)expected,(unsigned long long)compared,(unsigned long long)within,(unsigned long long)missing,(unsigned long long)excluded,
            firstDiv?firstDivName.c_str():"NONE",worstRel,worstAbs,pass?"PASS":"FAIL");
    std::printf(pass?"ACTIVATION_COMPARE_PASS\n":"ACTIVATION_COMPARE_FAIL\n");
    return pass?0:1;
}