// SPRINT 07 — Constrained optimizer fixture.
// Compares the constructive-greedy multiple-choice optimizer against exhaustive
// reference solutions on small problems. Size model here is base + sum(bytes)
// (alignment handled and verified separately by size_parity_fixture).
#include <cstdio>
#include <cstdint>
#include <vector>
#include <algorithm>
#include <functional>
#include <limits>

struct Cand { uint64_t bytes; double sse; bool eligible; };
struct Prob { std::vector<std::vector<Cand>> t; uint64_t base; uint64_t target; };

static int g_pass=0,g_fail=0;
static void check(bool ok,const char*n,const char*d=""){ if(ok){++g_pass;std::printf("PASS %s %s\n",n,d);} else{++g_fail;std::printf("FAIL %s %s\n",n,d);} }

static uint64_t totalBytes(const Prob&p,const std::vector<int>&sel){ uint64_t b=p.base; for(size_t i=0;i<p.t.size();++i)b+=p.t[i][sel[i]].bytes; return b; }
static double objective(const Prob&p,const std::vector<int>&sel,double w){ double o=0; for(size_t i=0;i<p.t.size();++i)o+=w*p.t[i][sel[i]].sse; return o; }

// Greedy: min-size start, upgrade by SSE-reduction per byte, deterministic.
static bool greedy(const Prob&p,double w,std::vector<int>&sel,double&obj){
    sel.assign(p.t.size(),-1);
    for(size_t i=0;i<p.t.size();++i){ int bi=-1; for(size_t c=0;c<p.t[i].size();++c) if(p.t[i][c].eligible&&(bi<0||p.t[i][c].bytes<p.t[i][bi].bytes))bi=(int)c; if(bi<0)return false; sel[i]=bi; }
    if(totalBytes(p,sel)>p.target) return false;
    bool improved=true;
    while(improved){ improved=false; double bestRatio=0; size_t bt=0,bc=0;
        uint64_t cur=totalBytes(p,sel);
        for(size_t ti=0;ti<p.t.size();++ti) for(size_t ci=0;ci<p.t[ti].size();++ci){
            if((int)ci==sel[ti]||!p.t[ti][ci].eligible) continue;
            if(p.t[ti][ci].bytes<=p.t[ti][sel[ti]].bytes) continue;
            std::vector<int> trial=sel; trial[ti]=(int)ci;
            uint64_t nt=totalBytes(p,trial); if(nt>p.target) continue;
            double gain=p.t[ti][sel[ti]].sse-p.t[ti][ci].sse; if(gain<=0) continue;
            double ratio=gain/(double)(nt-cur);
            if(ratio>bestRatio){ bestRatio=ratio; bt=ti; bc=ci; }
        }
        if(bestRatio>0){ sel[bt]=(int)bc; improved=true; }
    }
    obj=objective(p,sel,w); return true;
}

// Exhaustive reference.
static bool exhaustive(const Prob&p,double w,std::vector<int>&best,double&bestObj){
    std::vector<int> sel(p.t.size(),0); bool any=false; bestObj=std::numeric_limits<double>::max();
    std::function<bool(int)> rec=[&](int i)->bool{
        if(i==(int)p.t.size()){ if(totalBytes(p,sel)<=p.target){ any=true; double o=objective(p,sel,w); if(o<bestObj){bestObj=o;best=sel;} } return true; }
        for(size_t c=0;c<p.t[i].size();++c){ if(!p.t[i][c].eligible) continue; sel[i]=(int)c; rec(i+1); }
        return true;
    };
    rec(0); return any;
}

static Prob single(){ Prob p; p.base=100; p.target=1000; p.t={{{400,10.0,true},{200,4.0,true},{100,2.0,true}}}; return p; }
static Prob multi(){ Prob p; p.base=100; p.target=1000;
    p.t={{{400,10.0,true},{200,4.0,true},{100,2.0,true}}, {{300,8.0,true},{150,3.0,true},{80,1.0,true}}}; return p; }
static Prob exactBudget(){ Prob p; p.base=100; p.target=500; p.t={{{400,10.0,true},{200,4.0,true}}}; return p; } // 100+400=500 exact
static Prob infeasible(){ Prob p; p.base=100; p.target=50; p.t={{{400,10.0,true},{200,4.0,true}}}; return p; }
static Prob intermediate(){ Prob p; p.base=0; p.target=600;
    p.t={{{100,9.0,true},{500,5.0,true},{900,1.0,true}}}; return p; } // realistic: bigger=lower sse; budget 600 forces middle (500)
static Prob protectedFloor(){ Prob p; p.base=0; p.target=1000;
    p.t={{{100,0.0,true},{50,3.0,false}}}; return p; } // small one ineligible -> must pick 100
static Prob dominated(){ Prob p; p.base=0; p.target=1000;
    p.t={{{100,5.0,true},{100,5.0,true},{200,2.0,true}}}; return p; } // first two equal/dominated
static Prob equalDistortion(){ Prob p; p.base=0; p.target=1000;
    p.t={{{100,5.0,true},{200,5.0,true}}}; return p; } // equal sse, tie-break deterministically

static void run(const char*name,const Prob&p){
    std::vector<int> gs; double go; bool gf=greedy(p,1.0,gs,go);
    std::vector<int> es; double eo; bool ef=exhaustive(p,1.0,es,eo);
    char buf[128];
    if(!ef){ check(!gf, name, "both infeasible"); return; }
    if(!gf){ check(false,name,"greedy failed but feasible exists"); return; }
    std::snprintf(buf,sizeof(buf),"greedy=%.4f exhaustive=%.4f gap=%.2f%%",go,eo,(eo>0?(go-eo)/eo*100.0:0.0));
    check(go<=eo+1e-9, name, buf);
}

int main(){
    std::printf("== SPRINT 07 optimizer fixture ==\n");
    run("single",single());
    run("multi",multi());
    run("exact_budget",exactBudget());
    run("infeasible",infeasible());
    run("intermediate",intermediate());
    run("protected_floor",protectedFloor());
    run("dominated",dominated());
    run("equal_distortion",equalDistortion());
    // deterministic tie-break: equal_distortion greedy must pick the smaller bytes (index 0).
    { Prob p=equalDistortion(); std::vector<int> s; double o; greedy(p,1.0,s,o); check(s[0]==0,"deterministic_tie_break",""); }
    // intermediate selection: greedy must choose the middle candidate (index 1) at target 1000.
    { Prob p=intermediate(); std::vector<int> s; double o; bool ok=greedy(p,1.0,s,o); check(ok&&s[0]==1,"intermediate_selected",""); }
    std::printf("== OPT RESULT pass=%d fail=%d ==\n",g_pass,g_fail);
    std::printf(g_fail==0?"OPTIMIZER_FIXTURE_PASS\n":"OPTIMIZER_FIXTURE_FAIL\n");
    return g_fail==0?0:1;
}