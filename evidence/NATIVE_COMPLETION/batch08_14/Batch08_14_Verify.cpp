#include "AttentionCompletionBatch08.hpp"
#include "HybridCompletionBatch09.hpp"
#include "InferenceCompletionBatch10.hpp"
#include "ConcurrentCompletionBatch11.hpp"
#include "ModelCompletionBatch12.hpp"
#include "WorkspaceCompletionBatch13.hpp"
#include "ScreenCompletionBatch14.hpp"

#include <iostream>
#include <vector>
#include <array>
#include <span>
#include <cmath>
#include <filesystem>
#include <stop_token>

using namespace Deep2::AttentionCompletion;
namespace HY = Deep2::HybridCompletion;
namespace IN = Deep2::InferenceCompletion;
namespace CO = Deep2::ConcurrentCompletion;
namespace MC = RawrXD::IDE::ModelCompletion;
namespace WS = RawrXD::IDE::WorkspaceCompletion;
namespace SC = RawrXD::IDE::ScreenCompletion;

static unsigned passed=0, failed=0;
static void check(bool c,const char* n){ if(c){++passed;std::cout<<"PASS "<<n<<'\n';} else {++failed;std::cout<<"FAIL "<<n<<'\n';} }

int main(){
    std::stop_source never; auto stop=never.get_token();

    // Batch 08
    std::vector<double> sm{1,2,3};
    check(softmax(sm) && std::abs(sm[0]+sm[1]+sm[2]-1.0)<1e-9, "N071_SOFTMAX");
    std::vector<float> q{1,0}, k{0,1}; double sc=0;
    check(score(q,k,sc) && std::isfinite(sc), "N072_SCORE");
    size_t kh=0; check(kvHead(3,4,2,kh) && kh==1, "N073_KVHEAD");
    std::vector<float> rv{1,0}; std::vector<double> ang{std::acos(-1.0)/2};
    check(rotate(rv,ang) && std::abs(rv[0])<1e-6 && std::abs(rv[1]-1)<1e-6, "N074_ROTATE");
    Cache cache;
    check(cache.init(2,4,1024) && !cache.init(2,4,16), "N075_CACHE_INIT");
    check(cache.append(std::vector<float>{1,0}, std::vector<float>{1,1}) && cache.size()==1, "N076_APPEND");
    std::vector<double> scratch(4); std::vector<float> out(2);
    check(attend(cache, std::vector<float>{1,0}, 0, 0, scratch, out) && std::isfinite(out[0]), "N077_078_ATTEND");
    { AppendTransaction tx(cache); cache.append(std::vector<float>{0,1}, std::vector<float>{2,2}); }
    check(cache.size()==1, "N079_ROLLBACK");
    Difference d=compare(out,out);
    check(d.valid && accepted(d,1e-6,1e-6), "N080_DIFF");

    // Batch 09
    std::vector<float> hist{1,2}, w{1,1}, co(1);
    check(HY::causalConv(hist,w,{},co,1,2) && std::abs(co[0]-3)<1e-6, "N081_CONV");
    std::vector<float> h2(4,0); check(HY::advanceHistory(h2, std::vector<float>{5,6}) && h2[2]==5, "N082_HISTORY");
    check(std::abs(HY::softplus(0)-std::log(2.0))<1e-9, "N083_SOFTPLUS");
    std::vector<float> st{0}, a{-1}, b{1}, c{1}, nx(1); float yo=0;
    double dt=std::log(2.0);
    check(HY::scan(st,a,b,c,dt,1,0,nx,yo) && std::isfinite(yo), "N084_SCAN");
    HY::State s(1); { auto buf=s.begin(); buf[0]=1; } check(s.commit(), "N085_STATE");
    std::vector<float> lg{1,3,3,2}; std::vector<size_t> idx(4);
    check(HY::topK(lg,2,idx) && idx[0]==1 && idx[1]==2, "N086_087_TOPK");
    std::vector<double> wts(2); check(HY::normalize(lg, std::vector<size_t>{0,1}, wts), "N088_NORM");
    std::vector<double> tot(2,0); check(HY::accumulate(tot, std::vector<float>{1,2}, 0.5) && std::abs(tot[0]-0.5)<1e-9, "N089_ACCUM");
    std::vector<float> pfv{0.5f,1.0f};
    check(HY::parity(pfv,pfv,1e-9,1e-9), "N090_PARITY");

    // Batch 10
    std::vector<IN::Node> nodes(2); nodes[1].deps={0};
    auto ord=IN::order(nodes);
    check(ord && ord->size()==2, "N091_ORDER");
    IN::Access aa{1,0,10,true}, bb{1,5,10,false};
    check(IN::hazard(aa,bb), "N092_HAZARD");
    auto gr=IN::groups(nodes,*ord);
    check(gr && gr->size()==1, "N093_GROUPS");
    uint64_t cur=0; auto p1=IN::place(cur,10,4,100); auto p2=IN::place(cur,10,4,100);
    check(p1==0 && p2==12, "N094_PLACE");
    IN::HeadEvidence he; he.rows=4; he.deviceRows=4; he.completed=true; he.parity=true;
    check(IN::fused(he), "N095_FUSED");
    auto am=IN::argmax(std::vector<float>{1,3,2});
    check(am==1, "N096_ARGMAX");
    auto smp=IN::sample(std::vector<float>{1,3,2},0.0,0.5);
    check(smp==1, "N097_SAMPLE");
    { int x=1; IN::TokenTransaction tx([&]{ x=9; }); }
    IN::Perf pf; pf.prompt=5; pf.generated=10; pf.prefillSeconds=1; pf.decodeSeconds=2;
    check(IN::rate(10,2.0)==5.0, "N099_RATE");
    IN::Evidence iev; iev.perf=pf; iev.gpuOps=1; iev.expectedTokens=10; iev.independentParity=true; iev.finite=true; iev.completed=true; iev.ownershipClean=true;
    check(IN::accepted(iev), "N100_ACCEPT");

    // Batch 11
    std::vector<CO::Device> devs{{0,0,100,true}};
    std::vector<CO::Layer> layers{{60},{40}};
    auto pl=CO::place(devs,layers);
    check(pl && pl->size()==2, "N101_103_PLACE");
    CO::SharedWeights sw(1000); CO::WeightKey wk{1,1,0,0};
    check(sw.acquire(wk,100) && sw.acquire(wk,100) && sw.release(wk) && sw.release(wk), "N104_SHARED");
    CO::Scheduler sch(4); sch.addDevice({0,0,100,true});
    check(sch.admit({1,1,50,0,0}) && sch.next().has_value() && sch.finish(1), "N106_ADMIT");
    check(sch.admit({2,2,50,0,0}) && sch.next().has_value() && sch.cancel(2), "N108_CANCEL");
    CO::Evidence cev; cev.expected=1; cev.completed=1; cev.peakConcurrent=1; cev.independentKV=true; cev.sharedWeights=true; cev.parity=true; cev.cleanRetirement=true;
    check(CO::accepted(cev), "N110_ACCEPT");

    // Batch 12
    check(MC::format("a.gguf")==MC::Format::GGUF && MC::format("a.reapsc")==MC::Format::ReapSelf, "N111_FORMAT");
    MC::Request req{"in.gguf","out.reapsc",1000,false};
    MC::Backend be;
    be.validate=[](const MC::Request&){return true;};
    be.transform=[](const MC::Request&,std::stop_token,const MC::Progress&){return true;};
    be.package=[](const MC::Request&,std::stop_token){return true;};
    be.verify=[](const MC::Request&,std::stop_token){return true;};
    be.publish=[](const MC::Request&){return true;};
    be.registerModel=[](const MC::Request&){return true;};
    be.activate=[](const std::filesystem::path&,std::stop_token){return true;};
    be.generate=[](std::stop_token,const MC::TokenSink& sink){return sink("tok");};
    be.cleanup=[](const MC::Request&){};
    auto mr=MC::run(req,be,stop,nullptr,MC::TokenSink([](std::string_view){return true;}));
    check(mr.ok && mr.stage==MC::Stage::Done && mr.published && mr.registered, "N113_119_RUN");
    MC::Evidence mev; mev.result=mr; mev.artifactVerified=true; mev.registrationReloaded=true; mev.nativeActivation=true; mev.streamVerified=true; mev.streamChunks=1;
    check(MC::accepted(mev), "N120_ACCEPT");

    // Batch 13
    WS::Document doc("abcabc");
    bool e1=doc.replace(0,3,"x"); bool t1=doc.text()=="xabc";
    bool u=doc.undo(); bool t2=doc.text()=="abcabc";
    bool r=doc.redo(); bool t3=doc.text()=="xabc";
    check(e1 && t1, "N121_EDIT");
    check(u && t2, "N122_UNDO");
    check(r && t3, "N123_REDO");
    check(WS::identity(std::filesystem::temp_directory_path()).has_value(), "N124_IDENTITY");
    WS::Index ix; check(ix.update("f", {10,1}) && ix.size()==1, "N125_INDEX");
    WS::Document d2("abcabc");
    check(WS::replaceAll(d2,"abc","z",2) && d2.text()=="zz", "N126_REPLACE");
    WS::DebugSession ds; check(ds.start() && ds.transition(1, WS::DebugState::Running), "N127_DEBUG");
    WS::Breakpoints bp; check(bp.set({{1,10}}) && bp.revision()==1 && bp.acknowledge(1,1,true), "N128_BP");
    WS::Terminal term; check(term.start() && term.finish(1,0) && term.exitCode()==0, "N129_TERM");
    WS::Evidence wev; wev.edit=wev.undo=wev.redo=wev.saveReload=wev.index=wev.searchReplace=wev.debugStep=wev.breakpoint=wev.terminalExit=wev.cleanShutdown=true;
    check(WS::accepted(wev), "N130_ACCEPT");

    // Batch 14
    SC::Frame fr; fr.session=1; fr.sequence=1; fr.width=2; fr.height=2; fr.stride=8; fr.bgra.resize(16);
    check(SC::valid(fr,1024), "N132_133_VALID");
    std::vector<uint8_t> rgb(12);
    check(SC::resizeRGB(fr,1024,2,2,rgb), "N134_RGB");
    SC::VisionResult vr{1,1,true};
    check(SC::matches(fr,vr), "N135_MATCH");
    SC::Display disp{0,0,100,100}; auto pt=SC::map(disp,0.5,0.5);
    check(pt && pt->x==50 && pt->y==50, "N136_MAP");
    SC::Approval ap{1,1,{50,50},true};
    check(SC::consume(ap,fr,{50,50}) && !ap.approved, "N137_CONSUME");
    SC::Session sess(1024);
    check(sess.start() && sess.submit(fr) && sess.take().has_value() && sess.stop() && sess.retired(1,true), "N138_139_SESSION");
    SC::Evidence sev; sev.capture=sev.vision=sev.coordinates=sev.approvedAction=sev.deniedActionBlocked=sev.cancelled=sev.retired=true;
    check(SC::accepted(sev), "N140_ACCEPT");

    std::cout<<"TESTS_PASSED="<<passed<<'\n'<<"TESTS_FAILED="<<failed<<'\n'
             <<"BATCH08_14="<<(failed?"FAIL":"PASS")<<'\n';
    return failed?1:0;
}