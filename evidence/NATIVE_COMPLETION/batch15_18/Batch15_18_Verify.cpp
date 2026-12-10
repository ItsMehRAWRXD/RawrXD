#include "deep2/RomCompletionBatch15.hpp"
#include "deep2/BackendCompletionBatch16.hpp"
#include "deep2/ReliabilityCompletionBatch17.hpp"
#include "deep2/ReleaseCompletionBatch18.hpp"

#include <iostream>
#include <vector>
#include <array>
#include <span>
#include <cmath>
#include <limits>
#include <stop_token>

using namespace RawrXD::RomCompletion;
namespace BK = Deep2::BackendCompletion;
namespace RL = RawrXD::ReliabilityCompletion;
namespace RC = RawrXD::ReleaseCompletion;

static unsigned passed=0, failed=0;
static void check(bool c,const char* n){ if(c){++passed;std::cout<<"PASS "<<n<<'\n';} else {++failed;std::cout<<"FAIL "<<n<<'\n';} }
static RC::Receipt passedReceipt(const RC::Identity& id){ RC::Receipt r; r.identity=id; r.status=RC::Status::Passed; r.evidenceDigest=std::string(64,'c'); return r; }

int main(){
    std::stop_source never; auto stop=never.get_token();

    // Batch 15 (N141-150)
    std::vector<uint8_t> elf{0x7f,'E','L','F',0};
    check(recognize(elf)==Format::Elf, "N141_ELF");
    std::vector<Segment> segs{{0x1000,0x200,0x100}};
    check(validate(segs,0x400), "N142_VALID");
    auto tr=translate(segs,0x1000,0x10,0x400);
    check(tr==0x200, "N143_TRANSLATE");
    Memory mem(1024);
    check(mem.add(0x1000,256) && mem.write(0x1000, std::vector<uint8_t>{1,2,3}), "N144_WRITE");
    std::vector<uint8_t> rd(3); check(mem.read(0x1000,rd) && rd==std::vector<uint8_t>({1,2,3}), "N144_READ");
    Registers regs; regs.r[1]=5;
    auto ins=decode(std::vector<uint8_t>{1,0,1});
    check(ins && step(regs,*ins,100) && regs.r[0]==5, "N146_147_STEP");
    Checkpoint cp; cp.imageIdentity=7; cp.registers.pc=3; Registers rr;
    check(restore(rr,cp,7,100), "N149_RESTORE");
    Evidence re; re.formatValidated=re.mappingVerified=re.instructionParity=re.deviceParity=re.fullStateRestored=re.deterministicReplay=true;
    check(accepted(re), "N150_ACCEPT");

    // Batch 16 (N151-160)
    auto cpu=BK::detect(); (void)cpu;
    std::vector<float> a{1,2,3}, b{4,5,6}; double dout=0;
    check(BK::dot(a,b,dout) && std::abs(dout-32)<1e-9, "N154_DOT");
    std::vector<int8_t> qa{1,2,3}, qb{4,5,6}; double qd=0;
    check(BK::quantDot(qa,qb,1.0,1.0,qd) && qd==32.0, "N156_QUANTDOT");
    std::vector<BK::Device> devs{{BK::Kind::Vulkan,0x1002,1,1000,true,true}};
    auto ch=BK::choose(devs,100,false);
    check(ch && BK::amd(*ch), "N157_158_CHOOSE");
    BK::DotKernel kern=[](const float* p,const float* q,size_t n,double* o){ double s=0; for(size_t i=0;i<n;++i)s+=p[i]*q[i]; *o=s; };
    check(BK::verify(kern,a,b,1e-9,1e-9), "N159_VERIFY");
    BK::Evidence be; be.expected=1; be.completed=1; be.capabilityVerified=be.abiVerified=be.parity=be.retired=true;
    check(BK::accepted(be), "N160_ACCEPT");

    // Batch 17 (N161-170)
    RL::Lifecycle lc;
    auto tk=lc.start();
    check(tk && lc.ready(1) && lc.stop(1) && lc.retired(1,true) && lc.phase()==RL::Phase::Stopped, "N161_163_LIFECYCLE");
    RL::Ledger led(1000);
    check(led.acquire(1,100) && led.snapshot().bytes==100 && led.retire(1), "N164_LEDGER");
    RL::DeviceState ds; ds.retired=true;
    check(RL::recover(ds) && ds.generation==1 && !ds.retired, "N165_RECOVER");
    RL::Artifact art; art.published=true; art.verified=true; art.registered=true;
    check(RL::decide(art)==RL::Recovery::KeepPublished, "N166_DECIDE");
    RL::Retry rt(3,10,100);
    check(rt.next(true,stop)==10 && rt.next(true,stop)==20, "N167_RETRY");
    RL::Receipt rcpt; rcpt.generation=1; rcpt.stage="s"; rcpt.completed=true;
    check(RL::valid(rcpt), "N168_RECEIPT");
    RL::Endurance en; en.observe(true,0,0); en.cycles=10; en.baselineBytes=100; en.maxRetainedBytes=100;
    check(en.cycles==10 && RL::accepted(en,10,0,true,true,true), "N169_170_ENDURANCE");

    // Batch 18 (N171-180)
    RC::Version v{1,1};
    check(RC::compatible(v,v) && !RC::compatible(v,RC::Version{2,1}), "N171_COMPAT");
    RC::Identity id{std::string(40,'a'), std::string(64,'b'), "cfg"};
    check(RC::valid(id), "N172_IDENTITY");
    RC::Build bd; bd.receipt=passedReceipt(id); bd.expected=5; bd.built=5; bd.clean=true; bd.linked=true;
    RC::Reap rp; rp.receipt=passedReceipt(id); rp.expected=10; rp.exact=10; rp.budget=100; rp.peakScratch=50; rp.independent=true; rp.published=true;
    RC::Package pk; pk.receipt=passedReceipt(id); pk.expected=10; pk.exact=10; pk.independent=true; pk.cpuExecuted=true; pk.gpuExecuted=true;
    RC::Runtime ru; ru.receipt=passedReceipt(id); ru.expectedTokens=10; ru.generated=10; ru.gpuOps=1; ru.independent=true; ru.parity=true; ru.finite=true;
    RC::IDE ide; ide.receipt=passedReceipt(id); ide.import=ide.transform=ide.registerModel=ide.activate=ide.stream=ide.edit=ide.debug=ide.terminal=ide.shutdown=true;
    RC::Hardware hw; hw.receipt=passedReceipt(id); hw.cycles=10; hw.peakAgents=6; hw.singleGPU=hw.multiGPU=hw.earlyClose=hw.deviceRecovery=true;
    RC::Artifact ar; ar.receipt=passedReceipt(id); ar.bytes=100; ar.expectedSHA256=std::string(64,'d'); ar.observedSHA256=ar.expectedSHA256; ar.cleanInstall=true; ar.licenseReviewed=true;
    check(RC::buildPass(bd,id) && RC::reapPass(rp,id) && RC::packagePass(pk,id) &&
          RC::runtimePass(ru,id) && RC::idePass(ide,id) && RC::hardwarePass(hw,id,10,6) &&
          RC::artifactPass(ar,id), "N173_179_PASS");
    RC::Release rel; rel.identity=id;
    check(RC::evaluate(rel,10,6).size()==11 && !RC::accepted(rel,10,6), "N180_FAILCLOSED");

    std::cout<<"TESTS_PASSED="<<passed<<'\n'<<"TESTS_FAILED="<<failed<<'\n'
             <<"BATCH15_18="<<(failed?"FAIL":"PASS")<<'\n';
    return failed?1:0;
}