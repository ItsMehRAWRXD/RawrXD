// k2_livepolicy_policy_checks.cpp - K2-HYSTERESIS HYS08: the 21 sequential policy
// checks of the /tmp/k2o/c5 harness plus one HYS11 repeated-transition check, linked against the real LivePath and
// K2LiveCache owners (Deep2LivePath.cpp, K2LivePathTensorCache.cpp,
// FusedLiveController.cpp). No stubs.
// The concurrent section was removed: it only counted invalid arm names and
// does not test mode/arm consistency (H13 stays FAILED, see receipt).
#include "K2LivePolicy.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#ifdef _WIN32
// MSVC/MinGW have no POSIX setenv/unsetenv.
static int setenv(const char* k, const char* v, int) { return _putenv_s(k, v); }
static int unsetenv(const char* k) { return _putenv_s(k, ""); }
#endif
using namespace Deep2;
static int fails = 0, checks = 0;
static const char* mn(K2LivePolicyMode m){ switch(m){case K2LivePolicyMode::Off:return "Off";case K2LivePolicyMode::Min:return "Min";case K2LivePolicyMode::TrampolineOutput:return "Tramp";default:return "Layer";} }
struct R { K2LivePolicyMode mode; std::string arm, reason; uint64_t reuse, cross; };
static R snap(const K2LivePolicyDecision& d){ return {d.mode, d.arm?d.arm:"", d.reason?d.reason:"", d.reuseSteps, d.crossoverSteps}; }
static void expect(const char* id, const R& got, K2LivePolicyMode m, const char* reasonPrefix){
    ++checks; bool ok = got.mode==m && got.reason.rfind(reasonPrefix,0)==0;
    if(!ok) ++fails;
    std::printf("%s %s: mode=%s arm=%s reason=%s reuse=%llu cross=%llu\n", ok?"PASS":"FAIL", id, mn(got.mode), got.arm.c_str(), got.reason.c_str(), (unsigned long long)got.reuse, (unsigned long long)got.cross);
}
// find depth such that reuseSteps == target (tokens fixed)
int main(int argc, char** argv){
    (void)argc; (void)argv;
    unsetenv("DEEP2_LIVE_POLICY");
    // crossover default 8
    auto D=[&](uint32_t depth,uint32_t tok){ return snap(K2LivePolicy_Decide(depth,tok)); };
    auto A=[&](uint32_t depth,uint32_t tok){ return snap(K2LivePolicy_Apply(depth,tok)); };
      std::printf("hold default=%u\n", K2LivePolicy_HysteresisHold());
      auto step=[&](const char* id, R got, K2LivePolicyMode m, const char* rp){ expect(id,got,m,rp); };
      K2LivePolicy_ClearSticky();
      step("G7 initial: fresh sticky, reuse 3 (raw Off)", D(3,1), K2LivePolicyMode::Off, "reuse_below_crossover");
      step("G9 enter-side: sticky Off, reuse 8 == cross -> raw Tramp but reuse < cross+4=12 -> held Off", D(8,1), K2LivePolicyMode::Off, "hysteresis_hold_off");
      step("G9 enter-side: sticky Off, reuse 11 = cross+hold-1 -> held Off", D(11,1), K2LivePolicyMode::Off, "hysteresis_hold_off");
      step("G10 enter-side: sticky Off, reuse 12 == cross+hold -> not held, Tramp", D(12,1), K2LivePolicyMode::TrampolineOutput, "default_trampoline");
      step("G8 retention: sticky Tramp, reuse 6 < cross 8 but > exitDown 4 -> held Tramp", D(6,1), K2LivePolicyMode::TrampolineOutput, "hysteresis_hold_on");
      step("G8 retention: sticky Tramp, reuse 5 -> held Tramp", D(5,1), K2LivePolicyMode::TrampolineOutput, "hysteresis_hold_on");
      step("G9 exit-side boundary: sticky Tramp, reuse 4 == exitDown 4 (strict >) -> Off", D(4,1), K2LivePolicyMode::Off, "reuse_below_crossover");
      step("G9 after exit-boundary call (fall-through stored Off as sticky): reuse 6 -> Off", D(6,1), K2LivePolicyMode::Off, "reuse_below_crossover");
      step("G10 exit-side: sticky Tramp, reuse 3 < exitDown 4 -> Off (sticky becomes Off)", D(3,1), K2LivePolicyMode::Off, "reuse_below_crossover");
            K2LivePolicy_ClearSticky();
      step("G11 ClearSticky: sticky was Off-held at reuse 6; after clear first call reuse 20 -> Tramp", D(20,1), K2LivePolicyMode::TrampolineOutput, "default_trampoline");
      K2LivePolicy_ClearSticky();
      // establish sticky Tramp then clear, then probe inside exit band
      D(20,1); K2LivePolicy_ClearSticky();
      step("G11 ClearSticky after sticky Tramp: reuse 6 -> raw Off, no hold", D(6,1), K2LivePolicyMode::Off, "reuse_below_crossover");
      // trampoline->cyclone hold: enable layer cache
      setenv("DEEP2_LIVE_ALLOW_LAYER_CACHE","1",1);
      K2LivePolicy_ClearSticky();
      expect("layer allowed: reuse 20 -> LayerCycloneElastic (budget default fits)", D(20,1), K2LivePolicyMode::LayerCycloneElastic, "layer_ws_fits_and_allowed");
      unsetenv("DEEP2_LIVE_ALLOW_LAYER_CACHE");
      expect("sticky Layer, raw Tramp (allow off) -> falls through, adopts Tramp", D(20,1), K2LivePolicyMode::TrampolineOutput, "default_trampoline");
      setenv("DEEP2_LIVE_ALLOW_LAYER_CACHE","1",1);
      expect("sticky Tramp, raw Layer -> hysteresis_hold_trampoline", D(20,1), K2LivePolicyMode::TrampolineOutput, "hysteresis_hold_trampoline");
      unsetenv("DEEP2_LIVE_ALLOW_LAYER_CACHE");
      // hold margin config
      setenv("DEEP2_LIVE_HYSTERESIS_HOLD","0",1);
      std::printf("hold env=0 -> %u\n", K2LivePolicy_HysteresisHold());
      K2LivePolicy_ClearSticky(); D(20,1);
      expect("G5 hold=0 disables hysteresis: reuse 6 after sticky Tramp -> raw Off", D(6,1), K2LivePolicyMode::Off, "reuse_below_crossover");
      setenv("DEEP2_LIVE_HYSTERESIS_HOLD","10",1);
      std::printf("hold env=10 -> %u\n", K2LivePolicy_HysteresisHold());
      K2LivePolicy_ClearSticky(); D(20,1);
      expect("G5 hold=10: sticky Tramp, reuse 6 > exitDown 0 -> held", D(6,1), K2LivePolicyMode::TrampolineOutput, "hysteresis_hold_on");
      setenv("DEEP2_LIVE_HYSTERESIS_HOLD","-3",1);
      std::printf("hold env=-3 -> %u\n", K2LivePolicy_HysteresisHold());
      unsetenv("DEEP2_LIVE_HYSTERESIS_HOLD");
      // Apply pipeline
      K2LivePolicy_ClearSticky();
      expect("G-apply: Apply depth 3 first -> Off", A(3,1), K2LivePolicyMode::Off, "default_auto");
      expect("G-apply: Apply depth 20 -> Tramp", A(20,1), K2LivePolicyMode::TrampolineOutput, "default_auto");
      expect("G-apply: Apply depth 6 (reuse 6 < cross 8) stays Tramp via sticky", A(6,1), K2LivePolicyMode::TrampolineOutput, "default_auto");
      expect("G-apply: Apply depth 3 -> Off", A(3,1), K2LivePolicyMode::Off, "default_auto");
      expect("G-apply: Apply depth 6 after Off -> held? (sticky Off) raw Off", A(6,1), K2LivePolicyMode::Off, "default_auto");
      // HYS11: repeated state transitions. Same real Decide; 10000 cycles of a
      // 9-step sequence crossing both hysteresis bands without ClearSticky
      // between cycles. Every step must give the same mode/reason every cycle.
      {
        struct Step { uint32_t depth; K2LivePolicyMode m; const char* rp; };
        const Step seq[] = {
          {3,  K2LivePolicyMode::Off, "reuse_below_crossover"},
          {8,  K2LivePolicyMode::Off, "hysteresis_hold_off"},
          {12, K2LivePolicyMode::TrampolineOutput, "default_trampoline"},
          {6,  K2LivePolicyMode::TrampolineOutput, "hysteresis_hold_on"},
          {5,  K2LivePolicyMode::TrampolineOutput, "hysteresis_hold_on"},
          {4,  K2LivePolicyMode::Off, "reuse_below_crossover"},
          {11, K2LivePolicyMode::Off, "hysteresis_hold_off"},
          {12, K2LivePolicyMode::TrampolineOutput, "default_trampoline"},
          {3,  K2LivePolicyMode::Off, "reuse_below_crossover"},
        };
        K2LivePolicy_ClearSticky();
        unsigned long long steps = 0, bad = 0;
        for (int c = 0; c < 10000; ++c)
          for (const Step& st : seq) {
            R r = D(st.depth, 1); ++steps;
            if (r.mode != st.m || r.reason.rfind(st.rp, 0) != 0) {
              if (bad < 5) std::printf("HYS11 mismatch cycle=%d depth=%u mode=%s reason=%s\n", c, st.depth, mn(r.mode), r.reason.c_str());
              ++bad;
            }
          }
        ++checks; if (bad) ++fails;
        std::printf("%s HYS11 repeated transitions: cycles=10000 steps=%llu mismatches=%llu\n", bad ? "FAIL" : "PASS", steps, bad);
      }
      std::printf("SEQ checks=%d fails=%d\n", checks, fails);
    return fails?1:0;
}
