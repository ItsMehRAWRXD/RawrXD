// reap_unified_receipt_test.cpp — fail-closed self-test (R20 hardened).
#define main reap_unified_receipt_cli_main
#include "reap_unified_receipt.cpp"
#undef main
#include <cstdio>
#include <fstream>
static int g_fail=0;
static void ck(bool ok,const char*n){std::printf("%-46s %s\n",n,ok?"PASS":"FAIL");if(!ok)++g_fail;}
static void W(const char*p,const std::string&c){std::ofstream o(p);o<<c;}
int main(){
  const std::string ID="model_sha=AAA\nconfig_sha=CCC\n";
  W("p.kv","mode=PHYSICAL\nbackend=CPU\nparity=PASS\nparity_maxabs=0.0001\nquality=PASS\nquality_floor=0.8\nstatus=PASS\nartifact_bytes=2960\npeak_ram=100\npeak_vram=0\n"+ID);
  W("v.kv","mode=VIRTUAL\nbackend=CPU\nparity=PASS\nparity_maxabs=0.0002\nquality=PASS\nquality_floor=0.8\nstatus=PASS\n"+ID);
  W("s.kv","mode=STREAMING\nbackend=GPU\nparity=PASS\nparity_maxabs=0.0003\nquality=PASS\nquality_floor=0.8\nstatus=PASS\n"+ID);
  auto E=[&](std::vector<std::string> f){return reap_receipt::emit(f,"c","e","AAA","CCC");};
  ck(E({"p.kv","v.kv","s.kv"}).find("\"certification\": \"PASS\"")!=std::string::npos,"three_modes_pass");
  ck(E({"p.kv","v.kv","s.kv"}).find("\"artifact_bytes\":\"2960\"")!=std::string::npos,"telemetry_restored");
  ck(E({"p.kv","v.kv"}).find("\"certification\": \"HELD\"")!=std::string::npos,"missing_mode_holds");
  ck(E({"p.kv","p.kv","v.kv","s.kv"}).find("\"duplicate_mode\":true")!=std::string::npos,"duplicate_holds");
  W("v2.kv","mode=VIRTUAL\nparity=PASS\nparity_maxabs=0.1\nquality=PASS\nquality_floor=0.8\nstatus=FAIL\n"+ID);
  ck(E({"p.kv","v2.kv","s.kv"}).find("\"certification\": \"HELD\"")!=std::string::npos,"status_fail_holds");
  W("v3.kv","mode=VIRTUAL\nparity=PASS\nparity_maxabs=notnum\nquality=PASS\nquality_floor=0.8\nstatus=PASS\n"+ID);
  ck(E({"p.kv","v3.kv","s.kv"}).find("\"certification\": \"HELD\"")!=std::string::npos,"malformed_holds");
  W("v4.kv","mode=VIRTUAL\nparity=PASS\nparity_maxabs=-0.5\nquality=PASS\nquality_floor=0.8\nstatus=PASS\n"+ID);
  ck(E({"p.kv","v4.kv","s.kv"}).find("\"certification\": \"HELD\"")!=std::string::npos,"negative_parity_holds");
  // Missing model identity in a mode -> HELD.
  W("v5.kv","mode=VIRTUAL\nparity=PASS\nparity_maxabs=0.1\nquality=PASS\nquality_floor=0.8\nstatus=PASS\nconfig_sha=CCC\n");
  ck(E({"p.kv","v5.kv","s.kv"}).find("\"identity\":true")!=std::string::npos,"missing_identity_holds");
  // Config mismatch -> HELD.
  W("s2.kv","mode=STREAMING\nparity=PASS\nparity_maxabs=0.1\nquality=PASS\nquality_floor=0.8\nstatus=PASS\nmodel_sha=AAA\nconfig_sha=ZZZ\n");
  ck(E({"p.kv","v.kv","s2.kv"}).find("\"identity\":true")!=std::string::npos,"config_mismatch_holds");
  // Empty certified model identity -> HELD.
  ck(reap_receipt::emit({"p.kv","v.kv","s.kv"},"c","e","","CCC").find("\"certification\": \"HELD\"")!=std::string::npos,"empty_cert_identity_holds");
  for(const char*f:{"p.kv","v.kv","s.kv","v2.kv","v3.kv","v4.kv","v5.kv","s2.kv"})std::remove(f);
  std::printf("UNIFIED_RECEIPT_SELFTEST %s (fail=%d)\n",g_fail?"FAIL":"PASS",g_fail);
  return g_fail?1:0;
}