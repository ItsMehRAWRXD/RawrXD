// reap_unified_receipt_test.cpp — fail-closed self-test.
#define main reap_unified_receipt_cli_main
#include "reap_unified_receipt.cpp"
#undef main
#include <cstdio>
#include <fstream>
static int g_fail=0;
static void ck(bool ok,const char*n){std::printf("%-44s %s\n",n,ok?"PASS":"FAIL");if(!ok)++g_fail;}
static void W(const char*p,const std::string&c){std::ofstream o(p);o<<c;}
int main(){
  const std::string M="model_sha=AAA\n";
  W("p.kv","mode=PHYSICAL\nbackend=CPU\nparity=PASS\nparity_maxabs=0.0001\nquality=PASS\nquality_floor=0.8\nstatus=PASS\n"+M);
  W("v.kv","mode=VIRTUAL\nbackend=CPU\nparity=PASS\nparity_maxabs=0.0002\nquality=PASS\nquality_floor=0.8\nstatus=PASS\n"+M);
  W("s.kv","mode=STREAMING\nbackend=GPU\nparity=PASS\nparity_maxabs=0.0003\nquality=PASS\nquality_floor=0.8\nstatus=PASS\n"+M);
  // All three pass -> PASS.
  ck(reap_receipt::emit({"p.kv","v.kv","s.kv"},"c","e","AAA").find("\"certification\": \"PASS\"")!=std::string::npos,"three_modes_pass");
  // Missing Streaming -> HELD.
  ck(reap_receipt::emit({"p.kv","v.kv"},"c","e","AAA").find("\"certification\": \"HELD\"")!=std::string::npos,"missing_mode_holds");
  // One mode only (old behavior) -> HELD now.
  ck(reap_receipt::emit({"p.kv"},"c","e","AAA").find("\"certification\": \"HELD\"")!=std::string::npos,"single_mode_holds");
  // Duplicate mode -> HELD.
  ck(reap_receipt::emit({"p.kv","p.kv","v.kv","s.kv"},"c","e","AAA").find("\"duplicate_mode\":true")!=std::string::npos,"duplicate_holds");
  // status FAIL -> HELD.
  W("v2.kv","mode=VIRTUAL\nparity=PASS\nparity_maxabs=0.1\nquality=PASS\nquality_floor=0.8\nstatus=FAIL\n"+M);
  ck(reap_receipt::emit({"p.kv","v2.kv","s.kv"},"c","e","AAA").find("\"certification\": \"HELD\"")!=std::string::npos,"status_fail_holds");
  // Malformed numeric -> HELD (no throw).
  W("v3.kv","mode=VIRTUAL\nparity=PASS\nparity_maxabs=notnum\nquality=PASS\nquality_floor=0.8\nstatus=PASS\n"+M);
  ck(reap_receipt::emit({"p.kv","v3.kv","s.kv"},"c","e","AAA").find("\"certification\": \"HELD\"")!=std::string::npos,"malformed_holds");
  // Identity mismatch -> HELD.
  W("s2.kv","mode=STREAMING\nparity=PASS\nparity_maxabs=0.1\nquality=PASS\nquality_floor=0.8\nstatus=PASS\nmodel_sha=BBB\n");
  ck(reap_receipt::emit({"p.kv","v.kv","s2.kv"},"c","e","AAA").find("\"identity_mismatch\":true")!=std::string::npos,"identity_mismatch_holds");
  for(const char*f:{"p.kv","v.kv","s.kv","v2.kv","v3.kv","s2.kv"}) std::remove(f);
  std::printf("UNIFIED_RECEIPT_SELFTEST %s (fail=%d)\n",g_fail?"FAIL":"PASS",g_fail);
  return g_fail?1:0;
}