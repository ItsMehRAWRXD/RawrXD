// reap_unified_receipt_test.cpp — self-test: UNVERIFIED for missing evidence.
#define main reap_unified_receipt_cli_main
#include "reap_unified_receipt.cpp"
#undef main
#include <cstdio>
#include <fstream>
static int g_fail=0;
static void ck(bool ok,const char*n){std::printf("%-42s %s\n",n,ok?"PASS":"FAIL");if(!ok)++g_fail;}
int main(){
  // Physical: full PASS evidence.
  { std::ofstream o("m1.kv"); o<<"mode=PHYSICAL\nbackend=CPU\nparity=PASS\nparity_maxabs=0.0001\nquality=PASS\nquality_floor=0.8\nartifact_bytes=2960\npeak_ram=100\npeak_vram=0\nstatus=PASS\n"; }
  // Virtual: missing parity/quality evidence -> UNVERIFIED, cert HELD.
  { std::ofstream o("m2.kv"); o<<"mode=VIRTUAL\nbackend=CPU\nstatus=UNVERIFIED\n"; }
  std::string r = reap_receipt::emit({"m1.kv","m2.kv"},"abc123","def456","ghi789");
  ck(r.find("\"certification\": \"HELD\"")!=std::string::npos,"missing_evidence_holds_cert");
  ck(r.find("\"parity\":\"UNVERIFIED\"")!=std::string::npos,"missing_parity_unverified");
  ck(r.find("\"source_commit\": \"abc123\"")!=std::string::npos,"commit_bound");
  // Only m1 (full PASS) -> cert PASS.
  std::string r2 = reap_receipt::emit({"m1.kv"},"abc","def","ghi");
  ck(r2.find("\"certification\": \"PASS\"")!=std::string::npos,"full_pass_certifies");
  // A FAIL parity -> HELD.
  { std::ofstream o("m3.kv"); o<<"mode=STREAMING\nparity=FAIL\nparity_maxabs=5.0\nquality=PASS\nquality_floor=0.8\nstatus=FAIL\n"; }
  std::string r3 = reap_receipt::emit({"m1.kv","m3.kv"},"a","b","c");
  ck(r3.find("\"certification\": \"HELD\"")!=std::string::npos,"fail_holds_cert");
  std::remove("m1.kv");std::remove("m2.kv");std::remove("m3.kv");
  std::printf("UNIFIED_RECEIPT_SELFTEST %s (fail=%d)\n",g_fail?"FAIL":"PASS",g_fail);
  return g_fail?1:0;
}