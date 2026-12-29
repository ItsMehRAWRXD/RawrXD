// reap_calib_checkpoint_test.cpp — deterministic self-test for R17.
#include "reap_calib_checkpoint.hpp"
#include <cstdio>
#include <vector>
using namespace reap_calib;
static int g_fail=0;
static void ck(bool ok,const char*n,double g,double e){std::printf("%-40s %s got=%.9g exp=%.9g\n",n,ok?"PASS":"FAIL",g,e);if(!ok)++g_fail;}
int main(){
  Checkpoint c; c.model_id="kimi-k2"; c.shard_hashes={"aa","bb"}; c.config_id="cfg1";
  c.dataset_id="ds1"; c.cursor=1234; c.expert_stats={0.1f,0.2f,0.3f}; c.rng_state=98765;
  const std::string p="reap_calib_ckpt_test.bin";
  bool pub=publish(p,c);
  auto r=deserialize(std::vector<uint8_t>{}, "", ""); // empty -> truncated
  // Read back and load.
  std::vector<uint8_t> raw; { std::ifstream in(p,std::ios::binary); raw.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()); }
  auto L=deserialize(raw,"kimi-k2","cfg1");
  ck(pub&&L.ok&&L.cp.cursor==1234&&L.cp.expert_stats.size()==3&&L.cp.rng_state==98765,"roundtrip_resume",L.ok?L.cp.cursor:0.0,1234.0);
  // Corrupt -> integrity reject.
  raw[0]^=0xFF;
  auto C=deserialize(raw,"kimi-k2","cfg1");
  ck(!C.ok&&C.error.find("integrity")!=std::string::npos,"corrupted_rejected",C.ok?1.0:0.0,0.0);
  // Restore + incompatible model/config reject.
  { std::ifstream in(p,std::ios::binary); raw.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()); }
  auto M=deserialize(raw,"other-model","cfg1");
  ck(!M.ok&&M.error.find("incompatible")!=std::string::npos,"incompatible_model_rejected",M.ok?1.0:0.0,0.0);
  auto G=deserialize(raw,"kimi-k2","other-cfg");
  ck(!G.ok&&G.error.find("incompatible")!=std::string::npos,"incompatible_config_rejected",G.ok?1.0:0.0,0.0);
  std::remove(p.c_str());
  std::printf("R17_SELFTEST %s (fail=%d)\n",g_fail?"FAIL":"PASS",g_fail);
  return g_fail?1:0;
}