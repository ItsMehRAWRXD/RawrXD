// reap_gguf_independent_reader_test.cpp — deterministic self-test (P0-01 step 10).
#include "reap_gguf_independent_reader.hpp"
#include <cstdio>
#include <cstring>
#include <vector>
using namespace reap_gguf;
static int g_fail=0;
static void ck(bool ok,const char*n,double g,double e){std::printf("%-40s %s got=%.9g exp=%.9g\n",n,ok?"PASS":"FAIL",g,e);if(!ok)++g_fail;}
static void u32(std::vector<uint8_t>&b,uint32_t v){auto*q=(uint8_t*)&v;b.insert(b.end(),q,q+4);}
static void u64(std::vector<uint8_t>&b,uint64_t v){auto*q=(uint8_t*)&v;b.insert(b.end(),q,q+8);}
static void str(std::vector<uint8_t>&b,const std::string&s){u64(b,s.size());b.insert(b.end(),s.begin(),s.end());}
int main(){
  std::vector<uint8_t> b;
  b.insert(b.end(),{'G','G','U','F'}); u32(b,3); u64(b,1); u64(b,1);
  str(b,"general.architecture"); u32(b,8); str(b,"kimi");     // metadata string
  str(b,"blk.0.ffn.weight"); u32(b,1); u64(b,256); u32(b,2); u64(b,0); // tensor
  Header h=parse(b.data(),b.size());
  ck(h.ok&&h.version==3&&h.tensor_count==1&&h.tensors.size()==1,"parse_ok",h.ok?1.0:0.0,1.0);
  ck(h.tensors[0].name=="blk.0.ffn.weight"&&h.tensors[0].dims[0]==256,"tensor_fields",h.tensors[0].dims.empty()?0.0:(double)h.tensors[0].dims[0],256.0);
  // Bad magic rejected.
  b[0]='X';
  Header bad=parse(b.data(),b.size());
  ck(!bad.ok&&bad.error.find("magic")!=std::string::npos,"bad_magic_rejected",bad.ok?1.0:0.0,0.0);
  // Truncated rejected.
  std::vector<uint8_t> t(b.begin(),b.begin()+6);
  Header tr=parse(t.data(),t.size());
  ck(!tr.ok,"truncated_rejected",tr.ok?1.0:0.0,0.0);
  std::printf("GGUF_READER_SELFTEST %s (fail=%d)\n",g_fail?"FAIL":"PASS",g_fail);
  return g_fail?1:0;
}