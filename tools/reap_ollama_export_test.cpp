// reap_ollama_export_test.cpp — deterministic self-test for R12 Modelfile.
#include "reap_ollama_export.hpp"
#include <cstdio>
#include <fstream>
#include <sstream>
using namespace reap_ollama;
static int g_fail=0;
static void ck(bool ok,const char*n,double g,double e){std::printf("%-40s %s got=%.9g exp=%.9g\n",n,ok?"PASS":"FAIL",g,e);if(!ok)++g_fail;}
int main(){
  ModelFileSpec s; s.artifact_path="kimi-reap-q4.gguf";
  s.template_text="{{ .Prompt }}"; s.license="MIT"; s.temperature=0.7; s.top_p=0.95; s.top_k=40; s.num_ctx=8192; s.stop="\n\n";
  const std::string p="reap_modelfile_test.Modelfile";
  bool pub=publish(p,s);
  std::ifstream in(p); std::stringstream ss; ss<<in.rdbuf(); std::string body=ss.str();
  ck(pub,"publish",pub?1.0:0.0,1.0);
  ck(body.find("FROM kimi-reap-q4.gguf")!=std::string::npos,"from_line",1.0,1.0);
  ck(body.find("TEMPLATE")!=std::string::npos&&body.find("{{ .Prompt }}")!=std::string::npos,"template",1.0,1.0);
  ck(body.find("PARAMETER temperature 0.7")!=std::string::npos,"temperature",1.0,1.0);
  ck(body.find("PARAMETER num_ctx 8192")!=std::string::npos,"num_ctx",1.0,1.0);
  ck(body.find("LICENSE \"MIT\"")!=std::string::npos,"license",1.0,1.0);
  ck(body.find("PARAMETER stop")!=std::string::npos,"stop",1.0,1.0);
  std::remove(p.c_str());
  std::printf("R12_SELFTEST %s (fail=%d)\n",g_fail?"FAIL":"PASS",g_fail);
  return g_fail?1:0;
}