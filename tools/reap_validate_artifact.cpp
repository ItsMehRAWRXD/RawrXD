// reap_validate_artifact.cpp — independent GGUF artifact validator (EXP-10).
// Uses reap_gguf_independent_reader.hpp (NO GGUFLoader). Prints tensors+dims.
#include "reap_gguf_independent_reader.hpp"
#include <cstdio>
#include <fstream>
#include <vector>
int main(int argc,char**argv){
  if(argc<2){std::printf("usage: reap_validate_artifact <file.gguf>\n");return 2;}
  std::ifstream in(argv[1],std::ios::binary);
  std::vector<uint8_t> b((std::istreambuf_iterator<char>(in)),std::istreambuf_iterator<char>());
  auto h=reap_gguf::parse(b.data(),b.size());
  if(!h.ok){std::printf("INVALID: %s\n",h.error.c_str());return 1;}
  std::printf("VALID version=%u tensors=%zu\n",h.version,h.tensors.size());
  for(auto&t:h.tensors){
    std::printf("  %s dims=[",t.name.c_str());
    for(size_t i=0;i<t.dims.size();++i)std::printf("%llu%s",(unsigned long long)t.dims[i],i+1<t.dims.size()?",":"");
    std::printf("] type=%u offset=%llu\n",t.type,(unsigned long long)t.offset);
  }
  return 0;
}