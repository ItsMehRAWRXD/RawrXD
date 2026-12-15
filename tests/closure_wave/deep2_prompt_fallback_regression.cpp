#include "deep2/Deep2PromptTemplatePolicy.hpp"
#include <cstdio>
#include <string>
int main() {
    using Deep2::Deep2ApplySupportedPromptTemplate;
    int failures=0;
    const auto check=[&](bool ok,const char* name) {
        if(!ok){std::fprintf(stderr,"FAIL %s\n",name);++failures;}
    };
    const std::string plain="The capital of France is";
    check(Deep2ApplySupportedPromptTemplate("unknown-arch","unknown-name","","","",plain)==plain,
          "unknown architecture keeps literal raw prompt");
    check(Deep2ApplySupportedPromptTemplate("gpt-oss","gpt-oss","unsupported-example","","",plain)==plain,
          "unrecognized GPT-OSS metadata cannot invent ChatML/Harmony");
    const auto known=Deep2ApplySupportedPromptTemplate("qwen2","","","","","Hi");
    check(known.find("Hi")!=std::string::npos && known.find("assistant")!=std::string::npos && known!="Hi",
          "recognized Qwen format preserves user content and generation prefix");
    check(Deep2ApplySupportedPromptTemplate("unknown","","","","","")=="",
          "unknown metadata with empty input remains exact empty input");
    const auto alias=Deep2ApplySupportedPromptTemplate("unknown","tinyllama","","","","hello");
    check(alias!="hello" && alias.find("hello")!=std::string::npos,
          "recognized model-family alias may select trained prompt format");
    std::printf("DEEP2_PROMPT_FALLBACK_FAIL=%d\n",failures);
    return failures?1:0;
}
