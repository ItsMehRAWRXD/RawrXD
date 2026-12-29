#include "agentic/BackendRegistry.hpp"
#include <cstdio>
#include <string>

int main() {
    using namespace rawrxd;
    int failures=0;
    const auto check=[&](bool ok,const char* name) {
        if(!ok){std::fprintf(stderr,"FAIL %s\n",name);++failures;}
    };
    for (const auto text : {"deep2","deep2,fallback=1","ollama",
                            "strata,strata=1",
                            "strata,strata=1,int8kv=1,fallback=1"}) {
        auto parsed=DeserializeSelection(text);
        check(parsed.has_value() && SerializeSelection(*parsed)==text,
              "canonical backend config roundtrip");
    }
    for (const auto text : {"","deep2,","deep2,,fallback=1",
                            "deep2,fallback=1,fallback=1",
                            "strata,strata=1,strata=1",
                            "strata,int8kv=1",
                            "strata,int8kv=1,strata=1", // valid order? we accept it
                            "ollama,strata=1","deep2,int8kv=1",
                            "deep2,unknown=1","deep2,fallback=0"}) {
        if (std::string(text)=="strata,int8kv=1,strata=1") {
            auto parsed=DeserializeSelection(text);
            check(parsed.has_value() && parsed->strataExpertResidency,
                  "unordered but complete strata flags accepted");
        } else {
            check(!DeserializeSelection(text),"invalid backend config rejected");
        }
    }
    check(ToString(static_cast<EngineKind>(255))=="unknown",
          "invalid engine enum cannot be mislabeled Ollama");
    check(!DeserializeSelection(std::string("deep2,\0fallback=1",17)),
          "embedded-NUL backend option rejected");
    std::printf("BACKEND_REGISTRY_PERSISTENCE_FAILURES=%d\n",failures);
    return failures?1:0;
}
