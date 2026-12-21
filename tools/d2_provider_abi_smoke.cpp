#include <iostream>
#include "../src/deep2/D2Provider.h"
int main(){
    D2_PROVIDER p{};
    p.abi_version=1; p.struct_size=sizeof(p);
    p.capabilities=D2_PROVIDER_CAP_METADATA|D2_PROVIDER_CAP_TENSORS|D2_PROVIDER_CAP_BOUNDED_MAP|D2_PROVIDER_CAP_VALIDATE;
    const bool layout=p.struct_size==104 && sizeof(D2_PROVIDER)==104;
    std::cout<<"DTA_BATCH=1\nDTA_PROVIDER_ABI="<<(layout?"PASS":"FAIL")
             <<"\nDTA_PROVIDER_ABI_SIZE="<<sizeof(D2_PROVIDER)
             <<"\nDTA_PROVIDER_LIFECYCLE=CONTRACT_DEFINED"
             <<"\nDTA_GGUF_PROVIDER=PENDING\nDTA_EXISTING_INFERENCE_REGRESSION=PENDING"
             <<"\nDTA_RETAINED_PROVIDER=PENDING\nPROCESS_EXIT="<<(layout?0:1)<<"\n";
    return layout?0:1;
}
