// Source-independent regression for native Deep2 stream terminal truth.
#include "deep2/Deep2StreamCompletion.hpp"
#include <cstdio>
int main() {
    using Deep2::stream_parity::StreamCompletionPass;
    int failures=0;
    const auto check=[&](bool ok,const char* label) {
        if (!ok) { std::fprintf(stderr,"FAIL %s\n",label);++failures; }
    };
    check(StreamCompletionPass(true,false,4,4),"complete token stream");
    check(StreamCompletionPass(true,false,5,4),"unemitted final EOS allowed");
    check(!StreamCompletionPass(false,false,4,4),"partial generation never complete");
    check(!StreamCompletionPass(true,true,4,4),"cancellation never complete");
    check(!StreamCompletionPass(true,false,0,0),"zero generated tokens");
    check(!StreamCompletionPass(true,false,4,0),"no delivered tokens");
    check(!StreamCompletionPass(true,false,4,5),"callback excess rejected");
    std::printf("DEEP2_STREAM_COMPLETION_FAIL=%d\n",failures);
    return failures?1:0;
}
