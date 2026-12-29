// Standalone C++17 regression for strict Deep2 detoken UTF-8 validation.
#include "deep2/Deep2DetokenUtf8.hpp"
#include <cstdio>
#include <string>

int main() {
    int failures=0;
    auto check=[&](bool ok,const char* label) {
        if(!ok){std::fprintf(stderr,"FAIL %s\n",label);++failures;}
    };
    using Deep2::IsValidUtf8;
    check(IsValidUtf8("ASCII"),"ascii");
    check(IsValidUtf8(std::string("a\0b",3)),"embedded nul");
    check(IsValidUtf8(std::string("\xc2\xa2",2)),"two byte scalar");
    check(IsValidUtf8(std::string("\xe2\x82\xac",3)),"three byte scalar");
    check(IsValidUtf8(std::string("\xf0\x9f\x92\xa1",4)),"four byte scalar");
    check(!IsValidUtf8(std::string("\xc0\xaf",2)),"overlong two byte");
    check(!IsValidUtf8(std::string("\xe0\x80\x80",3)),"overlong three byte");
    check(!IsValidUtf8(std::string("\xf0\x80\x80\x80",4)),"overlong four byte");
    check(!IsValidUtf8(std::string("\xed\xa0\x80",3)),"surrogate high");
    check(!IsValidUtf8(std::string("\xed\xbf\xbf",3)),"surrogate low");
    check(!IsValidUtf8(std::string("\xf4\x90\x80\x80",4)),"above unicode limit");
    check(!IsValidUtf8(std::string("\xf5\x80\x80\x80",4)),"invalid leading byte");
    check(!IsValidUtf8(std::string("\x80",1)),"orphan continuation");
    check(!IsValidUtf8(std::string("\xc2",1)),"truncated two byte");
    check(!IsValidUtf8(std::string("\xe2\x82",2)),"truncated three byte");
    check(!IsValidUtf8(std::string("\xf0\x9f\x92",3)),"truncated four byte");
    check(!IsValidUtf8(std::string("\xe2\x28\xa1",3)),"invalid continuation");
    check(!IsValidUtf8(std::string("\xfe",1)),"invalid terminal lead");
    std::printf("DEEP2_UTF8_SCALAR_FAIL=%d\n",failures);
    return failures?1:0;
}
