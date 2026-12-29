#include "debug/DapBreakpointValidation.hpp"
#include <cstdio>
#include <string>
using RawrXD::Debug::ValidSourceBreakpoint;
int main() {
    int failed=0;
    auto check=[&](bool yes, const char* name) {
        if (!yes) { std::fprintf(stderr,"FAIL %s\n",name); ++failed; }
    };
    check(ValidSourceBreakpoint("main.cpp",1),"relative source allowed");
    check(ValidSourceBreakpoint("C:\\project\\main.cpp",42),"absolute source allowed");
    check(ValidSourceBreakpoint("src/ß.cpp",7),"UTF-8 path allowed");
    check(!ValidSourceBreakpoint("",1),"empty source rejected");
    check(!ValidSourceBreakpoint("main.cpp",0),"zero line rejected");
    check(!ValidSourceBreakpoint(" \t ",4),"blank source rejected");
    check(!ValidSourceBreakpoint(std::string_view("ab\0cd",5),4),"NUL-in-path rejected");
    check(!ValidSourceBreakpoint("ab\ncd",4),"linebreak rejected");
    check(!ValidSourceBreakpoint("ab\rcd",4),"carriage-return rejected");
    check(!ValidSourceBreakpoint(std::string(32768,'x'),4),"overlong path rejected");
    std::printf("DAP_BREAKPOINT_VALIDATION_FAIL=%d\n",failed);
    return failed?1:0;
}
