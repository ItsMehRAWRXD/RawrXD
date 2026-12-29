#include "debug/PendingSourceBreakpoints.hpp"
#include <cstdio>
using namespace RawrXD::Debug;
int main() {
    PendingSourceBreakpoints b;
    int errors=0;
    auto check=[&](bool valid,const char* name) {
        if(!valid) { ++errors; std::fprintf(stderr,"FAIL %s\n",name); }
    };
    check(b.insert("main.cpp",4),"first breakpoint");
    check(b.insert("main.cpp",10),"second breakpoint same file");
    check(b.insert("lib.cpp",7),"different file breakpoint");
    check(b.count()==3,"three requests retained");
    check(b.contains("main.cpp",4)&&b.contains("main.cpp",10),"no file-level overwrite");
    check(!b.insert("main.cpp",4)&&b.count()==3,"duplicate request idempotent");
    check(!b.insert("main.cpp",0)&&!b.insert("",7),"invalid request rejected");
    check(b.erase("main.cpp",4)&&!b.contains("main.cpp",4),"remove exact line");
    check(b.contains("main.cpp",10)&&b.contains("lib.cpp",7),"remove preserves other lines");
    check(!b.erase("main.cpp",4),"double removal rejected");
    b.clear();
    check(b.count()==0&&!b.contains("lib.cpp",7),"clean session reset");
    std::printf("DAP_PENDING_BREAKPOINTS_FAIL=%d\n",errors);
    return errors?1:0;
}
