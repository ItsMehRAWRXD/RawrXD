#include "debug/DebugExceptionPolicy.hpp"
#include <cstdio>
using namespace RawrXD::Debug;

int main() {
    int failures=0;
    const auto check=[&](bool pass, const char* label) {
        if (!pass) { std::fprintf(stderr,"FAIL %s\n",label); ++failures; }
    };
    check(ClassifyDebugException(0x80000003u)==DebugExceptionDisposition::HandleTrap,
          "breakpoint is debugger-owned");
    check(ClassifyDebugException(0x80000004u)==DebugExceptionDisposition::HandleTrap,
          "single-step is debugger-owned");
    check(ClassifyDebugException(0xC0000005u)==DebugExceptionDisposition::PropagateFault,
          "access violation is never swallowed");
    check(ClassifyDebugException(0xC000001Du)==DebugExceptionDisposition::PropagateFault,
          "illegal instruction is never swallowed");
    check(ClassifyDebugException(0xC00000FDu)==DebugExceptionDisposition::PropagateFault,
          "stack overflow is never swallowed");
    check(ClassifyDebugException(0)==DebugExceptionDisposition::PropagateFault,
          "unknown code is propagated");
    return failures ? 1 : 0;
}
