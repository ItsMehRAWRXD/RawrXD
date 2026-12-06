// Test the file-local scalar routines directly; compile this TU alone.
#include "../src/deep2/asm_stubs.cpp"
#include <cstdio>
static const float oracle[16]={0,.5f,1,1.5f,2,3,4,6,-0.f,-.5f,-1,-1.5f,-2,-3,-4,-6};
static bool codes(){for(unsigned i=0;i<16;++i){float v=decodeE2M1(uint8_t(i));if(v!=oracle[i]||std::signbit(v)!=std::signbit(oracle[i]))return false;}return true;}
int main(){int failures=0;auto check=[&](const char* n,bool ok){std::printf("%s=%s\n",n,ok?"PASS":"FAIL");failures+=!ok;};check("codes",codes());return failures?1:0;}
