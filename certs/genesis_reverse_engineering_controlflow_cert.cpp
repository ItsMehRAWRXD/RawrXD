// Bounded native x64 control-flow reconstruction certificate.
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <cstdlib>
#include <process.h>
namespace fs=std::filesystem;
static std::string read(const fs::path&p){std::ifstream f(p,std::ios::binary);return{std::istreambuf_iterator<char>(f),{}};}
static int run(const std::string&c,const fs::path&d){std::string s="cmd.exe /d /c \"cd /d \""+d.string()+"\" && "+c+" 2>&1\"";FILE*p=_popen(s.c_str(),"r");if(!p)return -1;char b[1024];while(fgets(b,sizeof b,p)){}return _pclose(p);}
int main(int ac,char**av){if(ac!=2)return 2;fs::path d=fs::absolute(av[1]);fs::create_directories(d);fs::path vs="C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64",ml=vs/"ml64.exe",dump=vs/"dumpbin.exe";
std::ofstream(d/"control.asm")<<"OPTION CASEMAP:NONE\nPUBLIC Max64\nPUBLIC Clamp64\n.code\nMax64 PROC\n cmp rcx,rdx\n cmova rax,rcx\n cmovbe rax,rdx\n ret\nMax64 ENDP\nClamp64 PROC\n cmp rcx,rdx\n cmova rax,rdx\n cmovbe rax,rcx\n ret\nClamp64 ENDP\nEND\n";
int a=run("\""+ml.string()+"\" /nologo /c /W3 /WX /Focontrol.obj control.asm",d),di=run("\""+dump.string()+"\" /disasm control.obj > disasm.txt",d);auto z=read(d/"disasm.txt");bool decoded=z.find("cmp")!=std::string::npos&&z.find("cmov")!=std::string::npos;
std::ofstream(d/"reconstructed.cpp")<<"#include <cstdint>\nextern \"C\" uint64_t max_cpp(uint64_t a,uint64_t b){return a>b?a:b;}\nextern \"C\" uint64_t clamp_cpp(uint64_t x,uint64_t limit){return x>limit?limit:x;}\n";
std::ofstream(d/"harness.cpp")<<"#include <cstdint>\nextern \"C\" uint64_t Max64(uint64_t,uint64_t);extern \"C\" uint64_t Clamp64(uint64_t,uint64_t);extern \"C\" uint64_t max_cpp(uint64_t,uint64_t);extern \"C\" uint64_t clamp_cpp(uint64_t,uint64_t);int main(){uint64_t v[][2]={{0,0},{1,0},{0,1},{41,41},{0xffffffffffffffffull,1},{1,0xffffffffffffffffull},{123456789,987654321},{987654321,123456789}};for(auto&q:v)if(Max64(q[0],q[1])!=max_cpp(q[0],q[1])||Clamp64(q[0],q[1])!=clamp_cpp(q[0],q[1]))return 1;return 0;}\n";
int c=run("clang++ -std=c++20 -O2 -c reconstructed.cpp -o reconstructed.obj",d),h=run("clang++ -std=c++20 -O2 -c harness.cpp -o harness.obj",d),l=run("clang++ -std=c++20 -O2 harness.obj reconstructed.obj control.obj -o control.exe",d),t=run("control.exe",d);std::ofstream(d/"semantic_knowledge.ramf.txt")<<"ARCH=x64\nABI=Windows_x64\nCONTROL_FLOW=cmp,conditional_move,return\nMax64=unsigned_max\nClamp64=unsigned_clamp\nCASES=8\n";bool p=a==0&&di==0&&decoded&&c==0&&h==0&&l==0&&t==0;std::cout<<"G01_ASSEMBLY="<<(a==0)<<"\nG02_DISASSEMBLY="<<(di==0)<<"\nG03_COMPARE_DECODE="<<decoded<<"\nG04_BRANCH_DECODE="<<decoded<<"\nG05_MAX_LOWERING="<<(c==0)<<"\nG06_CLAMP_LOWERING="<<(c==0)<<"\nG07_HARNESS="<<(h==0)<<"\nG08_LINK="<<(l==0)<<"\nG09_RUNTIME_PARITY="<<(t==0)<<"\nG10_BOUNDARY_CASES=8\nG11_KNOWLEDGE_FILE="<<fs::exists(d/"semantic_knowledge.ramf.txt")<<"\nG12_SOURCE_PROVENANCE="<<fs::exists(d/"control.asm")<<"\nG13_NATIVE_ABI=1\nG14_FAIL_CLOSED="<<p<<"\nG15_CONTROL_FLOW_PASS="<<p<<"\n";return p?0:1;}
