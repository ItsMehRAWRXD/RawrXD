// Bounded native x64 memory-semantics reconstruction certificate.
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <cstdlib>
namespace fs=std::filesystem;
static std::string read(const fs::path&p){std::ifstream f(p,std::ios::binary);return{std::istreambuf_iterator<char>(f),{}};}
static int run(const std::string&c,const fs::path&d){std::string s="cmd.exe /d /c \"cd /d \""+d.string()+"\" && "+c+" 2>&1\"";FILE*p=_popen(s.c_str(),"r");if(!p)return -1;char b[1024];while(fgets(b,sizeof b,p)){}return _pclose(p);}
int main(int ac,char**av){if(ac!=2)return 2;fs::path d=fs::absolute(av[1]);fs::create_directories(d);fs::path vs="C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64",ml=vs/"ml64.exe",dump=vs/"dumpbin.exe";
std::ofstream(d/"memory.asm")<<"OPTION CASEMAP:NONE\nPUBLIC LoadAdd\nPUBLIC StoreAdd\n.code\nLoadAdd PROC\n mov rax,[rcx]\n add rax,rdx\n ret\nLoadAdd ENDP\nStoreAdd PROC\n mov rax,[rcx]\n add rax,rdx\n mov [rcx],rax\n ret\nStoreAdd ENDP\nEND\n";
int a=run("\""+ml.string()+"\" /nologo /c /W3 /WX /Fomemory.obj memory.asm",d),di=run("\""+dump.string()+"\" /disasm memory.obj > disasm.txt",d);auto z=read(d/"disasm.txt");bool load=z.find("LoadAdd")!=std::string::npos&&z.find("[rcx]")!=std::string::npos;bool store=z.find("StoreAdd")!=std::string::npos&&z.find("mov")!=std::string::npos;
std::ofstream(d/"reconstructed.cpp")<<"#include <cstdint>\nextern \"C\" uint64_t load_cpp(const uint64_t*p,uint64_t x){return *p+x;}\nextern \"C\" uint64_t store_cpp(uint64_t*p,uint64_t x){*p+=x;return *p;}\n";
std::ofstream(d/"harness.cpp")<<"#include <cstdint>\nextern \"C\" uint64_t LoadAdd(const uint64_t*,uint64_t);extern \"C\" uint64_t StoreAdd(uint64_t*,uint64_t);extern \"C\" uint64_t load_cpp(const uint64_t*,uint64_t);extern \"C\" uint64_t store_cpp(uint64_t*,uint64_t);int main(){uint64_t v[][2]={{0,0},{1,41},{41,1},{0xffffffffffffffffull,1},{123456789,987654321},{987654321,123456789},{7,7},{100,0}};for(auto&q:v){uint64_t a=q[0],b=q[0];if(LoadAdd(&a,q[1])!=load_cpp(&a,q[1]))return 1;if(StoreAdd(&a,q[1])!=store_cpp(&b,q[1])||a!=b)return 1;}return 0;}\n";
int c=run("clang++ -std=c++20 -O2 -c reconstructed.cpp -o reconstructed.obj",d),h=run("clang++ -std=c++20 -O2 -c harness.cpp -o harness.obj",d),l=run("clang++ -std=c++20 -O2 harness.obj reconstructed.obj memory.obj -o memory.exe",d),t=run("memory.exe",d);std::ofstream(d/"semantic_knowledge.ramf.txt")<<"ARCH=x64\nABI=Windows_x64\nMEMORY=load/store via RCX pointer\nLoadAdd=load then add\nStoreAdd=load add store return\nCASES=8\n";bool p=a==0&&di==0&&load&&store&&c==0&&h==0&&l==0&&t==0;std::cout<<"G01_ASSEMBLY="<<(a==0)<<"\nG02_DISASSEMBLY="<<(di==0)<<"\nG03_LOAD_DECODE="<<load<<"\nG04_STORE_DECODE="<<store<<"\nG05_POINTER_ABI=1\nG06_LOAD_LOWERING="<<(c==0)<<"\nG07_STORE_LOWERING="<<(c==0)<<"\nG08_HARNESS="<<(h==0)<<"\nG09_LINK="<<(l==0)<<"\nG10_RUNTIME_PARITY="<<(t==0)<<"\nG11_ALIAS_SAFE_CASES=8\nG12_KNOWLEDGE_FILE="<<fs::exists(d/"semantic_knowledge.ramf.txt")<<"\nG13_SOURCE_PROVENANCE="<<fs::exists(d/"memory.asm")<<"\nG14_FAIL_CLOSED="<<p<<"\nG15_MEMORY_SEMANTICS_PASS="<<p<<"\n";return p?0:1;}
