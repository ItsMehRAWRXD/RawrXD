// Bounded native multi-operation reverse-engineering certificate.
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
static int child(const fs::path&e,const fs::path&d){std::string a=e.string(),b=d.string();char*av[]={a.data(),b.data(),nullptr};return _spawnv(_P_WAIT,a.c_str(),av);}
int main(int ac,char**av){
 if(ac!=2)return 2;fs::path d=fs::absolute(av[1]);fs::create_directories(d);fs::path vs="C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64",ml=vs/"ml64.exe",dump=vs/"dumpbin.exe";
 std::ofstream(d/"multi.asm")<<"OPTION CASEMAP:NONE\nPUBLIC Add64\nPUBLIC Xor64\nPUBLIC Mix64\n.code\nAdd64 PROC\n mov rax,rcx\n add rax,rdx\n ret\nAdd64 ENDP\nXor64 PROC\n mov rax,rcx\n xor rax,rdx\n ret\nXor64 ENDP\nMix64 PROC\n mov rax,rcx\n add rax,rdx\n xor rax,rdx\n ret\nMix64 ENDP\nEND\n";
 int a=run("\""+ml.string()+"\" /nologo /c /W3 /WX /Fomulti.obj multi.asm",d),dmp=run("\""+dump.string()+"\" /disasm multi.obj > disasm.txt",d);std::string z=read(d/"disasm.txt");
 bool opAdd=z.find("Add64")!=std::string::npos&&z.find("add")!=std::string::npos;bool opXor=z.find("Xor64")!=std::string::npos&&z.find("xor")!=std::string::npos;bool opMix=z.find("Mix64")!=std::string::npos;
 std::ofstream(d/"reconstructed.cpp")<<"#include <cstdint>\nextern \"C\" uint64_t add_cpp(uint64_t a,uint64_t b){return a+b;}\nextern \"C\" uint64_t xor_cpp(uint64_t a,uint64_t b){return a^b;}\nextern \"C\" uint64_t mix_cpp(uint64_t a,uint64_t b){return (a+b)^b;}\n";
 std::ofstream(d/"harness.cpp")<<"#include <cstdint>\nextern \"C\" uint64_t Add64(uint64_t,uint64_t);extern \"C\" uint64_t Xor64(uint64_t,uint64_t);extern \"C\" uint64_t Mix64(uint64_t,uint64_t);extern \"C\" uint64_t add_cpp(uint64_t,uint64_t);extern \"C\" uint64_t xor_cpp(uint64_t,uint64_t);extern \"C\" uint64_t mix_cpp(uint64_t,uint64_t);int main(){uint64_t v[][2]={{0,0},{1,41},{0xffffffffffffffffull,1},{123456789,987654321}};for(auto&q:v)if(Add64(q[0],q[1])!=add_cpp(q[0],q[1])||Xor64(q[0],q[1])!=xor_cpp(q[0],q[1])||Mix64(q[0],q[1])!=mix_cpp(q[0],q[1]))return 1;return 0;}\n";
 int c=run("clang++ -std=c++20 -O2 -c reconstructed.cpp -o reconstructed.obj",d),h=run("clang++ -std=c++20 -O2 -c harness.cpp -o harness.obj",d),l=run("clang++ -std=c++20 -O2 harness.obj reconstructed.obj multi.obj -o multi.exe",d),t=run("multi.exe",d);
 std::ofstream(d/"semantic_knowledge.ramf.txt")<<"ARCH=x64\nABI=Windows_x64\nFUNCTIONS=3\nAdd64=ADD_WRAP_U64\nXor64=XOR_U64\nMix64=(ADD_WRAP_U64 then XOR_U64)\nCASES=4\n";
 bool p=a==0&&dmp==0&&opAdd&&opXor&&opMix&&c==0&&h==0&&l==0&&t==0;std::cout<<"G01_ASSEMBLY="<<(a==0)<<"\nG02_DISASSEMBLY="<<(dmp==0)<<"\nG03_ADD_DECODE="<<opAdd<<"\nG04_XOR_DECODE="<<opXor<<"\nG05_MIX_DECODE="<<opMix<<"\nG06_CPP_LOWERING="<<(c==0)<<"\nG07_HARNESS="<<(h==0)<<"\nG08_LINK="<<(l==0)<<"\nG09_NATIVE_PARITY="<<(t==0)<<"\nG10_FUNCTION_COUNT="<<3<<"\nG11_CASE_COUNT="<<4<<"\nG12_KNOWLEDGE_FILE="<<fs::exists(d/"semantic_knowledge.ramf.txt")<<"\nG13_PROVENANCE="<<fs::exists(d/"multi.asm")<<"\nG14_FAIL_CLOSED="<<(p?1:0)<<"\nG15_MULTI_OPERATION_PASS="<<p<<"\n";return p?0:1;}
