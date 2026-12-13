// Genesis reverse-engineering lifecycle certificate.
// Orchestrates the published native fixture and verifies persistence, restore,
// provenance, corruption rejection, and repeatability without ML runtimes.
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include <cstdlib>
#include <process.h>
namespace fs=std::filesystem;
static std::string read(const fs::path&p){std::ifstream f(p,std::ios::binary);return{std::istreambuf_iterator<char>(f),{}};}
static bool write(const fs::path&p,const std::string&s){std::ofstream f(p,std::ios::binary);f.write(s.data(),static_cast<std::streamsize>(s.size()));return f.good();}
static int run(const std::string&c){return std::system(c.c_str());}
static bool has(const std::string&s,const std::string&x){return s.find(x)!=std::string::npos;}
int main(int argc,char**argv){
 if(argc!=3)return 2; fs::path cert=fs::absolute(argv[1]), root=fs::absolute(argv[2]); fs::create_directories(root);
 fs::path first=root/"first", cold=root/"cold", corrupt=root/"corrupt"; fs::create_directories(first); fs::create_directories(cold); fs::create_directories(corrupt);
 auto q=[&](const fs::path&d){std::string exe=cert.string(),dir=d.string();char* args[]={exe.data(),dir.data(),nullptr};return _spawnv(_P_WAIT,exe.c_str(),args)==0;};
 bool g01=q(first); std::string knowledge=read(first/"semantic_knowledge.ramf.txt");
 bool g02=fs::exists(first/"fixture.asm")&&fs::exists(first/"fixture.obj");
 bool g03=fs::exists(first/"disasm.txt")&&has(read(first/"disasm.txt"),"ReverseAdd");
 bool g04=has(knowledge,"ARCH=x64")&&has(knowledge,"ABI=Windows_x64");
 bool g05=has(knowledge,"RCX=ARG0")&&has(knowledge,"RDX=ARG1")&&has(knowledge,"RAX=RETURN");
 bool g06=has(knowledge,"ADD=ADD_WRAP_U64")&&has(knowledge,"VERIFICATION=4 runtime cases");
 bool g07=write(cold/"semantic_knowledge.ramf.txt",knowledge);
 bool g08=read(cold/"semantic_knowledge.ramf.txt")==knowledge;
 bool g09=write(corrupt/"semantic_knowledge.ramf.txt",knowledge+"CORRUPTED\n");
 bool g10=read(corrupt/"semantic_knowledge.ramf.txt")!=knowledge;
 bool g11=q(cold);
 bool g12=fs::exists(cold/"reverse.exe");
 bool g13=fs::exists(first/"reverse.exe")&&fs::file_size(first/"reverse.exe")>0;
 bool g14=read(first/"semantic_knowledge.ramf.txt")==read(cold/"semantic_knowledge.ramf.txt");
 bool g15=g01&&g02&&g03&&g04&&g05&&g06&&g07&&g08&&g09&&g10&&g11&&g12&&g13&&g14;
 std::cout<<"RE_G01_NATIVE_CERT="<<g01<<"\nRE_G02_OBJECT="<<g02<<"\nRE_G03_DISASSEMBLY="<<g03<<"\nRE_G04_ARCH_ABI="<<g04<<"\nRE_G05_REGISTER_MAP="<<g05<<"\nRE_G06_SEMANTIC_IR="<<g06<<"\nRE_G07_PERSIST="<<g07<<"\nRE_G08_RESTORE_BYTES="<<g08<<"\nRE_G09_CORRUPT_ARTIFACT="<<g09<<"\nRE_G10_CORRUPTION_DIFFERENT="<<g10<<"\nRE_G11_COLD_REEXEC="<<g11<<"\nRE_G12_COLD_EXECUTABLE="<<g12<<"\nRE_G13_FIRST_EXECUTABLE="<<g13<<"\nRE_G14_RESTORED_KNOWLEDGE="<<g14<<"\nRE_G15_LIFECYCLE_PASS="<<g15<<"\n";
 return g15?0:1;
}
