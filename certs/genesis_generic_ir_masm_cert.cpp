// Generic instruction-by-instruction lowering certificate.
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>
#include <string>
namespace fs=std::filesystem;
enum class Op{Arg0,Arg1,Add,Mul,Return};
struct IR{std::string name;std::vector<Op> ops;};
static std::string lower(const IR&ir){
 std::string s="OPTION CASEMAP:NONE\nPUBLIC "+ir.name+"\n.code\n"+ir.name+" PROC\n";bool a0=false,a1=false;
 for(auto op:ir.ops){switch(op){case Op::Arg0:s+=" mov rax, rcx\n";a0=true;break;case Op::Arg1:s+=" mov r8, rdx\n";a1=true;break;case Op::Add:s+=" add rax, r8\n";break;case Op::Mul:s+=" imul rax, r8\n";break;case Op::Return:s+=" ret\n";break;}}
 if(!a0||!a1)return{};return s+ir.name+" ENDP\n";
}
static bool run(const std::string&cmd,const fs::path&cwd,DWORD&ec,std::string&out){
 std::string f="cmd.exe /d /c \"cd /d \""+cwd.string()+"\" && "+cmd+" 2>&1\"";FILE*p=_popen(f.c_str(),"r");if(!p)return false;char b[4096];while(fgets(b,sizeof b,p))out+=b;ec=_pclose(p);return true;
}
int main(int argc,char**argv){
 if(argc!=2)return 2;fs::path root=fs::absolute(argv[1]);fs::create_directories(root);fs::path vs="C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64",ml=vs/"ml64.exe";if(!fs::exists(ml))return 3;
 std::vector<IR> irs{{"GeneratedAdd",{Op::Arg0,Op::Arg1,Op::Add,Op::Return}},{"GeneratedMultiply",{Op::Arg0,Op::Arg1,Op::Mul,Op::Return}}};
 std::ofstream(root/"generated.asm")<<lower(irs[0])+lower(irs[1])+"END\n";
 std::ofstream(root/"harness.cpp")<<R"cpp(#include <iostream>
extern "C" long long GeneratedAdd(long long,long long);
extern "C" long long GeneratedMultiply(long long,long long);
int main(){if(GeneratedAdd(-7,49)!=42)return 1;if(GeneratedMultiply(-7,-6)!=42)return 2;std::cout<<"ADD=42 MULTIPLY=42\n";return 0;}
)cpp";
 DWORD ec=1;std::string out;bool a=run("\""+ml.string()+"\" /nologo /c /W3 /WX /Fogenerated.obj generated.asm",root,ec,out)&&ec==0;bool c=a&&run("clang++ -std=c++20 -O2 -c harness.cpp -o harness.obj",root,ec,out)&&ec==0;bool l=c&&run("clang++ -std=c++20 -O2 harness.cpp generated.obj -o generic.exe",root,ec,out)&&ec==0;bool t=l&&run("generic.exe",root,ec,out)&&ec==0;std::cout<<"IR_FUNCTIONS=2 ASSEMBLE="<<a<<" COMPILE="<<c<<" LINK="<<l<<" RUN="<<t<<"\n"<<out;return(a&&c&&l&&t)?0:1;
}
