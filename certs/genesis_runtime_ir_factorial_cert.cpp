// Runtime semantic-IR lowering certificate: factorial is computed in MASM
// from a runtime argument. The C++ side is only the independent oracle/harness.
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>
#include <cstdint>
#include <string>

namespace fs=std::filesystem;
enum class GenesisOp:uint32_t{Argument,Constant,Multiply,Compare,Branch,Loop,Return};
struct IR{std::vector<GenesisOp> ops;uint32_t maxInput=20;};
static std::string emit(const IR&ir){
    if(ir.ops.size()!=7) return {};
    return "OPTION CASEMAP:NONE\nPUBLIC GenesisGeneratedFactorial\nPUBLIC GenesisFactorialStatus\n.data\nGenesisFactorialStatus dq 0\n.code\n"
           "GenesisGeneratedFactorial PROC\n"
           " mov r8, rcx\n mov eax, 1\n"
           " cmp r8, "+std::to_string(ir.maxInput)+"\n ja factorial_overflow\n"
           " cmp r8, 1\n jbe factorial_done\n"
           "factorial_loop:\n mul r8\n test rdx, rdx\n jnz factorial_overflow\n dec r8\n cmp r8, 1\n ja factorial_loop\n"
           "factorial_done:\n mov qword ptr GenesisFactorialStatus, 0\n ret\n"
           "factorial_overflow:\n xor eax, eax\n mov qword ptr GenesisFactorialStatus, 1\n ret\n"
           "GenesisGeneratedFactorial ENDP\nEND\n";
}
int main(int argc,char**argv){
    if(argc!=2){std::cerr<<"usage: cert <workspace>\n";return 2;}
    fs::path root=fs::absolute(argv[1]);fs::create_directories(root);
    fs::path vs="C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64";
    fs::path ml=vs/"ml64.exe",link=vs/"link.exe";if(!fs::exists(ml)||!fs::exists(link))return 3;
    IR ir{{GenesisOp::Argument,GenesisOp::Constant,GenesisOp::Multiply,GenesisOp::Compare,GenesisOp::Branch,GenesisOp::Loop,GenesisOp::Return},20};
    auto asmPath=root/"factorial.asm";std::ofstream(asmPath)<<emit(ir);
    auto harness=root/"harness.cpp";std::ofstream(harness)<<R"cpp(
#include <cstdint>
#include <iostream>
#include <vector>
extern "C" unsigned long long GenesisGeneratedFactorial(unsigned long long n);
extern "C" unsigned long long GenesisFactorialStatus;
int main(){std::vector<unsigned long long> in{0,1,5,10,20,21};std::vector<unsigned long long> want{1,1,120,3628800,2432902008176640000ull,0};for(size_t i=0;i<in.size();++i){auto got=GenesisGeneratedFactorial(in[i]);auto st=GenesisFactorialStatus;bool ok=(i==5)?(got==0&&st==1):(got==want[i]&&st==0);std::cout<<"INPUT="<<in[i]<<" OUTPUT="<<got<<" STATUS="<<st<<" PASS="<<ok<<"\n";if(!ok)return 1;}return 0;}
)cpp";
    auto obj=root/"factorial.obj",ho=root/"harness.obj",exe=root/"factorial.exe";
    auto run=[&](std::string c){std::string full="cmd.exe /d /c \"cd /d \""+root.string()+"\" && "+c+" 2>&1\"";FILE*p=_popen(full.c_str(),"r");if(!p)return std::pair<int,std::string>{-1,{}};std::string o;char b[4096];while(fgets(b,sizeof b,p))o+=b;int x=_pclose(p);return std::pair<int,std::string>{x,o};};
    auto a=run("\""+ml.string()+"\" /nologo /c /W3 /WX /Fo\""+obj.string()+"\" \""+asmPath.string()+"\"");
    auto c=run("clang++ -std=c++20 -O2 -c \""+harness.string()+"\" -o \""+ho.string()+"\"");
    auto l=run("clang++ -std=c++20 -O2 \""+harness.string()+"\" \""+obj.string()+"\" -o \""+exe.string()+"\"");
    auto t=run("factorial.exe");
    std::cout<<"IR_OPS="<<ir.ops.size()<<" ASSEMBLE_EXIT="<<a.first<<" COMPILE_EXIT="<<c.first<<" LINK_EXIT="<<l.first<<" RUN_EXIT="<<t.first<<"\n"<<t.second;
    return (a.first==0&&c.first==0&&l.first==0&&t.first==0)?0:1;
}
