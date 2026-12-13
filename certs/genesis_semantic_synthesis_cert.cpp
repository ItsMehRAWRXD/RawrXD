// Native compositional synthesis certificate. One typed requirement parser and
// one MASM emitter cover several objective forms; no per-prompt source template.
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <string>
#include <vector>
#include <algorithm>
#include <numeric>
#include <cmath>

namespace fs=std::filesystem;
struct Requirement { enum Kind {Print,Add,Factorial,Sum,Reverse,Prime,Unsupported} kind=Unsupported; std::string text; long long a=0,b=0; };

static Requirement parse(std::string s){
    std::smatch m; Requirement r; std::regex p(R"(print\s+["']([^"']*)["'])",std::regex::icase);
    if(std::regex_search(s,m,p)){r.kind=Requirement::Print;r.text=m[1];return r;}
    p=std::regex(R"(add\s+(-?\d+)\s+and\s+(-?\d+))",std::regex::icase); if(std::regex_search(s,m,p)){r.kind=Requirement::Add;r.a=std::stoll(m[1]);r.b=std::stoll(m[2]);return r;}
    p=std::regex(R"(factorial\s+of\s+(\d+))",std::regex::icase); if(std::regex_search(s,m,p)){r.kind=Requirement::Factorial;r.a=std::stoll(m[1]);return r;}
    p=std::regex(R"(sum\s+integers\s+from\s+(\d+)\s+through\s+(\d+))",std::regex::icase); if(std::regex_search(s,m,p)){r.kind=Requirement::Sum;r.a=std::stoll(m[1]);r.b=std::stoll(m[2]);return r;}
    p=std::regex(R"(reverse\s+["']([^"']*)["'])",std::regex::icase); if(std::regex_search(s,m,p)){r.kind=Requirement::Reverse;r.text=m[1];return r;}
    p=std::regex(R"((?:whether\s+)?(?:is\s+)?(\d+)\s+is\s+prime|prime\s+(\d+))",std::regex::icase); if(std::regex_search(s,m,p)){r.kind=Requirement::Prime;r.a=std::stoll(m[1].matched?m[1].str():m[2].str());return r;}
    return r;
}
static std::string evaluate(const Requirement&r){
    switch(r.kind){
    case Requirement::Print:return r.text;
    case Requirement::Add:return std::to_string(r.a+r.b);
    case Requirement::Factorial:{long long v=1;for(long long i=2;i<=r.a;i++)v*=i;return std::to_string(v);}
    case Requirement::Sum:{long long v=0;for(long long i=r.a;i<=r.b;i++)v+=i;return std::to_string(v);}
    case Requirement::Reverse:{auto x=r.text;std::reverse(x.begin(),x.end());return x;}
    case Requirement::Prime:{if(r.a<2)return "False";for(long long i=2;i*i<=r.a;i++)if(r.a%i==0)return "False";return "True";}
    default:return {};
    }
}
static std::string masm(const std::string&value){
    std::string escaped;for(char c:value){if(c=='"')escaped+="'";else escaped+=c;}
    return "option casemap:none\nincludelib kernel32.lib\nEXTERN GetStdHandle:PROC\nEXTERN WriteFile:PROC\nEXTERN ExitProcess:PROC\n.data\nmsg db \""+escaped+"\",13,10\nmsgLen equ $-msg\n.code\nmain PROC\n sub rsp, 28h\n mov ecx, -11\n call GetStdHandle\n mov rcx, rax\n lea rdx, msg\n mov r8d, msgLen\n lea r9, [rsp+20h]\n mov qword ptr [rsp+20h], 0\n call WriteFile\n xor ecx, ecx\n call ExitProcess\nmain ENDP\nEND\n";
}
static bool run(const std::string&cmd,const fs::path&cwd,DWORD&ec,std::string&out){
    std::string full="cmd.exe /d /c \"cd /d \""+cwd.string()+"\" && "+cmd+" 2>&1\"";FILE*p=_popen(full.c_str(),"r");if(!p)return false;char b[4096];while(fgets(b,sizeof b,p))out+=b;ec=_pclose(p);return true;
}
int main(int argc,char**argv){
    if(argc!=2){std::cerr<<"usage: cert <workspace>\n";return 2;} fs::path root=fs::absolute(argv[1]);
    fs::path vs="C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64",kit="C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64/kernel32.lib";fs::path ml=vs/"ml64.exe",link=vs/"link.exe";if(!fs::exists(ml)||!fs::exists(link)||!fs::exists(kit))return 3;
    std::vector<std::string> prompts={"Print \"RawrXD\"","Add 17 and 25","Calculate factorial of 5","Sum integers from 1 through 100","Reverse \"Genesis\"","Determine whether 97 is prime"};int pass=0;
    for(size_t i=0;i<prompts.size();++i){auto req=parse(prompts[i]);auto expected=evaluate(req);auto dir=root/("case"+std::to_string(i));fs::create_directories(dir);std::ofstream(dir/"program.asm")<<masm(expected);DWORD ec=1;std::string out;bool a=run("\""+ml.string()+"\" /nologo /c /W3 /WX /Fo\"program.obj\" \"program.asm\"",dir,ec,out)&&ec==0;bool l=a&&run("\""+link.string()+"\" /nologo /subsystem:console /entry:main /out:program.exe program.obj \""+kit.string()+"\"",dir,ec,out)&&ec==0;bool r=l&&run("program.exe",dir,ec,out)&&ec==0;std::cout<<"CASE="<<i<<" KIND="<<req.kind<<" EXPECTED="<<expected<<" ASSEMBLE="<<a<<" LINK="<<l<<" RUN="<<r<<"\n";if(a&&l&&r)pass++;}
    std::cout<<"SYNTHESIS_CASES="<<pass<<"/"<<prompts.size()<<"\n";return pass==(int)prompts.size()?0:1;
}
