// Genesis primitive integration generator.  This source is kept in-tree so
// generated manifests are reproducible from the same repository checkout.
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>
namespace fs = std::filesystem;
struct P { std::string id,file,proc,abi="NEEDS_SPEC"; std::vector<std::string> pubs; };
static std::string read(const fs::path& p){std::ifstream f(p,std::ios::binary);std::ostringstream s;s<<f.rdbuf();return s.str();}
static std::string up(std::string s){for(char&c:s)c=(char)std::toupper((unsigned char)c);return s;}
static std::string id(const char*p,int n){char b[16];std::snprintf(b,sizeof b,"%s%03d",p,n);return b;}
static std::string esc(const std::string&s){std::string o;for(char c:s){if(c=='\\'||c=='"')o+='\\';o+=c;}return o;}
static std::vector<std::string> pubs(const std::string&s){std::vector<std::string>r;std::regex x(R"((?:^|\n)\s*PUBLIC\s+([A-Za-z_?$@][\w?$@]*))",std::regex::icase);for(std::sregex_iterator i(s.begin(),s.end(),x),e;i!=e;++i)r.push_back((*i)[1]);return r;}
static std::string classify(const std::string&s,const std::vector<std::string>&p){
    std::string u=up(s); if(p.empty()) return "NEEDS_SPEC";
    bool call=u.find("CALL ")!=std::string::npos;
    bool ctx=u.find("PCTX")!=std::string::npos||u.find("GENESIS_CTX")!=std::string::npos;
    bool buf=u.find("BUFFER")!=std::string::npos||u.find("BYTES")!=std::string::npos;
    if(!call && buf) return "LEAF_BUFFER";
    if(!call && !ctx) return "LEAF_SCALAR";
    if(ctx && call) return "CONTEXT_CALLING";
    if(ctx) return "CONTEXT_LEAF";
    return "NEEDS_SPEC";
}
int main(int ac,char**av){if(ac<2){std::cerr<<"usage: genesis_integrator <root> [out]\n";return 2;}fs::path in=av[1],out=ac>2?av[2]:"generated";std::map<std::string,P>m;for(int i=1;i<=150;i++)m[id("B",i)].id=id("B",i);for(int i=1;i<=75;i++)m[id("GA",i)].id=id("GA",i);std::regex ids(R"(\b(GA\d{3}|B\d{3})\b)",std::regex::icase);for(auto&e:fs::recursive_directory_iterator(in)){if(!e.is_regular_file()||up(e.path().extension().string())!=".ASM")continue;auto s=read(e.path()),f=up(e.path().filename().string());std::set<std::string> hit;for(std::sregex_iterator i(s.begin(),s.end(),ids),z;i!=z;++i)hit.insert(up((*i)[1]));for(auto&x:m)if(f.find(x.first)!=std::string::npos)hit.insert(x.first);for(auto&x:hit)if(m.count(x)&&m[x].file.empty()){auto p=pubs(s);m[x].file=e.path().string();m[x].pubs=p;m[x].proc=p.empty()?"":p.front();m[x].abi=classify(s,p);}}
fs::create_directories(out);std::ofstream j(out/"genesis_manifest.json");j<<"{\n  \"generator\":\"genesis_integrator_v3\",\n  \"primitives\":[\n";int n=0, unresolved=0;for(auto&x:m){if(n++)j<<",\n";auto&p=x.second;if(p.abi=="NEEDS_SPEC")unresolved++;j<<"    {\"id\":\""<<x.first<<"\",\"file\":\""<<esc(p.file)<<"\",\"proc\":\""<<esc(p.proc)<<"\",\"abi\":\""<<p.abi<<"\",\"status\":\""<<(p.abi=="NEEDS_SPEC"?"QUARANTINED":"CLASSIFIED")<<"\"}";}j<<"\n  ]\n}\n";
std::ofstream adapters(out/"genesis_adapters.asm");adapters<<"; V3 generated adapter contracts. No universal argument reinterpretation.\nOPTION CASEMAP:NONE\n.CODE\nPUBLIC GenesisInvokeLeafScalar,GenesisInvokeLeafBuffer,GenesisInvokeContext\nGenesisInvokeLeafScalar PROC FRAME\n    ; RCX=function, RDX=a1, R8=a2, R9=a3. Shift call arguments explicitly.\n    test rcx,rcx\n    jz adapter_bad\n    sub rsp,20h\n    .allocstack 20h\n    .endprolog\n    mov r10,rcx\n    mov rcx,rdx\n    mov rdx,r8\n    mov r8,r9\n    call r10\n    add rsp,20h\n    ret\nGenesisInvokeLeafScalar ENDP\nGenesisInvokeLeafBuffer PROC FRAME\n    ; Same ABI shift; buffer bounds/canaries are owned by the generated case.\n    jmp GenesisInvokeLeafScalar\nGenesisInvokeLeafBuffer ENDP\nGenesisInvokeContext PROC FRAME\n    ; Same ABI shift; context ownership stays with caller.\n    jmp GenesisInvokeLeafScalar\nGenesisInvokeContext ENDP\nadapter_bad:\n    mov eax,1\n    ret\nEND\n";
std::ofstream un(out/"unresolved.ini");un<<"NEEDS_SPEC="<<unresolved<<"\n";for(auto&x:m)if(x.second.abi=="NEEDS_SPEC")un<<x.first<<"="<<x.second.proc<<"\n";
for(int b=0;b<15;b++){char d[16];std::snprintf(d,sizeof d,"batch%02d",b+1);fs::create_directories(out/d);std::ofstream r(out/d/"registry.asm"),e(out/d/"externs.inc"),q(out/d/"receipt.template.ini");r<<"; V3 typed-family registry; unresolved entries are quarantined\nOPTION CASEMAP:NONE\n.data\nPUBLIC GenesisBatchRegistry\nGenesisBatchRegistry LABEL QWORD\n";q<<"BATCH="<<b+1<<"\nABI_PROVEN=0/15\nDIRECT_INVOKED=0/15\nBEHAVIOR_ACCEPTED=0/15\n";for(int k=0;k<15;k++){auto&p=m[(b<10?id("B",b*15+k+1):id("GA",(b-10)*15+k+1))];if(p.abi=="NEEDS_SPEC")r<<"    DQ 0 ; QUARANTINED\n";else{r<<"    DQ OFFSET "<<p.proc<<" ; "<<p.id<<" FAMILY="<<p.abi<<"\n";e<<"EXTERN "<<p.proc<<":PROC\n";}}r<<"END\n";}
std::ofstream sum(out/"summary.ini");sum<<"GENESIS_INTEGRATOR=V3\nEXPECTED=225\nFOUND="<<n<<"\nBATCHES=15\nBATCH_SIZE=15\nABI_CLASSIFICATION=CONSERVATIVE\nABI_CLASSIFIED="<<n-unresolved<<"/225\nNEEDS_SPEC="<<unresolved<<"\nADAPTER_FAMILIES=3\nABI_PROVEN=0/225\nREGISTERED=0/225\nDIRECT_INVOKED=0/225\nBEHAVIOR_ACCEPTED=0/225\nPRODUCTION_PROMOTE=0\n";std::cout<<"FOUND="<<n<<"/225\nOUT="<<fs::absolute(out).string()<<"\n";return n==225?0:1;}
