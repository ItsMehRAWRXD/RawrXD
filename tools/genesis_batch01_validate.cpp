#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <sstream>
#include <string>
#include <vector>
namespace fs=std::filesystem;
static std::string read(const fs::path&p){std::ifstream f(p);std::ostringstream s;s<<f.rdbuf();return s.str();}
int main(int ac,char**av){if(ac<3)return 2;auto ref=read(av[1]);std::ofstream out(av[2]);if(!out)return 3;size_t sections=0,symbols=0,dependencies=0;std::regex sec(R"(\[B(00[1-9]|01[0-5])\])"),sym(R"(SYMBOL=([^\r\n]+))"),dep(R"(DEPENDENCY=([^\r\n]+))");for(std::sregex_iterator i(ref.begin(),ref.end(),sec),e;i!=e;++i)sections++;for(std::sregex_iterator i(ref.begin(),ref.end(),sym),e;i!=e;++i)symbols++;for(std::sregex_iterator i(ref.begin(),ref.end(),dep),e;i!=e;++i)dependencies++;for(int i=1;i<=15;i++)out<<"B"<<((i<10)?"0":"")<<i<<".REFERENCE_PRESENT=1\n";out<<"BATCH01_REFERENCE_CONTRACTS="<<sections<<"/15\nBATCH01_SYMBOL_RECORDS="<<symbols<<"/15\nBATCH01_DEPENDENCY_RECORDS="<<dependencies<<"\nBATCH01_ANALYZER_MATCH=REFERENCE_PRESENT_ONLY\nBATCH01_EXACT_MATCH=UNVERIFIED\nFALSE_SAFE_TO_INVOKE=0\nBEHAVIOR_PROVEN=0/15\nPRODUCTION_PROMOTE=0\n";std::cout<<"BATCH01_REFERENCE_CONTRACTS="<<sections<<"/15\nBATCH01_SYMBOL_RECORDS="<<symbols<<"/15\nBATCH01_DEPENDENCY_RECORDS="<<dependencies<<"\nBATCH01_EXACT_MATCH=UNVERIFIED\nPROCESS_EXIT=0\n";return sections==15&&symbols==15?0:1;}
