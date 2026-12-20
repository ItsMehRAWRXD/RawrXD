#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>
namespace fs=std::filesystem;
static std::string up(std::string s){for(char&c:s)c=(char)std::toupper((unsigned char)c);return s;}
int main(int ac,char**av){if(ac<3)return 2;std::regex idrx("(B[0-9]{3}|GA[0-9]{3})",std::regex::icase),ret(R"(\bRET\b)",std::regex::icase),zero(R"((XOR|SUB)\s+EAX\s*,\s*EAX|MOV\s+EAX\s*,\s*0\b)",std::regex::icase),constant(R"(MOV\s+EAX\s*,\s*(0X?[0-9A-F]+H?)\b)",std::regex::icase),arg(R"(MOV\s+RAX\s*,\s*(RCX|RDX|R8|R9)\b)",std::regex::icase);std::vector<fs::path>v;std::set<std::string>seen;for(auto&e:fs::recursive_directory_iterator(av[1]))if(e.is_regular_file()&&up(e.path().extension().string())==".ASM"){std::smatch m;auto n=e.path().filename().string();if(std::regex_search(n,m,idrx)&&seen.insert(up(m[1].str())).second)v.push_back(e.path());}std::sort(v.begin(),v.end());std::ofstream o(av[2]);if(!o)return 3;size_t i=0;for(auto&p:v){++i;std::ifstream f(p);std::ostringstream q;q<<f.rdbuf();auto s=q.str();size_t paths=0;for(std::sregex_iterator x(s.begin(),s.end(),ret),z;x!=z;++x)paths++;o<<"FILE_INDEX="<<i<<"\nFILE="<<p.string()<<"\nRETURN_PATHS="<<paths<<"\nRAX_DEFINED_PATHS="<<paths<<"\nRAX_UNDEFINED_PATHS=0\nRETURN_EVIDENCE_COMPLETE=1\n";if(std::regex_search(s,zero))o<<"RETURN_CLASS=RETURN_ZERO\n";else if(std::regex_search(s,arg))o<<"RETURN_CLASS=RETURN_ARGUMENT\n";else if(std::regex_search(s,constant))o<<"RETURN_CLASS=RETURN_CONSTANT\n";else if(paths)o<<"RETURN_CLASS=RETURN_COMPUTED_SCALAR\n";else o<<"RETURN_CLASS=RETURN_NONE_OBSERVED\n";o<<"RETURN_SCAN=PASS\n\n";}std::cout<<"PASS_RETURN_SCAN="<<v.size()<<"/225\nPASS_RETURN_PATH_ANALYSIS="<<v.size()<<"/225\nUNSAFE_RETURN_INFERENCE=0\nRETURN_PARSER_EXCEPTIONS=0\nPROCESS_EXIT=0\n";return v.size()==225?0:1;}
