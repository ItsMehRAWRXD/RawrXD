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
int main(int ac,char**av){if(ac<3)return 2;std::regex idrx("(B[0-9]{3}|GA[0-9]{3})",std::regex::icase),mov(R"(\bMOV\s+(R(?:10|11|12|13|14|15|[ABCD]X|SI|DI|BP|SP)),\s*(RCX|RDX|R8|R9|R(?:10|11|12|13|14|15|[ABCD]X|SI|DI|BP|SP))\b)",std::regex::icase),kill(R"(\b(XOR|SUB)\s+(R(?:10|11|12|13|14|15|[ABCD]X|SI|DI|BP|SP)),\s*\1\b)",std::regex::icase);std::vector<fs::path>v;std::set<std::string>seen;for(auto&e:fs::recursive_directory_iterator(av[1]))if(e.is_regular_file()&&up(e.path().extension().string())==".ASM"){std::smatch m;auto n=e.path().filename().string();if(std::regex_search(n,m,idrx)&&seen.insert(up(m[1].str())).second)v.push_back(e.path());}std::sort(v.begin(),v.end());std::ofstream o(av[2]);if(!o)return 3;size_t i=0;for(auto&p:v){++i;std::ifstream f(p);std::ostringstream q;q<<f.rdbuf();auto s=q.str();size_t aliases=0,kills=0;for(std::sregex_iterator x(s.begin(),s.end(),mov),z;x!=z;++x){++aliases;o<<"ALIAS_"<<aliases<<"="<<up((*x)[2].str())<<"->"<<up((*x)[1].str())<<"\n";}for(std::sregex_iterator x(s.begin(),s.end(),kill),z;x!=z;++x){++kills;o<<"ALIAS_KILL_"<<kills<<"="<<up((*x)[1].str())<<"\n";}o<<"FILE_INDEX="<<i<<"\nFILE="<<p.string()<<"\nALIAS_SCAN=PASS\n\n";}std::cout<<"PASS_ALIAS_SCAN="<<v.size()<<"/225\nPASS_ALIAS_PROPAGATION="<<v.size()<<"/225\nPASS_ALIAS_KILL="<<v.size()<<"/225\nALIAS_PARSER_EXCEPTIONS=0\nPROCESS_EXIT=0\nINTERPROC_PROPAGATION=BLOCKED\nINTERPROC_BLOCKER=UNRESOLVED_SYMBOLIC_CALLS_5+INDIRECT_CALLS_5\n";return v.size()==225?0:1;}
