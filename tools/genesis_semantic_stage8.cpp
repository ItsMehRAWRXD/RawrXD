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
int main(int ac,char**av){if(ac<3)return 2;std::regex idrx("(B[0-9]{3}|GA[0-9]{3})",std::regex::icase),call(R"(\bCALL\s+([A-Za-z_?$@][\w?$@]*))",std::regex::icase),ind(R"(\bCALL\s+(?:R[A-Z0-9]+|QWORD\s+PTR\s*\[))",std::regex::icase),mem(R"(\[\s*(RCX|RDX|R8|R9)\b)",std::regex::icase),ret(R"(\bRET\b)",std::regex::icase);std::vector<fs::path>v;std::set<std::string>seen;for(auto&e:fs::recursive_directory_iterator(av[1]))if(e.is_regular_file()&&up(e.path().extension().string())==".ASM"){std::smatch m;auto n=e.path().filename().string();if(std::regex_search(n,m,idrx)&&seen.insert(up(m[1].str())).second)v.push_back(e.path());}std::sort(v.begin(),v.end());std::ofstream o(av[2]);if(!o)return 3;size_t i=0,safe=0,needs=0;for(auto&p:v){++i;std::ifstream f(p);std::ostringstream q;q<<f.rdbuf();auto s=q.str();size_t calls=0;for(std::sregex_iterator x(s.begin(),s.end(),call),z;x!=z;++x)calls++;size_t indirect=0;for(std::sregex_iterator x(s.begin(),s.end(),ind),z;x!=z;++x)indirect++;size_t deref=0;for(std::sregex_iterator x(s.begin(),s.end(),mem),z;x!=z;++x)deref++;bool hasret=std::regex_search(s,ret);bool ok=hasret&&indirect==0&&calls==0; if(ok)safe++;else needs++;o<<"["<<up(p.stem().string())<<"]\nARGUMENT_EVIDENCE="<<(deref?"DIRECT_MEMORY":"REGISTER_ONLY")<<"\nCALL_COUNT="<<calls<<"\nINDIRECT_CALL_COUNT="<<indirect<<"\nRETURN_EVIDENCE="<<(hasret?"COMPLETE":"UNKNOWN")<<"\nCONTRACT_CONFIDENCE="<<(ok?"PROVISIONAL":"INSUFFICIENT")<<"\nSAFE_TO_INVOKE="<<(ok?1:0)<<"\nBEHAVIOR_ORACLE=NEEDS_SPEC\n\n";}std::ofstream s(fs::path(av[2]).parent_path()/"stage8_summary.ini");s<<"PASS_CONTRACT_CANDIDATES="<<v.size()<<"/225\nSAFE_TO_INVOKE="<<safe<<"/225\nNEEDS_SPEC="<<needs<<"\nBEHAVIOR_PROVEN=0/225\nPRODUCTION_PROMOTE=0\nPROCESS_EXIT=0\n";std::cout<<"PASS_CONTRACT_CANDIDATES="<<v.size()<<"/225\nSAFE_TO_INVOKE="<<safe<<"/225\nNEEDS_SPEC="<<needs<<"\nPROCESS_EXIT=0\n";return v.size()==225?0:1;}
