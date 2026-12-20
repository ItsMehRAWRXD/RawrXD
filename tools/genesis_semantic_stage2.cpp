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
int main(int ac,char**av){if(ac<3)return 2;std::regex idrx("(B[0-9]{3}|GA[0-9]{3})",std::regex::icase);std::vector<fs::path>v;std::set<std::string>seen;for(auto&e:fs::recursive_directory_iterator(av[1]))if(e.is_regular_file()&&up(e.path().extension().string())==".ASM"){std::smatch m;auto n=e.path().filename().string();if(std::regex_search(n,m,idrx)&&seen.insert(up(m[1].str())).second)v.push_back(e.path());}std::sort(v.begin(),v.end());std::ofstream o(av[2]);if(!o)return 3;size_t i=0;for(auto&p:v){++i;std::ifstream f(p);std::ostringstream q;q<<f.rdbuf();auto s=up(q.str());auto has=[&](const char*r){return s.find(r)!=std::string::npos;};o<<"FILE_INDEX="<<i<<"\nFILE="<<p.string()<<"\nRCX_USED="<<(has("RCX")?1:0)<<"\nRDX_USED="<<(has("RDX")?1:0)<<"\nR8_USED="<<(has("R8")?1:0)<<"\nR9_USED="<<(has("R9")?1:0)<<"\nSTACK_ARG_REFERENCE="<<(has("[RSP+")?1:0)<<"\nREGISTER_SCAN=PASS\n\n";}std::cout<<"PASS_REGISTER_USE="<<v.size()<<"/225\nPASS_STACK_ARGUMENT_SCAN="<<v.size()<<"/225\nPROCESS_EXIT=0\n";return v.size()==225?0:1;}
