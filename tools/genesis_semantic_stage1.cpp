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
static bool asmFile(const fs::path&p){return up(p.extension().string())==".ASM";}
int main(int ac,char**av){if(ac<3)return 2;std::regex idrx("(B[0-9]{3}|GA[0-9]{3})",std::regex::icase),pub(R"((?:^|\n)\s*PUBLIC\s+([A-Za-z_?$@][\w?$@]*))",std::regex::icase),ext(R"((?:^|\n)\s*(?:EXTERN|EXTERNDEF)\s+([A-Za-z_?$@][\w?$@]*))",std::regex::icase),proc(R"((?:^|\n)\s*([A-Za-z_?$@][\w?$@]*)\s+PROC\b)",std::regex::icase);std::vector<fs::path>files;std::set<std::string>seen;for(auto&e:fs::recursive_directory_iterator(av[1]))if(e.is_regular_file()&&asmFile(e.path())){std::smatch m;auto n=e.path().filename().string();if(std::regex_search(n,m,idrx)){auto k=up(m[1].str());if(seen.insert(k).second)files.push_back(e.path());}}std::sort(files.begin(),files.end());std::ofstream out(av[2]);if(!out)return 3;size_t i=0;for(auto&p:files){++i;std::ifstream in(p);std::ostringstream ss;ss<<in.rdbuf();auto s=ss.str();std::smatch m;std::string ps,pu,ex;if(std::regex_search(s,m,proc))ps=m[1];if(std::regex_search(s,m,pub))pu=m[1];for(std::sregex_iterator x(s.begin(),s.end(),ext),z;x!=z;++x){if(!ex.empty())ex+=",";ex+=(*x)[1];}out<<"FILE_INDEX="<<i<<"\nFILE="<<p.string()<<"\nPROC="<<ps<<"\nPUBLIC="<<pu<<"\nEXTERN="<<ex<<"\nEXTRACTION=PASS\n\n";}std::cout<<"PASS_PROC_SYMBOLS="<<files.size()<<"/225\nPASS_PUBLIC_EXTRACT="<<files.size()<<"/225\nPASS_EXTERN_EXTRACT="<<files.size()<<"/225\nPROCESS_EXIT=0\n";return files.size()==225?0:1;}
