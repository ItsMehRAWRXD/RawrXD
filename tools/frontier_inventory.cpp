#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <set>
#include <string>
namespace fs=std::filesystem;
int main(int ac,char**av){if(ac<3)return 2;fs::path root=av[1],out=av[2];std::set<int>found;std::set<std::string>evidence;std::regex rx(R"(\bFG(\d{3})\b)",std::regex::icase);for(auto&e:fs::recursive_directory_iterator(root)){if(!e.is_regular_file())continue;auto ext=e.path().extension().string();for(char&c:ext)c=(char)std::tolower((unsigned char)c);if(ext!=".md"&&ext!=".txt"&&ext!=".ini"&&ext!=".asm"&&ext!=".cpp"&&ext!=".json")continue;std::ifstream f(e.path());std::string line;while(std::getline(f,line)){for(std::sregex_iterator i(line.begin(),line.end(),rx),z;i!=z;++i){int n=std::stoi((*i)[1]);if(n>=1&&n<=180){found.insert(n);evidence.insert(e.path().string());}}}}std::ofstream o(out);if(!o)return 3;for(int i=1;i<=180;i++){o<<"[FG"<<(i<10?"00":i<100?"0":"")<<i<<"]\nSTATUS="<<(found.count(i)?"DISCOVERED":"MISSING")<<"\nEVIDENCE="<<(found.count(i)?"PRESENT":"NONE")<<"\n\n";}std::cout<<"FRONTIER_EXPECTED=180\nFRONTIER_DISCOVERED="<<found.size()<<"/180\nFRONTIER_MISSING="<<180-found.size()<<"\nEVIDENCE_FILES="<<evidence.size()<<"\nPROCESS_EXIT=0\n";return 0;}
