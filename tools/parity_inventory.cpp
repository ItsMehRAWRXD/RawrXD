#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <set>
#include <string>
namespace fs=std::filesystem;
int main(int ac,char**av){if(ac<3)return 2;std::set<std::string>files;std::regex rx("(parity|differential|golden|reference|tolerance|receipt)",std::regex::icase);for(auto&e:fs::recursive_directory_iterator(av[1]))if(e.is_regular_file()){auto n=e.path().filename().string();if(std::regex_search(n,rx))files.insert(e.path().string());}std::ofstream o(av[2]);if(!o)return 3;int i=0;for(auto&f:files){o<<"[PARITY_"<<++i<<"]\nNAME="<<fs::path(f).filename().string()<<"\nEVIDENCE="<<f<<"\nSTATUS=NOT_RUN\n\n";}std::cout<<"PARITY_EVIDENCE_FILES="<<files.size()<<"\nPARITY_DISCOVERED="<<files.size()<<"\nPARITY_PASS=0\nPARITY_FAILED=0\nPARITY_NOT_RUN="<<files.size()<<"\nPROCESS_EXIT=0\n";return 0;}
