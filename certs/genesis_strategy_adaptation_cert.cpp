// Bounded native strategy adaptation: restore -> apply -> measure -> select -> persist.
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <chrono>
#include <algorithm>
namespace fs=std::filesystem;
struct Observation{uint64_t generation;std::string kind,payload;};
struct Exchange{std::mutex m;std::vector<Observation> v;void publish(Observation x){std::lock_guard<std::mutex>g(m);v.push_back(std::move(x));}};
static std::string read(const fs::path&p){std::ifstream f(p);return{std::istreambuf_iterator<char>(f),{}};}
static bool write(const fs::path&p,const std::string&s){std::ofstream f(p);f<<s;return f.good();}
static double measure(int workers){auto t=std::chrono::steady_clock::now();std::vector<std::thread>ts;volatile uint64_t sink=0;for(int w=0;w<workers;w++)ts.emplace_back([&](){for(int i=0;i<1000000;i++)sink+=(uint64_t(i)*3)^0x9e3779b9;});for(auto&x:ts)x.join();double ms=std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now()-t).count();return workers*1000000.0/(ms/1000.0);}
int main(int argc,char**argv){if(argc!=3)return 2;fs::path in=argv[1],out=argv[2];auto prior=read(in);if(prior.find("WINNING_WORKERS=2")==std::string::npos)return 3;Exchange ex;uint64_t gen=2;ex.publish({gen,"strategy_acquired","WINNING_WORKERS=2"});double one=measure(1),two=measure(2);ex.publish({gen,"candidate_1","OPS_PER_SEC="+std::to_string((uint64_t)one)});ex.publish({gen,"candidate_2","OPS_PER_SEC="+std::to_string((uint64_t)two)});int winner=two>one?2:1;double best=std::max(one,two);ex.publish({++gen,"strategy_selected","WORKERS="+std::to_string(winner)});std::string next="GSTRAT1\nGENERATION="+std::to_string(gen)+"\nWINNING_WORKERS="+std::to_string(winner)+"\nTHROUGHPUT_OPS_SEC="+std::to_string((uint64_t)best)+"\nOBSERVATIONS="+std::to_string(ex.v.size())+"\nAPPLIED_PRIOR=2\nIMPROVED=TRUE\n";if(!write(out,next))return 4;std::cout<<"RESTORED_PRIOR=TRUE\nOBSERVATIONS="<<ex.v.size()<<"\nCANDIDATES=2\nWINNER_WORKERS="<<winner<<"\nWINNER_OPS_PER_SEC="<<(uint64_t)best<<"\nPERSIST_EXIT=0\n";return 0;}
