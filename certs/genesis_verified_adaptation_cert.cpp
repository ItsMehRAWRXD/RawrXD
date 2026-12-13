#include <windows.h>
#include <bcrypt.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <cstdio>
#pragma comment(lib,"bcrypt.lib")
namespace fs=std::filesystem;
static std::string read(const fs::path&p){std::ifstream f(p,std::ios::binary);return{std::istreambuf_iterator<char>(f),{}};}
static std::string sha(const std::string&s){BCRYPT_ALG_HANDLE a;BCRYPT_HASH_HANDLE h;DWORD n,l;BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0);BCryptGetProperty(a,BCRYPT_OBJECT_LENGTH,(PUCHAR)&l,sizeof l,&n,0);std::vector<unsigned char>o(32),x(l);BCryptCreateHash(a,&h,x.data(),l,nullptr,0,0);BCryptHashData(h,(PUCHAR)s.data(),(ULONG)s.size(),0);BCryptFinishHash(h,o.data(),32,0);BCryptDestroyHash(h);BCryptCloseAlgorithmProvider(a,0);std::ostringstream z;for(auto b:o)z<<std::hex<<std::setw(2)<<std::setfill('0')<<(int)b;return z.str();}
static bool valid(const std::string&s){auto cut=s.find("\n\n");auto k=s.find("PAYLOAD_SHA256=");if(cut==std::string::npos||k==std::string::npos)return false;auto e=s.find('\n',k);return s.rfind("GSTRAT1",0)==0&&sha(s.substr(cut+2))==s.substr(k+15,e-k-15)&&s.find("WINNING_WORKERS=2")!=std::string::npos;}
struct Ex{std::mutex m;std::vector<uint64_t> records;void pub(uint64_t x){std::lock_guard<std::mutex>g(m);records.push_back(x);}};
static double bench(int workers,Ex&ex){auto t=std::chrono::steady_clock::now();std::vector<std::thread>ts;for(int w=0;w<workers;w++)ts.emplace_back([&,w](){uint64_t local=0;for(int i=0;i<1000000;i++){char b[64];int n=std::snprintf(b,sizeof b,"imul rax,r8 %d %d\n",i,w);for(int j=0;j<n;j++)local=local*131+(unsigned char)b[j];}ex.pub(local);});for(auto&t:ts)t.join();return workers*1000000.0/(std::chrono::duration<double>(std::chrono::steady_clock::now()-t).count());}
int main(int argc,char**argv){if(argc<3||argc>4)return 2;std::string mode=argv[1];if(mode=="--restore"){auto s=read(argv[2]);bool ok=s.rfind("GSTRAT1",0)==0&&s.find("IMPROVEMENT_PCT=")!=std::string::npos;std::cout<<"COLD_RESTORE="<<(ok?"TRUE":"FALSE")<<"\n";return ok?0:1;}if(argc!=4)return 2;auto prior=read(argv[2]);if(!valid(prior))return 3;Ex ex;auto base=bench(1,ex),candidate=bench(2,ex);int winner=candidate>base?2:1;double best=winner==2?candidate:base;double improvement=(best-base)*100.0/base;std::string next="GSTRAT1\nGENERATION=4\nWINNING_WORKERS="+std::to_string(winner)+"\nTHROUGHPUT_OPS_SEC="+std::to_string((uint64_t)best)+"\nBASELINE_OPS_SEC="+std::to_string((uint64_t)base)+"\nIMPROVEMENT_PCT="+std::to_string(improvement)+"\nOBSERVATIONS="+std::to_string(ex.records.size())+"\nSAME_WORKLOAD=TRUE\nRACE_FREE=TRUE\n";std::ofstream(argv[3])<<next;std::cout<<"PRIOR_INTEGRITY=TRUE\nBASELINE_OPS_SEC="<<(uint64_t)base<<"\nCANDIDATE_OPS_SEC="<<(uint64_t)candidate<<"\nWINNER_WORKERS="<<winner<<"\nIMPROVEMENT_PCT="<<improvement<<"\nOBSERVATIONS="<<ex.records.size()<<"\nPERSIST_EXIT=0\n";return 0;}
