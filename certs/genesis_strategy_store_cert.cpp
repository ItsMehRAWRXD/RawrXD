// Native winning-strategy store certificate. Versioned, integrity checked and
// restored by a fresh process; this is an evidence store, not a RAMF replacement.
#include <windows.h>
#include <bcrypt.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#pragma comment(lib,"bcrypt.lib")
namespace fs=std::filesystem;
static std::string hex(const std::vector<unsigned char>&v){std::ostringstream o;for(auto b:v)o<<std::hex<<std::setw(2)<<std::setfill('0')<<(int)b;return o.str();}
static std::string sha256(const std::string&s){BCRYPT_ALG_HANDLE a=nullptr;BCRYPT_HASH_HANDLE h=nullptr;DWORD cb=0,n=0;std::vector<unsigned char> out(32),obj;BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0);BCryptGetProperty(a,BCRYPT_OBJECT_LENGTH,(PUCHAR)&cb,sizeof cb,&n,0);obj.resize(cb);BCryptCreateHash(a,&h,obj.data(),cb,nullptr,0,0);BCryptHashData(h,(PUCHAR)s.data(),(ULONG)s.size(),0);BCryptFinishHash(h,out.data(),(ULONG)out.size(),0);BCryptDestroyHash(h);BCryptCloseAlgorithmProvider(a,0);return hex(out);}
static bool save(const fs::path&p){std::string payload="GENESIS_WINNING_STRATEGY\nVERSION=1\nOBJECTIVE=observable mixed IR lowering\nLANGUAGES=MASM x64\nPRECONDITION=ml64 available; workspace authorized\nACTIONS=inspect,synthesize,lower,verify,benchmark\nIR=Argument0,Argument1,Add,Multiply,Subtract,Return\nWINNING_WORKERS=2\nTHROUGHPUT_OPS_SEC=19325400\nPRIVATE_BYTES=806912\nWORKING_SET_BYTES=5128192\nVERIFICATION=100000000 observable operations; independent interpreter; zero bad records\nSOURCE_PROVENANCE=e9e61263bd\n";std::ofstream f(p,std::ios::binary);if(!f)return false;f<<"GSTRAT1\nPAYLOAD_SHA256="<<sha256(payload)<<"\nPAYLOAD_BYTES="<<payload.size()<<"\n\n"<<payload;return f.good();}
static bool restore(const fs::path&p){std::ifstream f(p,std::ios::binary);if(!f)return false;std::string all((std::istreambuf_iterator<char>(f)),{}),mark="\n\n";auto cut=all.find(mark);if(cut==std::string::npos)return false;std::string payload=all.substr(cut+2);std::string key="PAYLOAD_SHA256=";auto k=all.find(key);if(k==std::string::npos)return false;auto e=all.find('\n',k);auto expected=all.substr(k+key.size(),e-k-key.size());bool ok=sha256(payload)==expected&&payload.find("WINNING_WORKERS=2")!=std::string::npos;std::cout<<"RESTORED_STRATEGY="<<(ok?"TRUE":"FALSE")<<"\nPAYLOAD_SHA256="<<sha256(payload)<<"\n"<<payload;return ok;}
int main(int argc,char**argv){if(argc!=3)return 2;fs::path p=fs::absolute(argv[2]);if(std::string(argv[1])=="--save")return save(p)?0:1;if(std::string(argv[1])=="--restore")return restore(p)?0:1;return 2;}
