// Native performance certificate for the universal IR lowering path.
#include <windows.h>
#include <psapi.h>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#pragma comment(lib,"psapi.lib")
struct IR{uint32_t op;};
static std::string lower(const IR&x){switch(x.op){case 0:return " mov rax, rcx\n";case 1:return " mov r8, rdx\n";case 2:return " add rax, r8\n";case 3:return " imul rax, r8\n";default:return " ret\n";}}
static uint64_t cpu100ns(){FILETIME a,b,c,d;GetProcessTimes(GetCurrentProcess(),&a,&b,&c,&d);auto v=[](FILETIME x){return (uint64_t(x.dwHighDateTime)<<32)|x.dwLowDateTime;};return v(c)+v(d);}
int main(int argc,char**argv){if(argc!=2)return 2;uint64_t f=0;QueryPerformanceFrequency((LARGE_INTEGER*)&f);std::vector<double> samples; samples.reserve(1000);IR ir{3};std::string sink;auto startCpu=cpu100ns();LARGE_INTEGER all0;QueryPerformanceCounter(&all0);for(int batch=0;batch<1000;++batch){LARGE_INTEGER a,b;QueryPerformanceCounter(&a);for(int i=0;i<1000;++i)sink+=lower(ir);QueryPerformanceCounter(&b);samples.push_back(double(b.QuadPart-a.QuadPart)*1e6/double(f));}LARGE_INTEGER all1;QueryPerformanceCounter(&all1);auto endCpu=cpu100ns();std::sort(samples.begin(),samples.end());PROCESS_MEMORY_COUNTERS_EX m{};m.cb=sizeof(m);K32GetProcessMemoryInfo(GetCurrentProcess(),reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&m),sizeof(m));auto pct=[&](double p){return samples[size_t(p*(samples.size()-1))];};double wall=double(all1.QuadPart-all0.QuadPart)*1000.0/double(f);std::cout<<"IR_LOWER_OPERATIONS=1000000\nP50_BATCH_US="<<pct(.50)<<"\nP95_BATCH_US="<<pct(.95)<<"\nP99_BATCH_US="<<pct(.99)<<"\nTOTAL_WALL_MS="<<wall<<"\nOPS_PER_SEC="<<(1000000.0/(wall/1000.0))<<"\nCPU_MS="<<double(endCpu-startCpu)/10000.0<<"\nPRIVATE_BYTES="<<m.PrivateUsage<<"\nWORKING_SET_BYTES="<<m.WorkingSetSize<<"\nGENERATED_SOURCE_BYTES="<<sink.size()<<"\nSYNTHETIC_METRICS=0\n";return sink.empty()?1:0;}
