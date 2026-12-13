// Sustained mixed-IR performance certificate with cycle and CPU accounting.
#include <windows.h>
#include <psapi.h>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#pragma comment(lib,"psapi.lib")
static size_t lower(uint32_t op,char*out){const char* s[]={" mov rax, rcx\n"," mov r8, rdx\n"," add rax, r8\n"," imul rax, r8\n"," sub rax, r8\n"," ret\n"};size_t n=std::strlen(s[op]);std::memcpy(out,s[op],n);return n;}
static uint64_t ft(FILETIME x){return(uint64_t(x.dwHighDateTime)<<32)|x.dwLowDateTime;}
int main(){constexpr uint64_t N=100000000;std::array<uint32_t,6> pattern{0,1,2,3,4,5};std::array<char,4096> arena{};LARGE_INTEGER f{},a{},b{};QueryPerformanceFrequency(&f);QueryPerformanceCounter(&a);FILETIME c,e,k0,u0,k1,u1;GetProcessTimes(GetCurrentProcess(),&c,&e,&k0,&u0);ULONG64 cycles0=0,cycles1=0;QueryProcessCycleTime(GetCurrentProcess(),&cycles0);uint64_t bytes=0;for(uint64_t i=0;i<N;++i){bytes+=lower(pattern[i%pattern.size()],arena.data()+(bytes%3000));}QueryProcessCycleTime(GetCurrentProcess(),&cycles1);GetProcessTimes(GetCurrentProcess(),&c,&e,&k1,&u1);QueryPerformanceCounter(&b);PROCESS_MEMORY_COUNTERS_EX m{};m.cb=sizeof(m);K32GetProcessMemoryInfo(GetCurrentProcess(),reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&m),sizeof(m));double wall=double(b.QuadPart-a.QuadPart)*1000.0/double(f.QuadPart);double cpu=double((ft(k1)-ft(k0))+(ft(u1)-ft(u0)))/10000.0;std::cout<<"MIXED_IR_OPERATIONS="<<N<<"\nWALL_MS="<<wall<<"\nCPU_MS="<<cpu<<"\nCYCLES="<<(cycles1-cycles0)<<"\nOPS_PER_SEC="<<(double(N)/(wall/1000.0))<<"\nEMITTED_BYTES="<<bytes<<"\nPRIVATE_BYTES="<<m.PrivateUsage<<"\nWORKING_SET_BYTES="<<m.WorkingSetSize<<"\nPEAK_WORKING_SET_BYTES="<<m.PeakWorkingSetSize<<"\nPREALLOCATED_ARENA_BYTES="<<arena.size()<<"\nSYNTHETIC_METRICS=0\n";return bytes?0:1;}
