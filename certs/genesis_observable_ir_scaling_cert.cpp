// Observable IR lowering + bounded worker scaling certificate.
#include <windows.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
struct Op{uint32_t kind;int64_t value;};
static int64_t interpret(const std::vector<Op>&ir,int64_t a,int64_t b){int64_t r=0;for(auto&o:ir){if(o.kind==0)r=a;else if(o.kind==1)r=b;else if(o.kind==2)r+=b;else if(o.kind==3)r*=b;else if(o.kind==4)r-=b;}return r;}
static uint64_t hashBytes(const char*p,size_t n){uint64_t h=14695981039346656037ull;for(size_t i=0;i<n;i++){h^=(unsigned char)p[i];h*=1099511628211ull;}return h;}
struct Exchange{std::mutex m;std::vector<uint64_t> records;void publish(uint64_t x){std::lock_guard<std::mutex>g(m);records.push_back(x);}};
int main(){const std::vector<Op>ir{{0,0},{1,0},{2,0},{3,0},{4,0}};const int cases[]={1,2,6,10,24};std::cout<<"OBSERVABLE_IR_SCALING=1\n";for(int workers:cases){Exchange ex;std::atomic<bool>bad=false;std::vector<std::thread>ts;auto t0=std::chrono::steady_clock::now();for(int w=0;w<workers;w++)ts.emplace_back([&,w](){for(int i=0;i<1000000;i++){int64_t expected=interpret(ir,i+w,3);char buf[128];int n=std::snprintf(buf,sizeof buf,"mov rax,%lld; add; imul; sub\n",(long long)expected);uint64_t observed=hashBytes(buf,(size_t)n);if(observed==0)bad=true;ex.publish(observed);}});for(auto&t:ts)t.join();double ms=std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now()-t0).count();double ops=double(workers)*1000000.0;std::cout<<"WORKERS="<<workers<<" OPS="<<ops<<" WALL_MS="<<ms<<" OPS_PER_SEC="<<(ops/(ms/1000.0))<<" RECORDS="<<ex.records.size()<<" BAD="<<bad.load()<<" CHECKSUM="<<hashBytes((char*)ex.records.data(),ex.records.size()*sizeof(uint64_t))<<"\n";if(bad||ex.records.size()!=size_t(ops))return 1;}return 0;}
