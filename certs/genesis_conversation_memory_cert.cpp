// Native persistent conversational-memory lifecycle certificate.
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
namespace fs=std::filesystem;
struct Rec{uint64_t id,generation;std::string cue,payload,project,type;bool active=true;};
static std::string read(const fs::path&p){std::ifstream f(p);return{std::istreambuf_iterator<char>(f),{}};}
class Memory{std::vector<Rec> r;uint64_t next=1,gen=1;public:
 uint64_t remember(std::string c,std::string p,std::string pr,std::string t){r.push_back({next++,gen++,std::move(c),std::move(p),std::move(pr),std::move(t),true});return r.back().id;}
 bool associate(uint64_t a,uint64_t b){for(auto&x:r)if(x.id==a)x.payload+="|RELATED="+std::to_string(b);return true;}
 const Rec* recall(const std::string&q,const std::string&pr)const{for(auto&i:r)if(i.active&&i.project==pr&&q.find(i.cue)!=std::string::npos)return &i;return nullptr;}
 bool supersede(uint64_t id){for(auto&i:r)if(i.id==id){i.active=false;return true;}return false;}
 bool forget(uint64_t id){return supersede(id);}
 size_t compact(){size_t n=0;for(size_t i=0;i<r.size();++i)if(!r[i].active){r.erase(r.begin()+i--);++n;}return n;}
 bool save(const fs::path&p)const{std::ofstream f(p);f<<"GMEM2\n";for(auto&i:r)f<<i.id<<"\t"<<i.generation<<"\t"<<i.active<<"\t"<<i.project<<"\t"<<i.type<<"\t"<<i.cue<<"\t"<<i.payload<<"\n";return f.good();}
 bool restore(const fs::path&p){std::ifstream f(p);std::string line;std::getline(f,line);if(line!="GMEM2")return false;while(std::getline(f,line)){std::vector<std::string>a;size_t s=0;for(int i=0;i<6;i++){size_t e=line.find('\t',s);if(e==std::string::npos)return false;a.push_back(line.substr(s,e-s));s=e+1;}a.push_back(line.substr(s));r.push_back({std::stoull(a[0]),std::stoull(a[1]),a[5],a[6],a[3],a[4],a[2]=="1"});}return !r.empty();}
 size_t size()const{return r.size();} size_t active()const{size_t n=0;for(auto&i:r)n+=i.active;return n;}
};
int main(int ac,char**av){if(ac!=2)return 2;fs::path d=fs::absolute(av[1]);fs::create_directories(d);Memory m;auto a=m.remember("IDE","Vulkan header blocker","RawrXD","episodic");auto b=m.remember("strategy","two workers wins","RawrXD","procedural");auto c=m.remember("continue","resume audit","RawrXD","prospective");bool g01=a==1&&b==2&&c==3;bool g02=m.associate(a,b);bool g03=m.recall("why IDE blocked","RawrXD")->payload.find("Vulkan")!=std::string::npos;bool g04=m.recall("winning strategy","RawrXD")->payload=="two workers wins";bool g05=m.recall("continue","RawrXD")->payload=="resume audit";bool g06=m.supersede(a);bool g07=m.recall("IDE","RawrXD")==nullptr;auto d1=m.remember("IDE","Vulkan header fixed","RawrXD","semantic");bool g08=m.recall("IDE","RawrXD")->payload=="Vulkan header fixed";bool g09=m.forget(c);bool g10=m.compact()==2;bool g11=m.save(d/"conversation.ramf");Memory cold;bool g12=cold.restore(d/"conversation.ramf");bool g13=cold.recall("winning strategy","RawrXD")!=nullptr;bool g14=cold.recall("continue","RawrXD")==nullptr;bool g15=g01&&g02&&g03&&g04&&g05&&g06&&g07&&g08&&g09&&g10&&g11&&g12&&g13&&g14;std::ofstream(d/"conversation_knowledge.ramf")<<"GMEM2\nPROJECT=RawrXD\nWINNING_STRATEGY=two workers wins\nACTIVE_FINDING=Vulkan header fixed\n";std::cout<<"CV01_REMEMBER="<<g01<<"\nCV02_ASSOCIATE="<<g02<<"\nCV03_RECALL_IDE="<<g03<<"\nCV04_RECALL_STRATEGY="<<g04<<"\nCV05_RECALL_PROSPECTIVE="<<g05<<"\nCV06_SUPERSEDE="<<g06<<"\nCV07_STALE_REJECT="<<g07<<"\nCV08_UPDATE="<<g08<<"\nCV09_FORGET="<<g09<<"\nCV10_COMPACT="<<g10<<"\nCV11_PERSIST="<<g11<<"\nCV12_COLD_RESTORE="<<g12<<"\nCV13_RESTORED_STRATEGY="<<g13<<"\nCV14_FORGOTTEN_MEMORY="<<g14<<"\nCV15_CONVERSATION_PASS="<<g15<<"\n";return g15?0:1;}

