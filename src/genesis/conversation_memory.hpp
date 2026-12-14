#pragma once
// GCM1 is a versioned companion to RAMF v2, not a compatible RAMF image.
// Explicitly supplied memory is data, never authority to execute tools.
#include "../deep2/deep2_sha256.hpp"
#include "../deep2/BeaconismResidency.h"
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace rawr::genesis_memory {
namespace fs=std::filesystem;
using Emit=std::function<void(const std::string&,const std::string&)>;
using Scheduler=Deep2::Beaconism::ResidencyScheduler;
using Block=Deep2::Beaconism::BlockId;
constexpr size_t max_payload=1024u*1024u, max_meta=64u*1024u;
constexpr size_t header_bytes=88, recall_budget=8u*1024u*1024u;
constexpr std::string_view magic="GCM1\r\n\x1a\n";
inline void require(bool ok,const char* what){if(!ok)throw std::runtime_error(what);}
inline std::string path_text(const fs::path& p){
    auto s=p.u8string();return {reinterpret_cast<const char*>(s.data()),s.size()};
}
inline std::string sha(const std::string& s){return deep2::hex32(deep2::sha256_bytes(s.data(),s.size()));}
inline std::string rawsha(const std::string& s){
    auto a=deep2::sha256_bytes(s.data(),s.size());
    return {reinterpret_cast<const char*>(a.data()),a.size()};
}
inline std::string trim(std::string s){
    auto a=s.find_first_not_of(" \t\r\n");if(a==s.npos)return {};
    return s.substr(a,s.find_last_not_of(" \t\r\n")-a+1);
}
inline std::string lower(std::string s){for(char& c:s)if(c>='A'&&c<='Z')c=char(c-'A'+'a');return s;}
inline bool id_ok(std::string_view s){
    return s.size()==64&&std::all_of(s.begin(),s.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');});
}
inline bool scope_ok(std::string_view s){
    return !s.empty()&&s.size()<=80&&std::all_of(s.begin(),s.end(),[](char c){
        return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-';});
}
inline bool kind_ok(const std::string& s){return s=="fact"||s=="qa"||s=="preference"||s=="objective"||s=="strategy"||s=="turn";}
inline std::set<std::string> words(std::string_view s){
    static const std::set<std::string> stop={"a","an","the","and","or","to","of","in","is","it","i","me","my","you","your","do","does","what","about","can","could","please","hey","remember","recall","that","this","show"};
    std::set<std::string> out;std::string w;
    auto flush=[&](){if(!w.empty()&&!stop.count(w)&&out.size()<256)out.insert(w);w.clear();};
    for(unsigned char c:s){
        if((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'){
            if(w.size()<64)w+=char(c>='A'&&c<='Z'?c-'A'+'a':c);
        }else flush();
    }flush();return out;
}
inline std::string cues_for(const std::string& q,const std::string& a){
    auto t=words(q);for(const auto& w:words(a))if(t.size()<256)t.insert(w);
    std::string s;for(const auto& w:t){if(!s.empty())s+=' ';s+=w;}return s;
}
inline void put64(std::string& s,uint64_t n){for(unsigned i=0;i<8;++i)s+=char((n>>(8*i))&255);}
inline uint64_t get64(std::string_view s,size_t& p){
    require(p<=s.size()&&s.size()-p>=8,"truncated length");
    uint64_t n=0;for(unsigned i=0;i<8;++i)n|=uint64_t(static_cast<unsigned char>(s[p++]))<<(8*i);return n;
}
inline void put_field(std::string& s,const std::string& v){put64(s,v.size());s+=v;}
inline std::string get_field(std::string_view s,size_t& p){
    auto n=get64(s,p);require(n<=s.size()-p,"truncated field");
    std::string v(s.substr(p,size_t(n)));p+=size_t(n);return v;
}
inline uint64_t stamp(){
    return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}
inline std::string read_exact(std::istream& f,size_t n){
    std::string s(n,'\0');if(n)f.read(s.data(),std::streamsize(n));
    require(!n||f.gcount()==std::streamsize(n),"short memory read");return s;
}
inline void regular(const fs::path& p){require(fs::is_regular_file(fs::symlink_status(p)),"memory record not regular");}
inline void private_dir(const fs::path& p){
    const bool created=fs::create_directories(p);
    require(fs::is_directory(fs::symlink_status(p)),"memory directory invalid");
#ifdef _WIN32
    (void)created;
    auto attr=GetFileAttributesW(p.c_str());
    require(attr!=INVALID_FILE_ATTRIBUTES&&!(attr&FILE_ATTRIBUTE_REPARSE_POINT),"memory directory is a reparse point");
#else
    // Never change permissions of a preexisting caller-supplied directory.
    if(created)fs::permissions(p,fs::perms::owner_all,fs::perm_options::replace);
    struct stat st{};
    require(::lstat(p.c_str(),&st)==0&&S_ISDIR(st.st_mode)&&st.st_uid==::geteuid()&&
        !(st.st_mode&(S_IRWXG|S_IRWXO)),"memory directory must be privately owned (0700)");
#endif
}
inline fs::path default_dir(){
#ifdef _WIN32
    const wchar_t* p=_wgetenv(L"LOCALAPPDATA");require(p&&*p,"LOCALAPPDATA unavailable; supply --memory-dir");
    return fs::path(p)/L"RawrXD"/L"GenesisMemory";
#else
    if(const char* p=std::getenv("XDG_DATA_HOME");p&&*p)return fs::path(p)/"rawrxd"/"genesis-memory";
    const char* p=std::getenv("HOME");require(p&&*p,"HOME unavailable; supply --memory-dir");
    return fs::path(p)/".local"/"share"/"rawrxd"/"genesis-memory";
#endif
}
struct Lock{
#ifdef _WIN32
    HANDLE h=INVALID_HANDLE_VALUE;
    explicit Lock(const fs::path& p){
        h=CreateFileW(p.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        require(h!=INVALID_HANDLE_VALUE,"memory store busy or inaccessible");
        BY_HANDLE_FILE_INFORMATION info{};
        if(!GetFileInformationByHandle(h,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))){
            CloseHandle(h);h=INVALID_HANDLE_VALUE;throw std::runtime_error("invalid memory lock");}
    }
    ~Lock(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
#else
    int fd=-1;
    explicit Lock(const fs::path& p){
        fd=::open(p.c_str(),O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
        require(fd>=0,"cannot open memory lock");
        struct stat st{};
        if(::fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||::flock(fd,LOCK_EX|LOCK_NB)!=0){
            ::close(fd);fd=-1;throw std::runtime_error("memory store busy or invalid");}
    }
    ~Lock(){if(fd>=0)::close(fd);}
#endif
    Lock(const Lock&)=delete;Lock& operator=(const Lock&)=delete;
};
inline void sync_dir(const fs::path& p){
#ifndef _WIN32
    int d=::open(p.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    require(d>=0,"directory sync unavailable");
    bool ok=::fsync(d)==0;::close(d);require(ok,"directory sync failed");
#else
    (void)p;
#endif
}
inline void atomic_write(const fs::path& path,const std::string& data){
    fs::path tmp=path;tmp+=".tmp";
#ifdef _WIN32
    HANDLE f=CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(f==INVALID_HANDLE_VALUE)throw std::runtime_error("cannot create memory temporary file (win32="+std::to_string(GetLastError())+", path="+path.string()+")");
    DWORD n=0;bool ok=WriteFile(f,data.data(),DWORD(data.size()),&n,nullptr)&&size_t(n)==data.size()&&FlushFileBuffers(f);
    if(!CloseHandle(f))ok=false;
    if(ok)ok=MoveFileExW(tmp.c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)!=0;
    if(!ok){DeleteFileW(tmp.c_str());throw std::runtime_error("memory atomic write failed");}
#else
    int f=::open(tmp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    require(f>=0,"cannot create memory temporary file");
    size_t n=0;bool ok=true;
    while(n<data.size()){auto w=::write(f,data.data()+n,data.size()-n);if(w<=0){ok=false;break;}n+=size_t(w);}
    if(ok)ok=::fsync(f)==0;
    if(::close(f)!=0)ok=false;
    if(ok)ok=::rename(tmp.c_str(),path.c_str())==0;
    if(!ok){::unlink(tmp.c_str());throw std::runtime_error("memory atomic write failed");}
    sync_dir(path.parent_path());
#endif
}
struct Record{
    std::string id,project,conversation,kind,question,cues,digest;
    uint64_t generation=0,updated=0,payload_size=0,offset=0;
    fs::path path;
};
inline std::string record_id(const std::string& project,const std::string& conversation,
                             const std::string& kind,const std::string& question){
    std::string key;put_field(key,project);put_field(key,conversation);put_field(key,kind);put_field(key,lower(trim(question)));return sha(key);
}
inline Record metadata(const fs::path& p,const std::string& project){
    regular(p);std::ifstream f(p,std::ios::binary);require(bool(f),"cannot read memory record");
    auto h=read_exact(f,header_bytes);require(std::string_view(h).substr(0,8)==magic,"memory magic/version mismatch");
    size_t n=8;auto m=get64(h,n),a=get64(h,n);
    require(m>0&&m<=max_meta&&a>0&&a<=max_payload,"memory record capacity invalid");
    require(fs::file_size(p)==header_bytes+m+a,"memory record length mismatch");
    auto md=h.substr(n,32),pd=h.substr(n+32,32);auto body=read_exact(f,size_t(m));
    require(rawsha(h.substr(0,24)+pd+body)==md,"memory metadata integrity failure");
    size_t k=0;Record r;r.generation=get64(body,k);r.updated=get64(body,k);
    r.project=get_field(body,k);r.conversation=get_field(body,k);r.kind=get_field(body,k);
    r.question=get_field(body,k);r.cues=get_field(body,k);
    require(k==body.size()&&r.generation&&r.project==project&&scope_ok(r.conversation)&&
        kind_ok(r.kind)&&!r.question.empty()&&r.question.size()<=4096,"memory metadata invalid");
    r.id=record_id(r.project,r.conversation,r.kind,r.question);
    require(path_text(p.filename())==r.id+".gcm","memory identity mismatch");
    r.path=p;r.digest=pd;r.payload_size=a;r.offset=header_bytes+m;return r;
}
inline std::string payload(const Record& r){
    regular(r.path);std::ifstream f(r.path,std::ios::binary);
    require(bool(f),"cannot open memory payload");f.seekg(std::streamoff(r.offset));
    require(bool(f),"cannot seek memory payload");
    auto s=read_exact(f,size_t(r.payload_size));require(rawsha(s)==r.digest,"memory payload integrity failure");return s;
}
struct Store{
    std::string project,conversation;fs::path dir;Lock lock;
    static fs::path prepare(const fs::path& base,const std::string& project){
        private_dir(base);auto d=base/project;private_dir(d);return d;
    }
    Store(const fs::path& base,const fs::path& workspace,std::string c):
        project(sha(path_text(fs::canonical(workspace)))),conversation(std::move(c)),
        dir(prepare(base,project)),lock(dir/".lock"){require(scope_ok(conversation),"invalid conversation id");}
    Record save(const std::string& kind,const std::string& question,const std::string& answer){
        require(kind_ok(kind)&&!question.empty()&&question.size()<=4096&&!answer.empty()&&answer.size()<=max_payload,"memory record exceeds bounds");
        auto id=record_id(project,conversation,kind,question);auto p=dir/(id+".gcm");
        uint64_t generation=1;auto digest=rawsha(answer);
        if(fs::exists(fs::symlink_status(p))){
            auto old=metadata(p,project);(void)payload(old);
            require(old.generation<UINT64_MAX,"memory generation exhausted");
            if(old.digest==digest&&old.question==question)return old;
            generation=old.generation+1;
        }
        std::string body;put64(body,generation);put64(body,stamp());
        put_field(body,project);put_field(body,conversation);put_field(body,kind);put_field(body,question);put_field(body,cues_for(question,answer));
        require(body.size()<=max_meta,"memory metadata exceeds bounds");
        std::string h(magic);put64(h,body.size());put64(h,answer.size());
        atomic_write(p,h+rawsha(h+digest+body)+digest+body+answer);
        auto restored=metadata(p,project);require(payload(restored)==answer,"memory readback mismatch");return restored;
    }
    std::vector<Record> index(bool all)const{
        std::vector<Record> rows;
        for(const auto& e:fs::directory_iterator(dir)){
            if(e.path().extension()!=".gcm")continue;
            auto r=metadata(e.path(),project);if(all||r.conversation==conversation)rows.push_back(std::move(r));
        }
        std::sort(rows.begin(),rows.end(),[](const Record& a,const Record& b){return a.id<b.id;});return rows;
    }
    size_t forget(const std::string& id){
        require(id_ok(id),"forget requires the exact displayed memory id");
        auto p=dir/(id+".gcm");if(!fs::exists(fs::symlink_status(p)))return 0;
        auto r=metadata(p,project);require(r.conversation==conversation,"memory belongs to another conversation");
        require(fs::remove(p),"memory removal failed");sync_dir(dir);return 1;
    }
    size_t compact(){
        size_t removed=0;
        // Exact stable keys coalesce on write. Clean abandoned transaction files.
        for(const auto& e:fs::directory_iterator(dir)){
            auto name=path_text(e.path().filename());
            if(name.size()==72&&name.substr(64)==".gcm.tmp"&&id_ok(name.substr(0,64))){
                regular(e.path());require(fs::remove(e.path()),"cannot remove abandoned memory transaction");++removed;
            }
        }if(removed)sync_dir(dir);return removed;
    }
};
struct Hit{size_t index;int score;};
inline uint64_t key64(const std::string& hex){
    uint64_t n=0;for(size_t i=0;i<16;++i){char c=hex[i];n=(n<<4)|uint64_t(c<='9'?c-'0':c-'a'+10);}return n?n:1;
}
inline int recall(Store& store,const std::string& query,bool all,bool continuation,const Emit& emit){
    auto records=store.index(all);
    const bool listing=lower(trim(query))=="what do you remember"||lower(trim(query))=="show memory";
    std::map<std::string,std::vector<size_t>> postings;
    for(size_t i=0;i<records.size();++i)for(const auto& w:words(records[i].cues))postings[w].push_back(i);
    std::map<size_t,int> scores;
    for(const auto& w:words(query)){auto it=postings.find(w);if(it!=postings.end())for(auto i:it->second)++scores[i];}
    for(size_t i=0;i<records.size();++i){
        if(listing)scores[i]+=1;
        if(continuation&&records[i].kind=="objective")scores[i]+=1000;
        if(lower(trim(records[i].question))==lower(trim(query)))scores[i]+=100;
    }
    std::vector<Hit> hits;
    for(auto [i,s]:scores){if(!continuation||records[i].kind=="objective")hits.push_back({i,s});}
    std::sort(hits.begin(),hits.end(),[&](const Hit& a,const Hit& b){
        const auto& x=records[a.index];const auto& y=records[b.index];
        if(continuation&&x.updated!=y.updated)return x.updated>y.updated;
        if(a.score!=b.score)return a.score>b.score;
        if(x.updated!=y.updated)return x.updated>y.updated;return x.id<y.id;
    });
    emit("recall_index","records="+std::to_string(records.size())+" cues="+std::to_string(postings.size()));
    Scheduler scheduler;require(scheduler.configureHostBudget(recall_budget),"Beaconism host budget unavailable");
    size_t count=0,total=0,peak=0;uint64_t package=key64(store.project);
    for(auto h:hits){
        if(count>=(continuation?1u:8u))break;const auto& r=records[h.index];
        if(r.payload_size>recall_budget-total)break;
        Block id{package,uint64_t(h.index)+1};uint64_t gen=0;
        require(scheduler.admit(id,size_t(r.payload_size),-1,&gen,true)==-1&&gen,"Beaconism admission failed");
        peak=std::max(peak,scheduler.hostResidentBytes());
        const auto predicted=scheduler.recordAccess(id);
        try{
            auto answer=payload(r);
            emit("memory_hit","id="+r.id+" conversation="+r.conversation+" kind="+r.kind+" generation="+std::to_string(r.generation)+
                " question="+r.question+"\nRemembered (user-provided, not independently verified): "+answer);
        }catch(...){(void)scheduler.releaseGeneration(id,gen);(void)scheduler.retireGeneration(id,gen);throw;}
        require(scheduler.releaseGeneration(id,gen)&&scheduler.retireGeneration(id,gen),"Beaconism retirement failed");
        emit("beacon_release","generation="+std::to_string(gen)+" prediction_hint="+std::to_string(predicted));
        total+=size_t(r.payload_size);++count;
    }
    emit("recall_result","matches="+std::to_string(count)+" payload_bytes="+std::to_string(total)+
        " peak_admitted_payload_bytes="+std::to_string(peak)+" final_resident_bytes="+std::to_string(scheduler.hostResidentBytes()));
    return count?0:4;
}
inline int run(int argc,char** argv,int objective_index,const Emit& emit){
    require(objective_index<argc,"Genesis objective required");
    std::string objective=trim(argv[objective_index]);require(!objective.empty(),"empty Genesis objective");
    fs::path workspace=fs::current_path(),base;std::string conversation="default";bool all=false,remember_turn=false;
    for(int i=objective_index+1;i<argc;++i){
        std::string a=argv[i];auto value=[&](){require(++i<argc,"missing Genesis option value");return std::string(argv[i]);};
        if(a=="--workspace")workspace=fs::u8path(value());else if(a=="--memory-dir")base=fs::u8path(value());
        else if(a=="--conversation")conversation=value();else if(a=="--all-conversations")all=true;
        else if(a=="--remember-turn")remember_turn=true;
        else if(a=="--backend"){require(value()=="genesis","Genesis cannot use an HTTP backend");}
        else throw std::runtime_error("unsupported native Genesis option: "+a);
    }
    require(scope_ok(conversation),"invalid conversation id");require(fs::is_directory(workspace),"workspace is not a directory");
    if(base.empty())base=default_dir();auto t0=std::chrono::steady_clock::now();
    emit("objective","I am resolving the request against conversation "+conversation+" in the selected workspace.");
    Store store(base,workspace,conversation);auto cmd=lower(objective);int result=4;
    if(cmd.rfind("remember ",0)==0){
        std::string text=trim(objective.substr(9)),kind="fact";
        for(const auto& k:{"preference","objective","strategy","turn","qa","fact"}){
            std::string prefix=std::string(k)+":";
            if(lower(text).rfind(prefix,0)==0){kind=k;text=trim(text.substr(prefix.size()));break;}
        }
        auto cut=text.find("=>");std::string question,answer;
        if(cut==std::string::npos){question=text;answer=text;}else{
            question=trim(text.substr(0,cut));answer=trim(text.substr(cut+2));if(kind=="fact")kind="qa";
        }
        emit("memory_write","Persisting explicitly supplied memory; it does not grant tool permissions.");
        auto r=store.save(kind,question,answer);
        emit("memory_saved","id="+r.id+" generation="+std::to_string(r.generation));result=0;
    }else if(cmd.rfind("forget ",0)==0){
        require(!all,"forget must target one conversation");auto n=store.forget(lower(trim(objective.substr(7))));
        emit("memory_forgotten","removed="+std::to_string(n)+"; external backups and prior outputs are not erased");result=n?0:4;
    }else if(cmd=="compact memory"||cmd=="compact your project knowledge"){
        emit("memory_compact","removed_abandoned_transactions="+std::to_string(store.compact()));result=0;
    }else{
        bool continuation=cmd=="continue"||cmd=="keep going"||cmd=="continue where we left off";
        bool question=cmd.rfind("recall ",0)==0||cmd.rfind("what do you remember",0)==0||cmd=="show memory"||continuation;
        if(remember_turn&&!question){
            auto r=store.save("objective",objective,objective);emit("memory_saved","id="+r.id+" generation="+std::to_string(r.generation));
        }
        auto query=cmd.rfind("recall ",0)==0?trim(objective.substr(7)):objective;
        emit("investigation","Searching scoped topic associations and validating retrieved payloads.");
        auto found=recall(store,query,all,continuation,emit);
        if(question)result=found;
        else emit("blocked","Relevant memories may inform this request, but general autonomous planning/tool execution is not wired in this backend. No engineering action was executed.");
    }
    emit("performance","wall_us="+std::to_string(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-t0).count()));
    emit(result==0?"completed":"blocked",result==0?"Requested memory operation completed.":"No verified objective completion.");
    return result;
}

// Built into the actual runner; tests its real store and validators, not a copy.
// Caller supplies a fresh test directory. No existing file is removed.
inline int integrity_self_test(const fs::path& root,const Emit& emit){
    require(!fs::exists(fs::symlink_status(root)),"self-test directory already exists");
    private_dir(root);auto workspace=root/"workspace";private_dir(workspace);
    require(sha("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","SHA-256 known-answer test failed");
    Store s(root/"store",workspace,"alpha");
    auto a=s.save("qa","payload integrity","original answer");
    auto same=s.save("qa","payload integrity","original answer");
    require(a.id==same.id&&a.generation==same.generation,"identical record was not coalesced");
    auto changed=s.save("qa","payload integrity","updated answer");
    require(changed.id==a.id&&changed.generation==a.generation+1,"generation not derived");
    auto flip=[](const fs::path& p,uint64_t offset){
        std::fstream f(p,std::ios::in|std::ios::out|std::ios::binary);
        require(bool(f),"cannot open corruption fixture");
        f.seekg(std::streamoff(offset));char c=0;f.get(c);require(bool(f),"cannot read corruption byte");
        f.seekp(std::streamoff(offset));f.put(char(static_cast<unsigned char>(c)^1u));
        f.flush();require(bool(f),"cannot write corruption byte");
    };
    flip(changed.path,changed.offset);
    bool payload_rejected=false;
    try{(void)payload(metadata(changed.path,s.project));}catch(const std::runtime_error& e){
        payload_rejected=std::string(e.what())=="memory payload integrity failure";
    }
    require(payload_rejected,"same-length payload corruption accepted");
    auto b=s.save("qa","metadata integrity","second answer");
    flip(b.path,header_bytes);
    bool metadata_rejected=false;
    try{(void)metadata(b.path,s.project);}catch(const std::runtime_error& e){
        metadata_rejected=std::string(e.what())=="memory metadata integrity failure";
    }
    require(metadata_rejected,"same-length metadata corruption accepted");
    emit("integrity_self_test","SHA256_KAT=PASS DEDUP=PASS GENERATION=PASS PAYLOAD_CORRUPTION=REJECTED METADATA_CORRUPTION=REJECTED");
    return 0;
}

} // namespace rawr::genesis_memory
