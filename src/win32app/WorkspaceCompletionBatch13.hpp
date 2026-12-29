#pragma once
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <utility>
namespace RawrXD::IDE::WorkspaceCompletion {
// N121-N123: byte-oriented document with bounded undo/redo history.
// UI thread owns this object. Encoding boundaries are caller-owned.
class Document {
 struct Edit {size_t offset;std::string before,after;};
 std::string text_,saved_;std::vector<Edit> undo_,redo_;
 size_t limit_;uint64_t revision_=0;
public:
 explicit Document(std::string text,size_t historyLimit=128):text_(std::move(text)),saved_(text_),limit_(historyLimit){}
 const std::string& text()const{return text_;}
 uint64_t revision()const{return revision_;}
 bool dirty()const{return text_!=saved_;}
 void markSaved(){saved_=text_;}
 bool replace(size_t offset,size_t count,std::string_view value){
 if(offset>text_.size()||count>text_.size()-offset||revision_==UINT64_MAX)return false;
 Edit e{offset,text_.substr(offset,count),std::string(value)};
 auto next=text_;next.replace(offset,count,e.after);
 if(limit_){undo_.push_back(std::move(e));if(undo_.size()>limit_)undo_.erase(undo_.begin());}
 redo_.clear();text_.swap(next);++revision_;return true;
 }
 bool undo(){
 if(undo_.empty()||revision_==UINT64_MAX)return false;
 auto& e=undo_.back();auto next=text_;next.replace(e.offset,e.after.size(),e.before);
 redo_.push_back(e);undo_.pop_back();text_.swap(next);++revision_;return true;
 }
 bool redo(){
 if(redo_.empty()||revision_==UINT64_MAX)return false;
 auto& e=redo_.back();auto next=text_;next.replace(e.offset,e.before.size(),e.after);
 undo_.push_back(e);redo_.pop_back();text_.swap(next);++revision_;return true;
 }
};
// N124: normalized existing path; not a physical file ID or security boundary.
inline std::optional<std::filesystem::path> identity(const std::filesystem::path& p){
 std::error_code ec;auto result=std::filesystem::canonical(p,ec);
 if(ec)return {};return result;
}
// N125: incremental metadata index; caller supplies verified file identities.
struct FileRecord {uint64_t bytes=0,stamp=0;bool operator==(const FileRecord&)const=default;};
class Index {
 std::map<std::filesystem::path,FileRecord> files_;
public:
 bool update(const std::filesystem::path& p,FileRecord r){
 auto i=files_.find(p);if(i!=files_.end()&&i->second==r)return false;
 files_.insert_or_assign(p,r);return true;
 }
 bool remove(const std::filesystem::path& p){return files_.erase(p)!=0;}
 size_t size()const{return files_.size();}
};
// N126: bounded literal nonoverlapping search and transactional replacement.
inline std::vector<size_t> find(std::string_view text,std::string_view needle,size_t limit){
 std::vector<size_t> out;if(needle.empty())return out;
 size_t pos=0;while(out.size()<limit&&(pos=text.find(needle,pos))!=std::string_view::npos){
 out.push_back(pos);pos+=needle.size();}return out;
}
inline bool replaceAll(Document& doc,std::string_view needle,std::string_view replacement,size_t maxMatches){
 if(needle.empty()||!maxMatches||maxMatches==SIZE_MAX)return false;
 auto hits=find(doc.text(),needle,maxMatches+1);
 if(hits.empty()||hits.size()>maxMatches)return false;
 auto next=doc.text();for(auto i=hits.rbegin();i!=hits.rend();++i)next.replace(*i,needle.size(),replacement);
 return doc.replace(0,doc.text().size(),next);
}
// N127: debugger lifecycle with explicit session generation.
enum class DebugState {Idle,Starting,Running,Paused,Stopping,Exited,Failed};
class DebugSession {
 DebugState state_=DebugState::Idle;uint64_t generation_=0;
public:
 uint64_t generation()const{return generation_;}
 DebugState state()const{return state_;}
 bool start(){if(state_!=DebugState::Idle&&state_!=DebugState::Exited&&state_!=DebugState::Failed)return false;
 if(generation_==UINT64_MAX)return false;++generation_;state_=DebugState::Starting;return true;}
 bool transition(uint64_t g,DebugState next){
 if(g!=generation_)return false;bool ok=false;
 switch(state_){
 case DebugState::Starting:ok=next==DebugState::Running||next==DebugState::Stopping||next==DebugState::Failed||next==DebugState::Exited;break;
 case DebugState::Running:ok=next==DebugState::Paused||next==DebugState::Stopping||next==DebugState::Exited||next==DebugState::Failed;break;
 case DebugState::Paused:ok=next==DebugState::Running||next==DebugState::Stopping||next==DebugState::Exited||next==DebugState::Failed;break;
 case DebugState::Stopping:ok=next==DebugState::Exited||next==DebugState::Failed;break;
 default:break;}
 if(ok)state_=next;return ok;
 }
};
// N128: breakpoint revisions prevent stale acknowledgments.
struct Breakpoint {uint64_t id=0,line=0;bool enabled=true,verified=false;};
class Breakpoints {
 uint64_t revision_=0;std::vector<Breakpoint> points_;
public:
 bool set(std::vector<Breakpoint> points){
 if(revision_==UINT64_MAX)return false;
 for(size_t i=0;i<points.size();++i){
 if(!points[i].id||!points[i].line)return false;
 for(size_t j=0;j<i;++j)if(points[j].id==points[i].id)return false;
 points[i].verified=false;}
 points_.swap(points);++revision_;return true;
 }
 uint64_t revision()const{return revision_;}
 bool acknowledge(uint64_t revision,uint64_t id,bool verified){
 if(revision!=revision_)return false;
 for(auto& p:points_)if(p.id==id){p.verified=verified;return true;}return false;
 }
};
// N129: process lifecycle observer; OS handle ownership remains canonical.
class Terminal {
 uint64_t generation_=0;bool running_=false;std::optional<int> exit_;
public:
 bool start(){if(running_||generation_==UINT64_MAX)return false;
 ++generation_;running_=true;exit_.reset();return true;}
 uint64_t generation()const{return generation_;}
 bool finish(uint64_t g,int code){if(!running_||g!=generation_)return false;
 running_=false;exit_=code;return true;}
 std::optional<int> exitCode()const{return exit_;}
};
// N130: independently measured workspace acceptance.
struct Evidence {bool edit=false,undo=false,redo=false,saveReload=false,index=false,
 searchReplace=false,debugStep=false,breakpoint=false,terminalExit=false,cleanShutdown=false;};
inline bool accepted(const Evidence& e){return e.edit&&e.undo&&e.redo&&e.saveReload&&e.index&&
 e.searchReplace&&e.debugStep&&e.breakpoint&&e.terminalExit&&e.cleanShutdown;}
}
