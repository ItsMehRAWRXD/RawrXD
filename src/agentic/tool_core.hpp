#pragma once
// RawrXD native tool host foundation. C++20, standard library + Win32 only.
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include "agent/acceptance_gate.hpp"
#ifdef _WIN32
// replace_windows_file() below calls ReplaceFileW; include <windows.h> for its
// declaration (NOMINMAX so the min/max macros do not break <algorithm>).
# ifndef NOMINMAX
#  define NOMINMAX
# endif
# include <windows.h>
#endif
#include "tool_security.hpp"
namespace rawrxd::tools {
namespace fs=std::filesystem;
enum class Risk { ReadOnly, Write, Execute, Network, External };
struct Request { std::string name; std::map<std::string,std::string> args; };
struct Result {
    bool ok=false; std::string output; std::string error;
    enum class Acceptance { NotEvaluated, Accepted, Rejected, NotApplicable };
    Acceptance acceptance = Acceptance::NotApplicable;
    std::string firstFailure;
};
struct Tool { std::string name, description; Risk risk; std::vector<std::string> required; std::function<Result(const Request&)> invoke; };

// T05 crash-recovery: track child process handles spawned by runInTerminal
// so cancellation can terminate them instead of orphaning them.
#ifdef _WIN32
inline std::vector<HANDLE> g_tool_child_processes;
inline std::mutex g_tool_child_processes_mutex;

inline void TerminateAllToolChildProcesses() noexcept {
    std::lock_guard<std::mutex> lock(g_tool_child_processes_mutex);
    for (auto h : g_tool_child_processes) {
        TerminateProcess(h, 1);
        CloseHandle(h);
    }
    g_tool_child_processes.clear();
}

inline void TrackToolChildProcess(HANDLE hProcess) noexcept {
    std::lock_guard<std::mutex> lock(g_tool_child_processes_mutex);
    g_tool_child_processes.push_back(hProcess);
}

inline void UntrackToolChildProcess(HANDLE hProcess) noexcept {
    std::lock_guard<std::mutex> lock(g_tool_child_processes_mutex);
    g_tool_child_processes.erase(
        std::remove(g_tool_child_processes.begin(), g_tool_child_processes.end(), hProcess),
        g_tool_child_processes.end());
}
#endif
using Approval=std::function<bool(const Tool&,const Request&)>;
class Registry {
  std::map<std::string,Tool> tools_; mutable std::mutex mutex_;
public:
  void add(Tool t) { std::lock_guard<std::mutex> l(mutex_); if(!tools_.emplace(t.name,std::move(t)).second) throw std::runtime_error("duplicate tool"); }
  std::vector<std::string> names() const { std::lock_guard<std::mutex> l(mutex_); std::vector<std::string> out; for(auto& p:tools_)out.push_back(p.first); return out; }
  // Look up a tool descriptor by name. Returns a copy; nullptr-equivalent
  // handling is done by the caller via the bool return.
  bool find(const std::string& name, Tool& out) const {
    std::lock_guard<std::mutex> l(mutex_);
    auto it=tools_.find(name);
    if(it==tools_.end()) return false;
    out=it->second;
    return true;
  }
  Result call(const Request& r, const Approval& approve) const {
   Tool t; {std::lock_guard<std::mutex> l(mutex_);auto it=tools_.find(r.name);if(it==tools_.end())return {false,"","unknown tool"};t=it->second;}
   for(auto& k:t.required) if(!r.args.count(k))return {false,"","missing argument: "+k};
   if(t.risk!=Risk::ReadOnly && (!approve || !approve(t,r)))return {false,"","approval required"};
   try{return t.invoke(r);}catch(const std::exception& e){return {false,"",e.what()};}
  }
};
inline std::string arg(const Request& r,const std::string& k){auto it=r.args.find(k);if(it==r.args.end())throw std::runtime_error("missing "+k);return it->second;}
inline std::string optional_arg(const Request& r,const std::string& k,const std::string& fallback){auto it=r.args.find(k);return it==r.args.end()?fallback:it->second;}
inline size_t optional_limit(const Request& r,const std::string& k,size_t fallback,size_t maximum){
 auto it=r.args.find(k); if(it==r.args.end()||it->second.empty()) return fallback;
 try { size_t used=0; unsigned long long value=std::stoull(it->second,&used); if(used!=it->second.size()||value==0) return fallback; return static_cast<size_t>(std::min<unsigned long long>(value,maximum)); }
 catch(...) { return fallback; }
}
inline fs::path canonical_root(const fs::path& p){return fs::weakly_canonical(fs::absolute(p));}
// Tool arguments and JSON payloads are UTF-8, while Windows filesystem APIs
// are wide-character based.  Never route a model-supplied UTF-8 path through
// fs::path(std::string) or path::string() on Windows: those conversions use
// the active multi-byte code page and throw when a repository entry contains
// a character that CP_ACP cannot represent.  Keep the boundary explicitly
// UTF-8 in both directions so search/read results remain valid JSON.
inline fs::path utf8_path(const std::string& value){
#ifdef _WIN32
 return fs::u8path(value);
#else
 return fs::path(value);
#endif
}
inline std::string path_utf8(const fs::path& value){
#ifdef _WIN32
 const auto encoded=value.u8string();
 return std::string(reinterpret_cast<const char*>(encoded.data()),encoded.size());
#else
 return value.u8string();
#endif
}
inline std::string trim_path_argument(std::string value){
 size_t first=0,last=value.size();
 while(first<last&&std::isspace(static_cast<unsigned char>(value[first])))++first;
 while(last>first&&std::isspace(static_cast<unsigned char>(value[last-1])))--last;
 return value.substr(first,last-first);
}
#ifdef _WIN32
// Atomic same-volume file replacement through ReplaceFileW: preserves the
// original file's ACLs, attributes and alternate data streams instead of the
// delete+rename that std::filesystem::rename would perform.
// Declared before write_atomic() which calls it; defined once at the bottom.
inline bool replace_windows_file(const fs::path& target,const fs::path& replacement);
#endif
inline fs::path scoped(const fs::path& root,const std::string& rel){
 const std::string clean=trim_path_argument(rel);
 fs::path r=canonical_root(root),p=fs::weakly_canonical(r/utf8_path(clean.empty()?".":clean));
 auto a=r.begin(),b=p.begin();for(;a!=r.end()&&b!=p.end()&&*a==*b;++a,++b){} if(a!=r.end())throw std::runtime_error("path outside workspace");return p;
}
inline std::string read_text(const fs::path& p,size_t max_bytes=2*1024*1024){
 if(!fs::is_regular_file(p))throw std::runtime_error("not a file");
 if(fs::file_size(p)>max_bytes)throw std::runtime_error("file exceeds read limit");
 std::ifstream in(p,std::ios::binary);if(!in)throw std::runtime_error("cannot open file");return {std::istreambuf_iterator<char>(in),{}};
}
inline std::string read_text_prefix(const fs::path& p,size_t max_bytes){
 if(!fs::is_regular_file(p))throw std::runtime_error("not a file");
 std::ifstream in(p,std::ios::binary);if(!in)throw std::runtime_error("cannot open file");
 std::string out(max_bytes,'\0');in.read(out.data(),static_cast<std::streamsize>(out.size()));
 out.resize(static_cast<size_t>(in.gcount()));
 if(fs::file_size(p)>max_bytes) out+="\n...[readFile output truncated by maxBytes]...\n";
 return out;
}
inline void write_atomic(const fs::path& p,const std::string& content){
 if(!fs::exists(p.parent_path()))throw std::runtime_error("parent directory missing");
 auto tmp=p;tmp+=".rawrxd_tmp";if(fs::exists(tmp))throw std::runtime_error("temporary path occupied");
 try{std::ofstream o(tmp,std::ios::binary|std::ios::trunc);if(!o)throw std::runtime_error("cannot create temp file");o.write(content.data(),static_cast<std::streamsize>(content.size()));o.close();if(!o)throw std::runtime_error("write failed");
#ifdef _WIN32
  if(fs::exists(p)){ // atomic replacement on same volume
   if(!replace_windows_file(p,tmp))throw std::runtime_error("ReplaceFileW failed");
  }else fs::rename(tmp,p);
#else
  fs::rename(tmp,p);
#endif
 }catch(...){std::error_code ec;fs::remove(tmp,ec);throw;}
}
// Cursor-parity aliases: models / prompts that emit Cursor tool names
// resolve to the same native handlers (fail-closed if unregistered).
inline const char* canonicalize_tool_name(const std::string& name){
  // Cursor + AgentToolRegistry + rawr_core aliases → workspace SSOT names.
  if(name=="Read"||name=="read_file") return "readFile";
  if(name=="Grep"||name=="grep"||name=="search_text"||name=="search_code") return "textSearch";
  if(name=="Glob"||name=="glob"||name=="find_files") return "fileSearch";
  if(name=="StrReplace"||name=="str_replace"||name=="search_replace"||name=="replace_in_file") return "editFiles";
  if(name=="Write"||name=="write_file") return "writeFile";
  if(name=="Delete"||name=="delete_file") return "deleteFile";
  if(name=="Shell"||name=="run_terminal_cmd"||name=="bash"||name=="execute_command"||name=="run_command") return "runInTerminal";
  if(name=="LSDir"||name=="list_dir"||name=="list_directory") return "listDirectory";
  if(name=="create_file") return "createFile";
  return nullptr; // keep original (already canonical or unknown)
}

inline void register_workspace_tools(Registry& reg,fs::path root){
 root=canonical_root(root);
 reg.add({"readFile","Read one bounded workspace file by path. Optional maxBytes limits the returned evidence (default 262144, hard maximum 524288).",Risk::ReadOnly,{"path"},[root](const Request& r)->Result{
   const size_t maxBytes=optional_limit(r,"maxBytes",256*1024,512*1024);
   const fs::path file=scoped(root,arg(r,"path"));
   const bool bounded=r.args.find("maxBytes")!=r.args.end();
   return {true,bounded?read_text_prefix(file,maxBytes):read_text(file),""};
 }});
 reg.add({"listDirectory","List immediate children only; bounded output. Prefer fileSearch/textSearch for repository audits and never enumerate the workspace root recursively",Risk::ReadOnly,{"path"},[root](const Request& r)->Result{
   auto p=scoped(root,arg(r,"path")); if(!fs::is_directory(p)) throw std::runtime_error("not directory");
   const size_t limit=optional_limit(r,"maxEntries",128,256); const size_t maxBytes=48*1024;
   std::vector<std::string> entries; std::error_code ec;
   for(auto& e:fs::directory_iterator(p,fs::directory_options::skip_permission_denied,ec)){
     if(ec) break; entries.push_back(std::string(e.is_directory(ec)?"D ":"F ")+path_utf8(e.path().filename()));
   }
   std::sort(entries.begin(),entries.end()); const bool countTruncated=entries.size()>limit;
   std::ostringstream out; out<<"DIRECTORY="<<arg(r,"path")<<" ENTRIES="<<entries.size()<<" RETURN_LIMIT="<<limit<<" TRUNCATED="<<(countTruncated?"true":"false")<<'\n';
   size_t returned=0; for(const auto& entry:entries){ if(returned>=limit||out.tellp()>=static_cast<std::streamoff>(maxBytes)) break; out<<entry<<'\n'; ++returned; }
   if(returned<entries.size()) out<<"...[directory output truncated; use a narrower path or fileSearch]...\n";
   return {true,out.str(),""};
 }});
 reg.add({"fileSearch","Find paths by filename substring; optional path and maxResults scope the search",Risk::ReadOnly,{"pattern"},[root](const Request& r)->Result{
   std::ostringstream out; auto pattern=arg(r,"pattern"); const auto start=scoped(root,optional_arg(r,"path",".")); const size_t limit=optional_limit(r,"maxResults",100,250); size_t count=0; std::error_code ec;
   if(!fs::is_directory(start,ec)) throw std::runtime_error("search path is not a directory");
   for(fs::recursive_directory_iterator it(start,fs::directory_options::skip_permission_denied,ec),end;it!=end&&count<limit&&!ec;it.increment(ec)){
     if(it.depth()>24){it.disable_recursion_pending();continue;} if(path_utf8(it->path().filename()).find(pattern)!=std::string::npos){out<<path_utf8(fs::relative(it->path(),root))<<'\n';++count;}
   }
   if(count==limit) out<<"...[file search truncated at maxResults]...\n"; return {true,out.str(),""};
 }});
 reg.add({"textSearch","Search bounded text files; optional path and maxResults scope the search",Risk::ReadOnly,{"needle"},[root](const Request& r)->Result{
   std::ostringstream out; auto needle=arg(r,"needle"); if(needle.empty()) throw std::runtime_error("empty needle"); const auto start=scoped(root,optional_arg(r,"path",".")); const size_t limit=optional_limit(r,"maxResults",100,250); size_t matches=0; std::error_code ec;
   if(!fs::is_directory(start,ec)) throw std::runtime_error("search path is not a directory");
   for(fs::recursive_directory_iterator it(start,fs::directory_options::skip_permission_denied,ec),end;it!=end&&matches<limit&&!ec;it.increment(ec)){
     if(it.depth()>24){it.disable_recursion_pending();continue;} if(!it->is_regular_file(ec)||it->file_size(ec)>1024*1024) continue; std::ifstream f(it->path()); std::string line; size_t ln=0;
     while(std::getline(f,line)&&matches<limit){++ln;if(line.find(needle)!=std::string::npos){out<<path_utf8(fs::relative(it->path(),root))<<':'<<ln<<':'<<line.substr(0,240)<<'\n';++matches;}}
   }
   if(matches==limit) out<<"...[text search truncated at maxResults]...\n"; return {true,out.str(),""};
 }});
 reg.add({"createDirectory","Create directory inside workspace",Risk::Write,{"path"},[root](const Request& r)->Result{fs::create_directories(scoped(root,arg(r,"path")));return {true,"created",""};}});
 reg.add({"createFile","Create a new file without overwriting",Risk::Write,{"path","content"},[root](const Request& r)->Result{auto p=scoped(root,arg(r,"path"));if(fs::exists(p))throw std::runtime_error("file already exists");write_atomic(p,arg(r,"content"));return {true,"created",""};}});
 reg.add({"writeFile","Write/overwrite a workspace file",Risk::Write,{"path","content"},[root](const Request& r)->Result{auto p=scoped(root,arg(r,"path"));if(!fs::exists(p.parent_path()))fs::create_directories(p.parent_path());write_atomic(p,arg(r,"content"));return {true,"written",""};}});
 reg.add({"editFiles","Replace exact unique text in a file",Risk::Write,{"path","old","new"},[root](const Request& r)->Result{auto p=scoped(root,arg(r,"path"));auto text=read_text(p);auto old=arg(r,"old");if(old.empty())throw std::runtime_error("empty match");auto pos=text.find(old);if(pos==std::string::npos||text.find(old,pos+old.size())!=std::string::npos)throw std::runtime_error("match must occur exactly once");text.replace(pos,old.size(),arg(r,"new"));write_atomic(p,text);return {true,"edited",""};}});
 reg.add({"deleteFile","Delete a workspace file",Risk::Write,{"path"},[root](const Request& r)->Result{auto p=scoped(root,arg(r,"path"));if(!fs::is_regular_file(p))throw std::runtime_error("not a regular file");std::error_code ec;if(!fs::remove(p,ec)||ec)throw std::runtime_error("delete failed");return {true,"deleted",""};}});
reg.add({"runInTerminal","Run command with workspace as cwd",Risk::Execute,{"command"},[root](const Request& r)->Result{
   auto cmd=arg(r,"command");
   if(cmd.empty())throw std::runtime_error("empty command");
   if(cmd.size()>8192)throw std::runtime_error("command too long");
#ifdef _WIN32
    std::string full=std::string("cmd.exe /d /c cd /d \"")+path_utf8(root)+"\" && "+cmd;
    // T05 crash-recovery: use CreateProcess instead of _popen so the child
    // cmd.exe process can be terminated on cancellation instead of orphaned.
    // G: use SEPARATE stdout/stderr pipes so a required stderr marker is truly
    // distinguished from stdout. Feeding one merged stream to both fields lets a
    // stdout-only marker pass a stderr requirement (false acceptance).
    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
    HANDLE hOutR=nullptr,hOutW=nullptr,hErrR=nullptr,hErrW=nullptr;
    if (!CreatePipe(&hOutR,&hOutW,&sa,0) || !CreatePipe(&hErrR,&hErrW,&sa,0)) {
        if(hOutR)CloseHandle(hOutR); if(hOutW)CloseHandle(hOutW);
        if(hErrR)CloseHandle(hErrR); if(hErrW)CloseHandle(hErrW);
        throw std::runtime_error("failed to create pipe");
    }
    STARTUPINFOA si = { sizeof(si) };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hOutW;
    si.hStdError  = hErrW;
    PROCESS_INFORMATION pi = {};
    // P0 subprocess isolation: every tool child runs inside a per-execution
    // Job Object (KILL_ON_JOB_CLOSE). Timeout/cancel kills the whole tree so
    // a cmd.exe grandchild can never outlive the tool call.
    HANDLE job = nullptr;
    if (!CreateProcessA(nullptr, const_cast<char*>(full.c_str()), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(hOutR); CloseHandle(hOutW); CloseHandle(hErrR); CloseHandle(hErrW);
        throw std::runtime_error("failed to start process");
    }
    // Parent closes its write ends so ReadFile sees EOF once the child exits.
    CloseHandle(hOutW); CloseHandle(hErrW);

    job = rawrxd::agentic::security::JobIsolation::CreateKillJob();
    if (job) rawrxd::agentic::security::JobIsolation::Assign(job, pi.hProcess);

    TrackToolChildProcess(pi.hProcess);
    CloseHandle(pi.hThread);

    // Optional bounded timeout (backward compatible: absent -> no deadline, the
    // historical behaviour). Enables a real timeout control without changing
    // existing callers.
    const std::string timeoutArg = optional_arg(r, "timeoutMs", "");
    unsigned long long timeoutMs = 0;
    if (!timeoutArg.empty()) { try { timeoutMs = std::stoull(timeoutArg); } catch(...) { timeoutMs = 0; } }
    const auto start = std::chrono::steady_clock::now();

    std::string out, err;
    const size_t cap = 2*1024*1024;
    auto drain = [&](HANDLE h, std::string& dst){
        char buf[4096]; DWORD avail = 0;
        // Drain whatever is available without blocking; the outer loop polls the
        // process with a short wait so both pipes are serviced and neither can
        // fill its buffer and deadlock the child.
        while (PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD n = 0;
            const DWORD toRead = (std::min<DWORD>)(avail, (DWORD)(sizeof(buf)-1));
            if (!ReadFile(h, buf, toRead, &n, nullptr) || n == 0) break;
            dst.append(buf, n);
            if (dst.size() > cap) { dst.resize(cap); dst += "\n...[truncated]\n"; break; }
        }
    };
    bool timedOut = false;
    for (;;) {
        drain(hOutR, out);
        drain(hErrR, err);
        if (WaitForSingleObject(pi.hProcess, 50) == WAIT_OBJECT_0) break;
        if (timeoutMs > 0) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            if (static_cast<unsigned long long>(elapsed) >= timeoutMs) {
                timedOut = true;
                // Kill the entire job tree, then the direct child as fallback.
                if (job) TerminateJobObject(job, 1);
                TerminateProcess(pi.hProcess, 1);
                WaitForSingleObject(pi.hProcess, 5000);
                break;
            }
        }
    }
    drain(hOutR, out);
    drain(hErrR, err);

    DWORD ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    UntrackToolChildProcess(pi.hProcess);
    CloseHandle(pi.hProcess);
    if (job) CloseHandle(job);  // KILL_ON_JOB_CLOSE: tree already dead
    CloseHandle(hOutR); CloseHandle(hErrR);

    // G: authoritative acceptance evaluation on the SEPARATED channels.
    rawrxd::ProcessOutcome po;
    po.launched = true;
    po.exitCode = static_cast<int>(ec);
    po.timedOut = timedOut;
    if (timedOut) po.error = "COMMAND_TIMEOUT";
    po.stdoutText = out;
    po.stderrText = err;
    rawrxd::AcceptanceCriteria crit;
    crit.expectedExit = 0;
    if (const char* m = std::getenv("RAWRXD_ACCEPTANCE_MARKER"); m && *m)
        crit.stderrMustContain = m;
    const rawrxd::AcceptanceResult verdict = rawrxd::EvaluateAcceptance(po, crit);

    Result res;
    res.output = out;
    if (!err.empty()) { if (!res.output.empty()) res.output += "\n"; res.output += err; }
    // Required acceptance must never default to NotApplicable: a real verdict
    // was produced, so carry Accepted/Rejected plus the first failure reason.
    res.acceptance = verdict.passed ? Result::Acceptance::Accepted
                                    : Result::Acceptance::Rejected;
    res.firstFailure = verdict.firstFailure;
    res.ok = (ec == 0) && verdict.passed && !timedOut;
    if (timedOut)          res.error = "timeout=" + std::to_string(timeoutMs) + "ms";
    else if (ec != 0)      res.error = "exit=" + std::to_string(ec);
    else if (!verdict.passed) res.error = verdict.firstFailure;
    return res;
#else
    std::string full=std::string("cd \"")+path_utf8(root)+"\" && "+cmd;
    FILE* pipe=popen(full.c_str(),"r");
    if(!pipe)throw std::runtime_error("failed to start process");
    std::string out;char buf[4096];size_t cap=2*1024*1024;
    while(fgets(buf,sizeof(buf),pipe)){out+=buf;if(out.size()>cap){out+="\n...[truncated]\n";break;}}
    int ec=pclose(pipe);
    {
        rawrxd::AcceptanceCriteria crit; crit.expectedExit = 0;
        if (const char* m = std::getenv("RAWRXD_ACCEPTANCE_MARKER"); m && *m)
            crit.stderrMustContain = m;
        rawrxd::ProcessOutcome po; po.launched = true; po.exitCode = ec;
        po.stdoutText = out; po.stderrText = out;
        const rawrxd::AcceptanceResult verdict = rawrxd::EvaluateAcceptance(po, crit);
        Result res;
        res.output = out;
        res.acceptance = verdict.passed ? Result::Acceptance::Accepted
                                        : Result::Acceptance::Rejected;
        res.firstFailure = verdict.firstFailure;
        res.ok = (ec == 0) && verdict.passed;
        if (ec != 0) res.error = "exit=" + std::to_string(ec);
        else if (!verdict.passed) res.error = verdict.firstFailure;
        return res;
    }
#endif
 }});

 auto alias=[&](const char* alias_name,const char* canonical){
   Tool t; if(!reg.find(canonical,t)) return;
   t.name=alias_name;
   reg.add(std::move(t));
 };
 alias("Read","readFile");
 alias("Grep","textSearch");
 alias("Glob","fileSearch");
 alias("StrReplace","editFiles");
 alias("Write","writeFile");
 alias("Delete","deleteFile");
 alias("Shell","runInTerminal");
 // Computer Use tools register via ComputerUseBridge::RegisterTools from the
 // IDE path (RAWRXD_HAS_COMPUTER_USE). Do not call into that TU here — nested
 // rawrxd namespaces from Deep2 headers make a free-function hook fragile.
}

#ifdef _WIN32
// Single inline definition of the Windows atomic-replace primitive.
inline bool replace_windows_file(const fs::path& target,const fs::path& replacement){
 return ReplaceFileW(target.c_str(),replacement.c_str(),nullptr,REPLACEFILE_IGNORE_MERGE_ERRORS,nullptr,nullptr)!=0;
}
#endif

} // namespace rawrxd::tools
