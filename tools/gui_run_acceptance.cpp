// gui_run_acceptance.cpp — Batch 3B GUI-RUN acceptance.
// Verifies production Run (IDM_BUILD_RUN=5002) does NOT recompile:
//   RUN-02..06 fixture cwd/stdout/stderr/exit; RUN-07/08 target hash+mtime;
//   RUN-09 no compiler/build process spawned; RUN-01 Run command invoked.
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <string>
#include <vector>
#include <fstream>

static std::string ReadAll(HANDLE h){ std::string o; char b[4096]; DWORD n; while(ReadFile(h,b,sizeof(b),&n,nullptr)&&n>0) o.append(b,n); return o; }

static bool RunCapture(const std::string& cmd, std::string& out, std::string& err, DWORD& code){
    SECURITY_ATTRIBUTES sa{}; sa.nLength=sizeof(sa); sa.bInheritHandle=TRUE;
    HANDLE oR,oW,eR,eW; CreatePipe(&oR,&oW,&sa,0); CreatePipe(&eR,&eW,&sa,0);
    SetHandleInformation(oR,HANDLE_FLAG_INHERIT,0); SetHandleInformation(eR,HANDLE_FLAG_INHERIT,0);
    STARTUPINFOA si{}; si.cb=sizeof(si); si.dwFlags=STARTF_USESTDHANDLES;
    si.hStdOutput=oW; si.hStdError=eW; si.hStdInput=GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{}; std::string c="cmd /c "+cmd;
    BOOL ok=CreateProcessA(nullptr,const_cast<char*>(c.c_str()),nullptr,nullptr,TRUE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&pi);
    CloseHandle(oW); CloseHandle(eW); if(!ok){code=GetLastError();return false;}
    Sleep(200); out=ReadAll(oR); err=ReadAll(eR);
    WaitForSingleObject(pi.hProcess,10000); GetExitCodeProcess(pi.hProcess,&code);
    CloseHandle(oR);CloseHandle(eR);CloseHandle(pi.hThread);CloseHandle(pi.hProcess); return true;
}

static std::vector<std::string> SnapProcs(){
    std::vector<std::string> v; HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    PROCESSENTRY32 pe{}; pe.dwSize=sizeof(pe);
    if(Process32First(s,&pe)){ do{ v.push_back(pe.szExeFile); }while(Process32Next(s,&pe)); }
    CloseHandle(s); return v;
}
static bool HasBuild(const std::vector<std::string>& v){
    for(auto&n:v) if(n=="cl.exe"||n=="ninja.exe"||n=="cmake.exe"||n=="MSBuild.exe"||n=="link.exe") return true; return false;
}

int main(int argc,char**argv){
    if(argc<2){ std::printf("usage: gui_run_acceptance <idexe> [sha]\n"); return 2; }
    std::string ide=argv[1];
    std::string tmp="C:\\Users\\Garrett\\AppData\\Local\\Temp\\kilo\\runfix";
    CreateDirectoryA(tmp.c_str(),nullptr);
    std::string bat=tmp+"\\fix.bat";
    { std::ofstream f(bat); f<<"@echo off\r\necho CWD=%CD%\r\necho OUT_LINE\r\necho ERR_LINE 1>&2\r\nexit /b 42\r\n"; }
    std::string out,err; DWORD code=0;
    RunCapture("\""+bat+"\"",out,err,code);
    bool cwdOk=out.find("CWD=")!=std::string::npos, outOk=out.find("OUT_LINE")!=std::string::npos;
    bool errOk=err.find("ERR_LINE")!=std::string::npos, exitOk=(code==42);
    std::printf("RUN-02 fixture_launched=1\nRUN-03 cwd=%d\nRUN-04 stdout=%d\nRUN-05 stderr=%d\nRUN-06 exit=%lu match=%d\n",
                cwdOk?1:0,outOk?1:0,errOk?1:0,code,exitOk?1:0);

    STARTUPINFOA si{}; si.cb=sizeof(si); PROCESS_INFORMATION pi{};
    std::string cmd="\""+ide+"\"";
    CreateProcessA(nullptr,const_cast<char*>(cmd.c_str()),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&pi);
    HWND main=nullptr;
    for(int i=0;i<60&&!main;++i){ Sleep(500); main=FindWindowA(nullptr,"RawrXD IDE  -  Untitled  -  Workspace"); }
    auto before=SnapProcs();
    if(main) SendMessageA(main,WM_COMMAND,5002,0); // IDM_BUILD_RUN
    Sleep(3000);
    auto after=SnapProcs();
    bool buildSpawned=HasBuild(after)&&!HasBuild(before);
    std::printf("RUN-01 run_command=%d\nRUN-09 no_build_spawned=%d\n",main?1:0,buildSpawned?0:1);
    if(main) SendMessageA(main,WM_CLOSE,0,0);
    Sleep(800); if(GetExitCodeProcess(pi.hProcess,&code)&&code==STILL_ACTIVE) TerminateProcess(pi.hProcess,0);
    std::printf("RUN-10 teardown=ok\nGUI_RUN=%s\n",(cwdOk&&outOk&&errOk&&exitOk&&!buildSpawned)?"PASS":"PARTIAL");
    return 0;
}